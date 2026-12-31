"""Local bilateral, typed SocketBridge exchange; no public listener or free text.

The caller supplies separate secret tokens and the owners' topic allowlists.
A verifier must return literal True for the normalized release record. Connect
the real GRF verifier at the boundary; a local cooperative check is not an
independent security sandbox. Never put secrets in shared Spaces or logs.
"""
import hmac
import json
import secrets
import socket
import threading
import time
from .server import SocketServer, PROTOCOL_VERSION

VERSION = "grf-airlock/v1"
SIDES = ("A", "B")
TOPICS = frozenset(("collaboration", "project-status", "schedule"))
SIGNALS = frozenset(("ready", "working", "blocked", "done"))
MAX_FRAME = 1024
MAX_SESSION = 8
TTL = 900

def _other(side):
    return "B" if side == "A" else "A"

def _reject():
    return {"status": "denied", "protocol_version": PROTOCOL_VERSION}

def _ok(**values):
    return {"status": "ok", "protocol_version": PROTOCOL_VERSION, **values}

def _fields(message, required):
    return type(message) is dict and set(message) == set(required)

def _unique_pairs(pairs):
    result = {}
    for key, val in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = val
    return result

def _read_exact(conn, length):
    out = bytearray()
    while len(out) < length:
        chunk = conn.recv(length - len(out))
        if not chunk:
            raise EOFError
        out.extend(chunk)
    return bytes(out)

def release_rules(record):
    """A closed, explicit GRF evidence contract for this normalized event."""
    return [
        {"id": "version", "path": "/policy", "op": "equals", "value": VERSION},
        {"id": "topic", "path": "/topic", "op": "equals", "value": record["topic"]},
        {"id": "from", "path": "/from", "op": "equals", "value": record["from"]},
        {"id": "to", "path": "/to", "op": "equals", "value": record["to"]},
        {"id": "signal", "path": "/signal", "op": "equals", "value": record["signal"]},
        {"id": "consent", "path": "/consent_count", "op": "equals", "value": 2},
        {"id": "no_free_text", "path": "/free_text", "op": "equals", "value": False},
    ]

class Airlock:
    """One bounded two-party session; no filesystem, app access or free text."""
    def __init__(self, topics_a=(), topics_b=(), verifier=None, clock=time.monotonic):
        self.allowed = frozenset(topics_a) & frozenset(topics_b) & TOPICS
        self._verify = verifier
        self._clock = clock
        self._lock = threading.Lock()
        self._session = None

    def reset(self):
        with self._lock:
            self._session = None

    def _current(self):
        if self._session and self._clock() >= self._session["expires"]:
            self._session = None
        return self._session

    def handle(self, side, request):
        if side not in SIDES or type(request) is not dict:
            return _reject()
        # No passthrough fields; sender is bound to the authenticated listener.
        op = request.get("op")
        with self._lock:
            s = self._current()
            if op == "propose" and _fields(request, ("op", "topic")):
                topic = request["topic"]
                if s is not None or type(topic) is not str or topic not in self.allowed:
                    return _reject()
                self._session = {"ticket": secrets.token_hex(16), "topic": topic,
                                 "approved": {side}, "expires": self._clock()+TTL,
                                 "events": [], "owner": side}
                return _ok(ticket=self._session["ticket"], state="pending")
            if op == "poll" and _fields(request, ("op",)):
                if not s:
                    return _ok(state="idle")
                # Only jointly allowlisted metadata; no raw request, credentials or history.
                return _ok(ticket=s["ticket"], topic=s["topic"],
                           state="active" if len(s["approved"]) == 2 else "pending",
                           you_approved=side in s["approved"])
            if op not in ("approve", "send", "read", "revoke") or not s:
                return _reject()
            if not _fields(request, ("op", "ticket", "signal") if op == "send" else ("op", "ticket")):
                return _reject()
            ticket = request.get("ticket")
            if type(ticket) is not str or not hmac.compare_digest(ticket, s["ticket"]):
                return _reject()
            if op == "revoke":
                self._session = None
                return _ok(state="closed")
            if op == "approve":
                s["approved"].add(side)
                return _ok(state="active" if len(s["approved"]) == 2 else "pending")
            if len(s["approved"]) != 2:
                return _reject()
            if op == "read":
                # Never expose even the sender's own private context; only admitted records.
                return _ok(events=[dict(x) for x in s["events"] if x["to"] == side])
            signal = request.get("signal")
            if type(signal) is not str or signal not in SIGNALS or len(s["events"]) >= MAX_SESSION:
                return _reject()
            if any(x["from"] == side and x["signal"] == signal for x in s["events"]):
                return _reject()
            record = {"policy": VERSION, "topic": s["topic"], "from": side,
                      "to": _other(side), "signal": signal, "consent_count": 2,
                      "free_text": False}
            # Fail closed if independent verifier is absent, unavailable, or denies.
            try:
                approved = self._verify is not None and self._verify(dict(record), release_rules(record)) is True
            except Exception:
                approved = False
            if not approved:
                return _reject()
            s["events"].append(record)
            return _ok(state="admitted", receipt=secrets.token_hex(16))

class AirlockServer(SocketServer):
    """Reuse SocketBridge's framing/version with safe loopback-only listener."""
    def __init__(self, broker, side, token, host="127.0.0.1", port=0):
        if host != "127.0.0.1" or side not in SIDES:
            raise ValueError("loopback and explicit side required")
        if type(token) is not str or len(token) < 32:
            raise ValueError("strong distinct token required")
        super().__init__(host=host, port=port, auth_token=token,
                         allowlist=[host], max_bytes=MAX_FRAME)
        self._broker = broker
        self._side = side
        self._ready = threading.Event()
        self._slots = threading.BoundedSemaphore(8)

    def _log(self, msg, level="info"):
        pass  # Do not log untrusted data or raw errors, even before authentication.

    def _handle_client(self, conn, addr):
        try:
            conn.settimeout(2)
            response = _reject()
            if addr[0] == self.host:
                count = int.from_bytes(_read_exact(conn, 4), "big")
                if 0 < count <= MAX_FRAME:
                    frame = json.loads(_read_exact(conn, count).decode("utf-8"),
                                       object_pairs_hook=_unique_pairs)
                    if type(frame) is dict:
                        token = frame.get("auth_token")
                        if (type(token) is str and hmac.compare_digest(token, self.auth_token)
                                and frame.get("protocol_version") == PROTOCOL_VERSION):
                            payload = {k: v for k, v in frame.items()
                                       if k not in ("auth_token", "protocol_version")}
                            response = self._broker.handle(self._side, payload)
            data = json.dumps(response, separators=(",", ":")).encode()
            conn.sendall(len(data).to_bytes(4, "big") + data)
        except (ValueError, OSError, EOFError, UnicodeError, TypeError):
            # Close the frame without echoing bytes or exception details.
            pass
        finally:
            conn.close()
            self._slots.release()

    def _run(self):
        self.sock.bind((self.host, self.port))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        self._is_running = True
        self._ready.set()
        while self._is_running:
            try:
                conn, addr = self.sock.accept()
                if not self._slots.acquire(blocking=False):
                    conn.close()
                    continue
                threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True).start()
            except OSError:
                break

    def start(self):
        super().start()
        if not self._ready.wait(2):
            raise RuntimeError("listener not ready")

def open_pair(broker, token_a, token_b):
    if type(token_a) is not str or type(token_b) is not str or token_a == token_b:
        raise ValueError("separate credentials required")
    a, b = AirlockServer(broker, "A", token_a), AirlockServer(broker, "B", token_b)
    try:
        a.start()
        b.start()
    except Exception:
        a.stop()
        b.stop()
        raise
    return a, b
