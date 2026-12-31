"""Mutually authenticated TLS transport for the local GRF Airlock gate.

Use externally provisioned certificate paths and separate partner certificate
fingerprints. Credentials are never transmitted in application frames.
The listener intentionally accepts loopback only; an explicitly authorised
private transport is required across hosts. Do not expose a public ingress.
"""
import hashlib
import hmac
import json
import socket
import ssl
import secrets
from .airlock import AirlockServer, MAX_FRAME, SIDES, _read_exact, _reject, _unique_pairs
from .server import PROTOCOL_VERSION

MAX_RESPONSE = 4096

def server_context(certfile, keyfile, ca_file):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(certfile, keyfile)
    ctx.load_verify_locations(cafile=ca_file)
    return ctx

def client_context(certfile, keyfile, ca_file):
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile, keyfile)
    return ctx

def fingerprint(cert_der):
    return hashlib.sha256(cert_der).hexdigest()

class TLSAirlockServer(AirlockServer):
    def __init__(self, broker, side, context, peer_fingerprint, port=0):
        if not isinstance(context, ssl.SSLContext) or context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("client certificate verification required")
        if (type(peer_fingerprint) is not str or len(peer_fingerprint) != 64
            or any(c not in "0123456789abcdef" for c in peer_fingerprint)):
            raise ValueError("exact peer certificate fingerprint required")
        if context.minimum_version < ssl.TLSVersion.TLSv1_2:
            raise ValueError("TLS 1.2 minimum required")
        # Base transport is an implementation dependency, never an authentication fallback.
        super().__init__(broker, side, token=secrets.token_hex(32), port=port)
        self.auth_token = None
        self._context = context
        self._peer_fp = peer_fingerprint

    def _handle_client(self, conn, addr):
        try:
            conn.settimeout(2)
            if addr[0] != self.host:
                return
            with self._context.wrap_socket(conn, server_side=True) as secure:
                cert = secure.getpeercert(binary_form=True)
                if not cert or not hmac.compare_digest(fingerprint(cert), self._peer_fp):
                    return
                count = int.from_bytes(_read_exact(secure, 4), "big")
                response = _reject()
                if 0 < count <= MAX_FRAME:
                    frame = json.loads(_read_exact(secure, count).decode("utf-8"),
                                       object_pairs_hook=_unique_pairs)
                    if type(frame) is dict and frame.get("protocol_version") == PROTOCOL_VERSION:
                        payload = {k: v for k,v in frame.items() if k != "protocol_version"}
                        response = self._broker.handle(self._side, payload)
                data = json.dumps(response, separators=(",", ":")).encode()
                if len(data) <= MAX_RESPONSE:
                    secure.sendall(len(data).to_bytes(4,"big")+data)
        except (OSError, ValueError, EOFError, UnicodeError, TypeError):
            pass # Never expose raw data, certificates, tracebacks or handshake errors.
        finally:
            conn.close()
            self._slots.release()

def open_tls_pair(broker, context, a_fingerprint, b_fingerprint):
    if a_fingerprint == b_fingerprint:
        raise ValueError("two separate peer certificates required")
    a=TLSAirlockServer(broker,SIDES[0],context,a_fingerprint)
    b=TLSAirlockServer(broker,SIDES[1],context,b_fingerprint)
    try:
        a.start()
        b.start()
    except Exception:
        a.stop()
        b.stop()
        raise
    return a,b

def send_tls(host, port, payload, context, *, server_hostname, timeout=5):
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise ValueError("server certificate and hostname verification required")
    if type(payload) is not dict or "protocol_version" in payload or "auth_token" in payload:
        raise ValueError("untrusted framing fields")
    data=json.dumps({**payload,"protocol_version":PROTOCOL_VERSION},separators=(",",":")).encode()
    if len(data)>MAX_FRAME:
        raise ValueError("frame too large")
    with socket.create_connection((host,port),timeout=timeout) as conn:
        with context.wrap_socket(conn,server_hostname=server_hostname) as secure:
            secure.sendall(len(data).to_bytes(4,"big")+data)
            count=int.from_bytes(_read_exact(secure,4),"big")
            if not 0<count<=MAX_RESPONSE:
                raise ValueError("response too large")
            return json.loads(_read_exact(secure,count).decode("utf-8"),
                              object_pairs_hook=_unique_pairs)
