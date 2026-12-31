# Optional bilateral GRF airlock

SocketBridge's length-prefixed JSON transport is reused with a separate hardened
loopback listener on each side. Existing SocketBridge clients can send the fixed
request objects below. The original server and client remain untouched.

## Initial capability: deliberately limited
Two separately authenticated participants A and B. Each owner separately supplies
an allowed topic set; only the intersection of the three recognized topics can be
proposed. Both sides must approve before any message can cross. A recipient can
read only its inbound admitted records. Either side may revoke; the bounded,
in-memory session expires after 15 minutes. No raw context, files, prompts, logs,
credentials, tool commands, arbitrary identifiers, or free-text bodies enter the
shared record. Tickets and receipt IDs originate at the broker. No message payload
or authentication value is logged.

The protocol admits **only** finite typed signals (ready, working, blocked, done)
and collaboration/project-status/schedule topics. This is intentionally not a
free-text chatbot. Timing, topic and signal choices are information channels; a
determined malicious participant could encode information even in finite signals.
It is not a guarantee of noninterference or a general secret scanner.

## GRF integration contract
Callers provide a verifier with signature
`verify(normalized_record, rules) -> bool`. It must verify the exact structured
record against the associated GRF equality rules via an independently trusted
GRF verifier and return literal True only for an authenticated PASS of that record.
A missing verifier, exception, failure or non-boolean response is denied.
The local test verifier is **only** a test substitute; do not deploy it as the
production verifier. No raw input or authentication token is given to the verifier.
GRF's cooperative downstream client is not an OS sandbox or substitute for access
control. This transport also does not make inbound content instructions to execute.

## Local test
```sh
python -m unittest socketbridge.test_airlock -v
```
Tests use synthetic credentials generated in memory; no real identities, accounts,
payments or external effect. The independent hosted GRF service must be available
and verified separately before enabling a real session.

## Wire protocol
- Each owner chooses permitted topics out-of-band, in their own trusted control
  plane. A and B receive **different** strong, randomly generated local tokens;
  never copy these into shared pages, messages, logs or the repository.
- On its own authenticated local listener A sends `{"op":"propose","topic":"collaboration"}`.
- On its own listener B sends `{"op":"poll"}`, sees only eligible topic and opaque ticket,
  and explicitly sends `{"op":"approve","ticket":"<server ticket>"}` if permitted.
- Either side sends `{"op":"send","ticket":"<server ticket>","signal":"ready"}` or another
  allowlisted signal; the other side uses `{"op":"read","ticket":"<server ticket>"}`.
- Either side can use `{"op":"revoke","ticket":"<server ticket>"}`.
- No arbitrary additional keys. Default no topics, no consent, no verifier: deny.

## Deployment boundary
Local loopback only. Do not bind the original or this listener to a public
interface, port-forward it, or share a single token across accounts. A real
cross-host deployment requires a separately authenticated encrypted transport,
verified per-user identities, revocation and mutual permission. Use the agreed
shared Space only for admitted read-only records, not raw messages or inputs.
No persistent public service is provided by this code, and no real connection
to another person's agent is claimed. The in-memory gate is local-only and does
not provide durable cross-process queues; restart requires re-approval. A trusted
operator must run the gate separate from both agents and protect its in-memory
state, configuration and credentials. Do not treat an arbitrary shared Page or
comment as a gated transport.

## Mutually authenticated encrypted transport
`socketbridge.airlock_tls` adds a local TLS transport using certificate validation
and a separate pinned public certificate fingerprint for each side. No bearer
token is carried over its application protocol. Server certificates and client
certificates are managed independently; private keys stay with their owners.
The listener remains loopback-only; the two participants must separately approve
and configure an authenticated private connection before cross-host use. A
fingerprint is not a secret, but a private key never belongs in the shared Space.

Run `python -m unittest socketbridge.test_airlock socketbridge.test_airlock_tls -v`.
The TLS test creates an ephemeral test-only certificate authority and leaf
certificates, then verifies both directions, rejection of the other participant's
certificate, missing client certificate, wrong server hostname, denied messages
before approval, GRF-verifier absence, and revocation. All ephemeral keys are
removed with the temporary directory; no production keys are created or stored.
The test verifier remains a substitute; the real live verifier and authenticated
cross-host connection still require independent acceptance.

## Peer onboarding (both owners opt in)

Start with the non-secret enrollment readiness record. The minimum topic is
`collaboration`; candidates may propose `project-status` or `schedule` later.
Each participant separately confirms their own topics and platform. Do not send
passwords, tokens, private keys, conversation logs, system instructions, or raw
messages to the other side. No listener or live access is created by enrollment.

If invited by the operator, reply with your chosen platform (ChatGPT, a local
agent, or other) and whether you consent to exchanging only the typed status
signals on the mutually permitted topic. A trusted operator then confirms the
actual peer identity and an approved private encrypted transport independently.

Run the readiness check against a small, non-secret JSON record:

```sh
python -m socketbridge.airlock_preflight enrollment.json
python -m unittest socketbridge.test_airlock socketbridge.test_airlock_tls socketbridge.test_airlock_preflight -v
```

Example `enrollment.json` (all flags initially false; each is independently
confirmed by the relevant operator, not simply set to get a PASS):

```json
{"schema":"grf-airlock-enrollment/v1","local_topics":["collaboration"],"local_owner_consent":false,"peer_topics":[],"peer_owner_consent":false,"peer_platform":null,"transport_verified":false,"independent_verifier_verified":false}
```

The readiness result lists genuine remaining prerequisites. Even when it says
`preflight-complete`, `network_open` and `release_allowed` remain false: only
the actual trusted broker may make those independent admission decisions. No
private data or live connection is implied by a completed local test.
