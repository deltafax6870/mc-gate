# Protocol v1

## Enrollment and policy

An administrator explicitly approves an Ed25519 public key and its device ID.
No enrollment endpoint grants approval. The daemon never receives the private
key. The default maximum lease is 14,400 seconds. Broker restarts invalidate
all in-memory leases and challenges rather than restoring wall-clock timers.

JSON uses exact, case-sensitive field names; unknown and duplicate fields,
trailing JSON, nesting above 16, and messages above 8,192 bytes are rejected.
The algorithm is fixed to Ed25519 for v1. There is no caller-supplied source IP,
authorization flag, executable, firewall expression, table, set or deadline.

## Auth HTTPS

TLS 1.3 with normal hostname/certificate verification; no redirects. POST only:

- `/v1/challenges`: operation `contract.challenge`.
- `/v1/contracts`: operation `contract.request`.

Both carry `protocol_version`, random non-secret `request_id`, `client_id`,
`server_id` and `requested_duration_seconds`. The request operation also
carries `challenge_id` and the base64url `signature` (unpadded).

The broker generates the nonce, challenge ID and transcript, expires it in
30 seconds, and validates the exact source socket supplied by authd. A proof
attempt consumes its challenge. A successful confirmed firewall update
creates a random contract ID. The response contains `duration_seconds` and
`renew_after_seconds` (75% of the duration).

Identical successful contract-request retries return the original response
without extending the lease. Reusing a request ID with different content is
denied. Challenge retries may create another bounded challenge and cannot
grant admission. Game proofs are never replay-cached. A successful renewal
gives older same-device leases a 30-second overlap for in-flight connections;
at most eight outstanding leases per identity are allowed.

## Canonical signature transcript

All lengths are unsigned 32-bit **big-endian**. Ten UTF-8 strings, each preceded
by its byte length, appear in this exact order:

1. Domain separator `mc-gate/v1`.
2. Proof operation: `contract.request` or `game.prove`.
3. Server ID.
4. Client ID.
5. Contract ID (empty for lease requests).
6. Broker-generated random nonce.
7. Broker-observed canonical source IP.
8. Actual local listener endpoint, `#`, and connection cookie (`0` for HTTPS).
9. Broker challenge ID.
10. Challenge request ID.

An unsigned 32-bit big-endian requested duration follows (zero for game proof).
Clients verify all locally known context fields before signing. They do not
sign arbitrary JSON provided by a frontend. HTTPS challenges are source-IP
bound but may span two HTTP TCP connections. Game challenges are additionally
bound to the kernel `SO_COOKIE` of the actual accepted TCP flow.

## Broker IPC

Two `AF_UNIX/SOCK_SEQPACKET` sockets: auth and game roles. Messages contain the
same JSON envelope plus **exactly one** accepted TCP descriptor in `SCM_RIGHTS`.
The broker checks `SO_PEERCRED` against the dedicated role UID before parsing.
It checks `SO_TYPE`, `SO_PROTOCOL`, `SO_NETNS_COOKIE`, `getpeername`, and
`getsockname`; a different listener or caller-provided source field cannot
substitute for kernel provenance. Descriptors are closed on every path.

The caller has a 500 ms connect limit, 500 ms send wait and a receive wait of
at most 500 ms or the remaining 1 s transaction budget. The broker independently
limits processing to 250 ms, checks whether the IPC caller disconnected before
commit and before issuing success, and uses a 200 ms netlink ACK deadline.
Scheduling and filesystem stalls can exceed a target; they cannot turn an
expired transaction into a client-visible success. Queues are bounded at 64,
accepted IPC workers at 64 per role, and wire messages at 8 KiB.

Only fixed nftables operations exist: initialize the dedicated table and
replace admission sets atomically from the lease ledger. A failed/ambiguous
ACK mints no lease and triggers reconciliation. The game proof is still the
final authorization check if a stale coarse admission element remains.

## Game connection

1. A current HTTPS lease admits the source IP through nftables.
2. Client establishes TLS 1.3 to `gated`; verifies the CA, hostname and the
   gateway certificate's SHA-256 DER pin. The gateway has a distinct leaf key
   that is not mounted into authd.
3. Within TLS, each message is a 4-byte big-endian length followed by bounded
   JSON. Client sends `game.challenge` with the contract and client IDs.
4. Broker checks the lease/registry and returns a fresh signed-context
   challenge. Client validates context and signs it.
5. Client sends `game.prove`. Gateway requires its challenge ID to match this
   connection, then broker verifies the key, nonce, lease, IP and socket cookie.
6. Only after success does the gateway dial the private backend and send
   `{"ok":true}`. The remaining decrypted stream is transparently relayed.

Unauthenticated connections have a 5-second whole TLS/proof deadline. There is
no per-Minecraft-packet signature. Authenticated traffic remains protected by
client-to-gateway TLS and gateway-to-backend WireGuard. Global game connection
count is bounded. Lease expiry normally affects new connections only.

## Client adapters

Fabric and NeoForge share the transport. The resolver Mixin recognizes only
the configured hostname/port and gets a lease before attempting gated TCP.
A tagged socket address marks the associated Minecraft `Connection` instance.
Its channel initializer installs TLS and the proof handler before Minecraft's
frame codec. `channelActive` and bounded outbound data are held until proof
success, then ordinary Minecraft handling resumes. The client mod opens no
local listener. Other servers follow the normal resolver/pipeline path.

Minecraft 26.1.2 is unobfuscated; no remapping of these specific target names is
performed. Other Minecraft releases require checking the signatures and
channel-initialization ordering again, not just changing metadata.
