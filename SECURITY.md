# Security model and development limitations

MC Gate is a prototype for review and controlled testing, not an audited
production access-control appliance. Report vulnerabilities privately to the
maintainers before publishing exploit material; a public contact will be
added when the project is published.

## Trust boundaries

- An attacker controlling `authd` still needs an approved device signature.
  `authd` cannot read or write the approved-key registry, reach a privileged
  shell endpoint, or use a gateway-only broker operation.
- `SO_PEERCRED` identifies the caller UID; it does not certify the caller's
  message. The broker validates every proof independently.
- `SCM_RIGHTS` passes the accepted TCP socket. The broker checks socket type,
  protocol, network namespace cookie, actual peer address, and expected local
  listener address/port. Claimed source-address fields are not part of the API.
- Distinct broker sockets and caller UIDs constrain the auth and game roles.
- Namespace-local egress rules deny all new IP connections from authd's UID;
  it can only reply on established HTTPS flows. The gateway UID may open new
  TCP connections only to its configured numeric private backend. Sharing a
  network namespace therefore does not give authd a direct-backend bypass.
- A coarse IP entry allows a TCP handshake to `gated`, never a backend dial.
  Another approved or unapproved device behind the same NAT still needs its
  own valid lease and a fresh signature. Game proofs are never replay-cached.
- The game connection uses TLS 1.3 and a certificate pin distinct from authd's
  certificate. The device proof is exchanged inside this authenticated
  channel. Minecraft bytes are forwarded only after proof verification.
- The broker's `NET_ADMIN` capability is broad within its namespace. Its small
  fixed nftables code path is a code boundary, and the separate network
  namespace is the OS boundary. Do not run the broker in the host namespace.

## Leases and failures

Leases/challenges use process-monotonic deadlines. Wire requests contain no
caller-controlled deadline. Challenges expire within 30 seconds and every
proof attempt consumes the challenge. Lease requests cannot exceed policy.
Every game proof checks current registry approval and contract freshness.
Existing authenticated streams remain established on expiry/revocation by
default; revocation blocks new connections and reconciliation removes coarse
admission within five seconds if no other live lease needs that address.

The caller's IPC connect/send/read waits and overall deadline are bounded;
the broker has its own processing budget, a bounded queue, connection limits,
rate limits, strict 8 KiB messages and 200 ms netlink ACK deadlines. On an
unconfirmed firewall update or a deadline crossed during commit, no lease is
minted. Kernel admission is reconstructed from the authoritative ledger.
If that reconciliation itself fails, a stale IP entry can persist until its
kernel timeout; the independent game proof still fails closed.

Restart invalidates all leases/challenges and clears kernel admission. The
registry alone persists. This avoids restoring expired challenges after clock
changes. Clients refresh independently of gameplay and retain a previous
valid lease during a transient renewal failure.

## Known limits requiring review

- No independent audit, fuzzing campaign, penetration test, or public scale
  test has been performed. Numeric timing targets are not real-time guarantees.
- Linux only; lab uses IPv4 listeners. IPv6 set encoding exists but IPv6 public
  exposure is deliberately disabled pending live parity tests.
- The transparent gateway does not bind a device to a Minecraft account UUID.
  `minecraft_account_uuid` in enrollment is reserved metadata, not enforcement.
  Keep the backend's normal account authentication enabled in production.
  Offline-mode backends permit an enrolled device to choose an offline name.
- Local device compromise, key copying, voluntary key/proxy sharing, and
  denial of service by an enrolled user are not solved by a client mod.
- The local lab deliberately preserves an existing backend endpoint for
  regression testing. It must not be advertised as the exclusive secure route.
- The local WireGuard tunnel tests encryption and routing on one host, not WAN
  latency, cloud availability, CGNAT traversal between sites, or AWS costs.
- Active game sessions are not force-disconnected when their device is revoked.
- The backend sees the tunnel relay's source address. Original player IPs are
  not injected into Minecraft's stream; backend IP bans/throttles can affect
  multiple gateway users. This release does not add PROXY protocol support.
- TLS certificate rotation requires distributing a new pin and trusted CA
  before switching certificates. There is no automatic trust-on-first-use.
- Docker administrators and host root can read all runtime secrets and alter
  every service. One-shot initialization/admin helpers have additional file
  capabilities; they are not accessible through the public services.

## Source hygiene

Never commit runtime registries, private keys, certificates, local identity
files, real network addresses, account identifiers, logs, or deployment notes.
`.local/`, keys, artifacts and local credentials are ignored. Review staged
changes and the entire outgoing commit range before publishing. Normal
documentation remains tracked.
