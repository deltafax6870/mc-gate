# Validation record — 2026-10-18

This records the initial controlled local-lab run. No AWS machine, public DNS,
router, or host firewall was modified. Actual endpoint addresses, device IDs,
logs and private deployment files are intentionally absent from this report.

| Check | Result |
| --- | --- |
| Go unit/integration suite with race detector and `go vet` | Passed |
| Repeated race-enabled gate suite (10 runs) | Passed after fixing test listener-readiness ordering |
| Fabric and NeoForge 26.1.2 mod builds | Passed |
| Go authenticated Minecraft status through the full lab | Passed |
| Java TLS/Ed25519 protocol status probe | Passed |
| Exact Netty TLS/proof handler status probe | Passed |
| Real NeoForge 26.1.2 client with gameplay mods joined the modded world via the gateway | Passed; server logged join, client received advancements/chunk rendering data |
| Same client mod, normal direct game-port connection | Passed; protected-port-only interception verified |
| Live local WireGuard peer handshake and game-data transfer | Passed |
| nftables drops game TCP before any source lease | Passed |
| Unenrolled key cannot get an HTTPS lease | Passed |
| Different identity behind an admitted source address cannot use a stolen contract ID | Passed |
| Forged game signature | Rejected |
| Replay of a valid proof on a second connection | Rejected |
| Caller-supplied source-IP API field | Rejected |
| Wrong pinned game certificate | Rejected |
| Explicit registry revocation while the same IP remains admitted | New lease rejected; old-lease rejection also covered in broker tests |
| auth UID calling game-role socket, and reverse | Kernel peer-credential checks rejected both |
| authd nftables capability and registry access | No capability; registry not mounted |
| authd direct dial to WireGuard backend or original game listener | Blocked by namespace-local UID egress rules |
| gated dial to configured WireGuard backend | Allowed |
| gated dial to alternate backend | Blocked |
| Valid signed request while broker is paused | HTTP 503, never success; typical local round trips approximately 0.5–0.6 seconds, with one 2.1-second end-to-end TLS/network outlier |
| Existing IP admission and lease while broker is paused | New game connection rejected |
| Broker resumes after caller timed out | Queued work produces no late authorization after the caller disconnected |
| Broker retains a duplicate accepted TCP descriptor | Gateway explicitly shuts down the denied socket; regression test passes within the IPC budget |
| Java automatic renewal with 30-second policy | New lease issued in background within 35-second test, no gameplay reconnect required |
| Concurrent client refresh | Passed after adding a bounded 30-second lease overlap |
| Strict certificate verification | Passed after adding explicit CA/leaf key identifiers |
| Source scan for deployment names, real local paths, private endpoint addresses and credential prefixes | Passed for distributable source; local runtime remains ignored |

The real game test used a dedicated offline test player and an isolated,
off-screen client directory. It did not use a player's account token. The lab
backend retains its existing account policy; this does not establish online
Minecraft account ownership or UUID binding. The client test used the loader's
Java 25 runtime; compiling the adapters with a newer JDK's `--release 25` is
supported, but loader runtime compatibility must be checked separately.

## Fixes found during implementation

- Mixin helpers must live outside the reserved Mixin package. Corrected and
  verified with an actual NeoForge client join.
- Concurrent same-device lease requests must not immediately invalidate a
  connection still starting with the previous lease. Added overlap and limits.
- Strict TLS clients require issuer-key identifiers in generated lab leaves.
- Wrong-UID Unix socket closure can appear as EOF or connection reset; the
  diagnostic recognizes both as rejection, not as successful processing.
- A public frontend sharing the WireGuard namespace must not have unrestricted
  TCP egress to the backend. Added UID-scoped output policy and live tests.
- Closing a descriptor alone does not terminate TCP while a stalled IPC peer
  retains an SCM_RIGHTS duplicate. Added explicit read/write shutdown and a
  descriptor-lifetime regression test.

## Not established by these tests

- Interactive Fabric gameplay against a Fabric server. The Fabric adapter
  compiles and shares the exercised transport; the current backend is NeoForge.
- IPv6 public deployment, WAN/CGNAT traversal between separate hosts, AWS
  routing/egress costs, high concurrent load or volumetric denial-of-service.
- Real kernel ACK-loss/late-commit fault injection. The core's ambiguous-result
  reconciliation is exercised with a simulated firewall implementation.
- Four-hour soak/renewal run, full crash/power-loss campaign, independent audit,
  or an exclusive protected route to the backend. The local direct listener is
  intentionally preserved for comparison and must be constrained at cutover.
