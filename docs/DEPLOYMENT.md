# Local deployment and future cloud cutover

## Single-host local lab

The runnable lab uses five containers: broker, authd, gated, a namespace donor
for the home side, and an unprivileged backend TCP relay. Ephemeral initializers
configure WireGuard; they exit before normal operation. The broker alone keeps
`NET_ADMIN`, scoped to its network namespace. The public daemons have separate
UIDs, no capabilities, bounded process/memory resources, read-only roots, and
`no-new-privileges`.
UID-specific output rules allow authd only established replies and allow
gated new TCP connections only to the configured private backend endpoint.

The path is:

```text
client -- HTTPS + pinned TLS/proof --> gateway namespace
       -- WireGuard UDP through private Docker network --> home namespace
       -- private TCP --> existing Minecraft listener
```

TCP 52766 and HTTPS 52767 are published on the lab host. UDP 51820 is **not**
published; it is only the local tunnel transport. This is a topology/function
test, not a measurement of cloud routing or NAT traversal.

`deploy/lab.sh up` creates/recreates only its `mcgate-*` containers and the
`mcgate-lab` network. It preserves `.local/runtime`, certificates, registry,
keys and enrollments. Only the lab network namespace gets a firewall table.
No host firewall rules, SSH settings, current game listener, game world or
Minecraft account policy are modified.

The existing game endpoint remains accessible for comparison. Before a real
cutover, remove that bypass or constrain it to the WireGuard path. This lab
does not claim that its gate is the exclusive path to the game server.

## Admin operations

```sh
./deploy/lab.sh status
./deploy/lab.sh enroll <public-enrollment-file>
./deploy/lab.sh revoke <client-id>
docker logs --tail 30 mcgate-broker
./deploy/lab.sh down
```

Admin helpers mount the registry read/write only for the explicit command.
The running broker sees it read-only; authd/gated never see it. Public
enrollment files contain a public key and random client ID, no private key.

Generate a certificate pin locally from the public leaf certificate:

```sh
openssl x509 -in <gateway-certificate.pem> -outform DER | sha256sum
```

The daemon logs report role, fixed operation, decision and a bounded reason.
They do not include signatures, nonces, contracts or private keys. Keep actual
operator test logs under `.local/`, outside version control.

## Diagnostics

`mcgate security-probe` exercises an admitted-IP attacker, invalid signatures,
connection-proof replay and a forged source-IP field. It must target your own
test gateway. `mcgate ipc-denial --socket <game-role-socket>` can be run as the
auth UID to verify that kernel peer credentials reject the wrong role.

Inspect nftables/WireGuard through a short-lived diagnostics container in the
broker namespace, with `NET_ADMIN` only there. Do not add the capability to
authd or gated for convenience. Do not inspect or publish private tunnel keys.

## Before moving to AWS

AWS deployment is deliberately not automated or performed by the local lab.
Review these steps as a separate deployment:

1. Put the gateway in a suitable region with a stable public address and DNS.
2. Replace the local tunnel pair with an outbound-initiated home-to-cloud
   WireGuard peer pair. Keep narrow `AllowedIPs`, suitable MTU and NAT keepalive.
3. Use a real publicly trusted auth certificate, plus a separately provisioned
   and pinned game TLS certificate. Plan pin rotation before enabling users.
4. Make the game backend reachable only from the private tunnel. Preserve SSH
   access on a distinct administrative policy while changing firewall rules.
5. Enable normal Minecraft account authentication and plan any required
   offline-to-online player UUID migration. Device keys alone do not bind
   gameplay names to Minecraft account ownership.
6. Complete live IPv6 parity before advertising any IPv6 records/listeners;
   otherwise keep this release IPv4-only.
7. Run security/failure tests again across the real WAN path and load test
   concurrent joins. Measure traffic charges, bandwidth limits, RTT and loss.
8. Add supervised boot ordering, health checks, external monitoring, recovery,
   audit review and a clear incident/revocation procedure.

The root CA private key, registry, per-client private keys and WireGuard
private keys must never be copied to a public source repository or into a
client distributable. The auth and game leaf private keys belong only to their
respective services. No AWS credentials are needed to run this lab.
