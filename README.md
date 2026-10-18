# MC Gate

A development-stage identity gate for Minecraft Java Edition. Each approved
device has its own Ed25519 key. HTTPS challenge-response grants a bounded
lease; nftables admits that source address; a separate TLS game gateway then
requires a fresh key proof for **every** TCP connection before contacting the
Minecraft backend. The IP rule alone never authenticates a player.

This repository contains a working Linux lab, Go services and CLI, and client
adapters for **Minecraft 26.1.2 Fabric and NeoForge**. It has not received an
independent security audit. Do not treat the local lab as a production cutover.

## Components

| Component | Authority |
| --- | --- |
| `authd` | TLS HTTP parsing and passing accepted TCP descriptors; no capabilities or registry access |
| `broker` | Independent Ed25519 verification, peer credentials, socket provenance, challenges, lease ledger, fixed nftables operations |
| `gated` | Pinned TLS endpoint, fresh per-connection proof, byte relay after approval; no firewall capabilities |
| client mod | Private device key, explicit enrollment export, HTTPS leases and background renewal, version-specific Netty handshake |
| local tunnel lab | Two WireGuard interfaces in separate Docker network namespaces, then a private relay to an existing game server |

The daemons use Go's TLS and Ed25519 implementations, not hand-written
cryptography. nftables is programmed using netlink, without a shell-command
endpoint. The broker has `NET_ADMIN` only inside its dedicated lab namespace.
The other services have no Linux capabilities and use read-only filesystems.

## Build

Requirements: Go 1.26+, Python 3, and JDK 25+ for the client.

```sh
make test build
JAVA_HOME=<jdk-directory> make client
```

Outputs:

- `bin/mcgate`: Linux server/client/admin CLI.
- `client/build/mcgate-fabric-26.1.2-0.1.0.jar`
- `client/build/mcgate-neoforge-26.1.2-0.1.0.jar`

The client build downloads official unobfuscated 26.1.2 game and loader inputs.
It does not redistribute Minecraft, loader, Gson, Mixin, or Netty classes in
the mod JAR. See `client/build/inputs.json` for the exact downloaded inputs.

## Run the local lab

The lab leaves your existing game listener available for comparison. Its new
game entry is TCP **52766**, auth is HTTPS **52767**, and its private tunnel
uses the illustrative `10.77.0.0/30` subnet. It changes only its own Docker
namespace firewall. It neither contacts AWS nor changes the host firewall.

```sh
make build
./deploy/lab.sh build
MCGATE_TLS_HOST=<gateway-hostname-or-LAN-IP> \
MCGATE_BACKEND=<existing-private-game-host>:<port> ./deploy/lab.sh up
./deploy/lab.sh status
```

The HTTPS server and game gateway have **different** TLS private keys. Clients
trust the lab CA and separately pin the game certificate. Local PKI, tunnel
keys, approved-key registry and runtime files live under `.local/runtime/`.
Never publish that directory. The broker deliberately discards all challenges
and leases on restart and clears its nftables table; clients must reauthorize.

`lab.sh up` is idempotent for its named lab resources and recreates the whole
network stack. Run it after reboot when testing; automatic boot integration is
not installed by this lab. `lab.sh down` removes only the named lab containers.

## Enroll a client

The mod creates `config/mcgate/identity.json` with owner-only permissions and
exports `enrollment.public.json`. Share only the public enrollment file with
the administrator. Install `server.json` and `ca.pem` from the administrator
into the same directory. The administrator approves a key with:

```sh
./deploy/lab.sh enroll <public-enrollment-file>
./deploy/lab.sh revoke <client-id>
```

The standalone CLI can generate the same key format:

```sh
bin/mcgate keygen --identity .local/identity.json
```

Client `server.json` example (replace placeholders; certificate pin is SHA-256
of the DER-encoded gateway certificate, lowercase hex):

```json
{
  "server_id": "mcgate-lab",
  "protected_host": "mcgate.example.net",
  "protected_port": 52766,
  "auth_url": "https://mcgate.example.net:52767",
  "gateway": "mcgate.example.net:52766",
  "ca_file": "ca.pem",
  "duration_seconds": 14400,
  "gateway_certificate_sha256": "<gateway-certificate-DER-SHA256>"
}
```

Only the exact configured hostname and port use the mod's gateway adapter.
Other servers follow Minecraft's normal connection path. There is no global
OS TCP hook and no local TCP proxy listener in the client mod. The optional
CLI `proxy` subcommand is a debugging tool for a trusted single-user machine.

## Verify

```sh
bin/mcgate probe --config .local/client.json --identity .local/identity.json
```

This traverses HTTPS, Unix descriptor passing, independent authorization,
nftables, pinned game TLS, per-flow proof, WireGuard, and Minecraft's status
protocol. `ProtocolProbe` and `NettyProbe` in the client source exercise the
Java protocol and exact Netty TLS/proof handler independently of a game GUI.

The unit/integration suite tests signatures, nonce replay, socket binding,
lease expiry, registry revocation, overlong leases, same-address identities,
unconfirmed firewall updates, late completion, strict parsing, credentialed
IPC, TLS and backend isolation. A successful status probe does not establish
that an interactive modded login has been tested. Record that separately.

## Before a public deployment

See [SECURITY.md](SECURITY.md), [protocol](docs/PROTOCOL.md) and
[deployment](docs/DEPLOYMENT.md). The existing backend must no longer have an
unprotected public route. Use normal Minecraft account authentication;
device enrollment does not prove ownership of a Minecraft username. The lab
does not change `online-mode` or migrate player UUID data.

AWS deployment remains a separate step: no AWS credentials, account IDs,
machines, instance creation, or public DNS changes are part of this lab.
