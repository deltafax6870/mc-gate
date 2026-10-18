# Third-party software and original authors

MC Gate's own source is MIT-licensed. The Go binary links these dependencies;
their license texts are included under `licenses/`. `go.sum` pins dependency
content and `go.mod` records versions.

| Dependency / original project | License |
| --- | --- |
| [Go standard library — The Go Authors](https://go.dev/) | BSD-3-Clause |
| [google/nftables — Google and contributors](https://github.com/google/nftables) | Apache-2.0 |
| [mdlayher/netlink — Matt Layher and contributors](https://github.com/mdlayher/netlink) | MIT |
| [mdlayher/socket — Matt Layher and contributors](https://github.com/mdlayher/socket) | MIT |
| [golang.org/x/sys — The Go Authors](https://pkg.go.dev/golang.org/x/sys) | BSD-3-Clause |
| [golang.org/x/net — The Go Authors](https://pkg.go.dev/golang.org/x/net) | BSD-3-Clause |
| [golang.org/x/sync — The Go Authors](https://pkg.go.dev/golang.org/x/sync) | BSD-3-Clause |
| [google/go-cmp — Google and contributors](https://github.com/google/go-cmp) | BSD-3-Clause |

The client mod does not bundle these runtime/build inputs. Minecraft and its
loaders provide them; their original projects and licenses remain applicable:

- [Minecraft — Mojang/Microsoft](https://www.minecraft.net/) (proprietary;
  downloaded only as a build input, never included in the mod).
- [Fabric Loader — FabricMC](https://github.com/FabricMC/fabric-loader)
  (Apache-2.0).
- [NeoForge/FML — NeoForged](https://github.com/neoforged/FancyModLoader)
  (LGPL-2.1).
- [Mixin — SpongePowered](https://github.com/SpongePowered/Mixin) (MIT).
- [Netty — The Netty Project](https://netty.io/) (Apache-2.0).
- [Gson — Google and contributors](https://github.com/google/gson)
  (Apache-2.0).

The Linux lab runtime installs distro packages for
[WireGuard — Jason A. Donenfeld and contributors](https://www.wireguard.com/),
[nftables — the Netfilter project](https://netfilter.org/projects/nftables/),
iproute2, and CA certificates. The container package manager retains their
license/copyright notices. These tools are not copied into the client mod.
