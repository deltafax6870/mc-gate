# Contributing

Run `make test build` and `JAVA_HOME=<jdk-25-or-newer> make client` before a
review. Tests for security decisions must demonstrate a denied path as well as
a successful path; do not replace broker decisions with frontend assertions.

Never add an API that accepts shell commands, executable names, arbitrary
nftables expressions, caller-supplied authorization, or a client-claimed source
IP. A source-address entry is not a device identity. Each game connection must
continue to require a fresh independently verified proof.

Keep local runtime data, credentials, generated certificates, logs, deployment
addresses, personal paths and scratch notes under ignored local directories.
Before committing, review `git diff --cached` and scan for identifying data and
secrets. Before pushing, inspect the entire outgoing range as well. Do not
ignore normal README/security/protocol documentation to hide privacy problems.

Changes to supported Minecraft versions must test the connection Mixins under
the actual loader, not just compile against a different game JAR. Document
which GUI login, world join, other-server regression and transport failure
tests were actually performed.
