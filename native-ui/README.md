# FireTunnel Desktop 0.3.0

Native Windows WinUI 3 and macOS SwiftUI interfaces share one in-process Rust
core. This is a separate development build, with no Go, Qt or external tunnel
client required. The Figma project is not part of this software update.

| Profile | Implementation | Incoming traffic |
|---|---|---|
| OpenFlux Direct | Authenticated OpenFlux v0.18 negotiation over direct TCP | SOCKS5 TCP to IPv4 addresses |
| TrustTunnel · HTTP/2 | TLS, HTTP/2 CONNECT and TrustTunnel health checks | SOCKS5 TCP to domains, IPv4 and IPv6; target names are sent to the endpoint |

For **TrustTunnel**, enter the server address including its port, username and
password. The advanced panel has the certificate's hostname (defaults to the
host portion of the server address), optional custom SNI, and an optional path
to a public PEM certificate or CA. Use the certificate hostname explicitly when
the server address is an IP but the certificate identifies a domain. A custom
SNI does not change the certificate name checked by the client. The certificate
chain and name checks cannot be disabled. Passwords and keys are not saved by
these interfaces.

Both modes listen at `127.0.0.1:1081` while connected. Configure each app that
needs the proxy. Use the SOCKS5 remote DNS option for TrustTunnel if the app
has one. System VPN/TUN, OpenVPN/TAP integration, TrustTunnel UDP/QUIC/HTTP3,
ICMP, browser-like TLS fingerprints, and document-based OpenFlux carriers
are not implemented here.

Windows uses the [same Rust C ABI](../openflux-rust/include/firetunnel.h) via
a DLL; on macOS the core is statically linked. The Mac build has a development
signature, not Apple notarization. This does not replace the Qt client or
Android app.
