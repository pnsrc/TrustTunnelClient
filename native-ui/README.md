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

## 0.4: profiles from the FireTunnel dashboard

Choose **Кабинет** in either desktop app. Paste a `firetunnel://enroll?url=…`
or HTTPS enrollment link and explicitly click the enrollment button. This
registers this installation as its own device, using a stable random
installation ID. No request goes to a hard-coded enrollment host. The request
uses the Android contract (HTTPS POST with `fingerprint` and `name`, TOML in
the successful response). Redirects are not followed.

Select the imported profile and connect from the same panel. Saved profiles
are checked on startup, before connecting and about every 30 minutes while
the app is open. An explicit refresh is available; requests for the same
profile are spaced at least a minute apart. A 403/404 removes the local
profile and stops the connection only when that profile owns it. Rate
limiting and temporary failure leave the last valid profile intact.

The links and TOML are stored encrypted with a key in Windows Credential
Manager or the macOS Keychain. Links, usernames and passwords are not listed
in status snapshots or logs. **Удалить локально** does not revoke a device in
the dashboard. Use the dashboard if you intend to revoke it server-side.

Supports profiles that can run with the current native TrustTunnel HTTP/2
TCP core. Profiles requiring HTTP/3 or a custom ClientHello authentication
key are reported as unsupported. This release adds clipboard import; it
does not register the deep-link scheme with Windows or provide a QR scanner.
