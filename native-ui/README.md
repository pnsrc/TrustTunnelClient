# FireTunnel Desktop

Native front ends for the same in-process Rust OpenFlux Direct tunnel.

| Platform | Interface | Rust linkage |
|---|---|---|
| Windows x64 | WinUI 3 and the Windows App SDK | `openflux_rust.dll` loaded inside the app |
| macOS | SwiftUI and Liquid Glass on macOS 26 | Rust compiled into the app |

No Electron, Qt or external Go engine. The client can use an existing OpenFlux
Direct TCP exit. The two apps use the same Rust logic and do not install a
network driver or change your operating system's proxy settings.

## Connecting

Use the exit address and port, the shared hex key, and the optional context
from the exit's configuration. After it connects, use SOCKS5
`127.0.0.1:1081` in the program that needs it. In this version SOCKS5 accepts
IPv4 TCP destinations only. System VPN, remote DNS, UDP, document-based
carriers and TrustTunnel are not included.

The front ends call the Rust [C ABI](../openflux-rust/include/firetunnel.h).
Rust controls the session state. The UI does not report “Connected” until
OpenFlux authenticates the peer. Neither frontend needs a separate tunnel
executable. The existing Win32 demo remains separate.
