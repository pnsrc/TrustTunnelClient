# FireTunnel для macOS

Нативное окно SwiftUI, сетевое ядро OpenFlux Direct линкуется из Rust
статически. На macOS 26 включено системное Liquid Glass. На macOS 15
приложение использует системную полупрозрачную подложку вместо Liquid Glass.

Введите адрес с портом и общий ключ сервера. Контекст необязателен.
После подключения в нужной программе вручную задайте SOCKS5
`127.0.0.1:1081`. Эта сборка не меняет системные настройки сети. Она
поддерживает TCP к IPv4-адресам, но пока не поддерживает UDP, DNS по
туннелю, адреса-имена в запросах SOCKS5, TUN или TrustTunnel.

Сборка из корня репозитория: `./liquid-macos/build.sh`. Нужны Xcode с
macOS 26 SDK и Rust 1.95.0. На Mac с Apple Silicon скрипт собирает arm64.
Архивы из CI подписаны ad hoc, но не нотарифицированы. Для обычного
распространения потребуется подпись Developer ID и нотарификация;
не отключайте Gatekeeper. Лицензия GPL-3.0-or-later находится внутри
FireTunnel.app; полный исходный код в этом репозитории.

## 0.3: TrustTunnel
Choose **TrustTunnel** in the protocol selector. Connection details stay in
the UI process and the Rust core handles the authenticated TLS connection.
See the [shared settings and limits](../native-ui/README.md).
