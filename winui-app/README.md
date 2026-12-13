# FireTunnel для Windows

Системный интерфейс **WinUI 3** с Mica. Движок OpenFlux Direct — библиотека Rust, которая загружается в процесс FireTunnel, без отдельного Go-процесса и без Qt/Electron. Ключ не сохраняется на диске.

## Как запустить

1. Распакуй ZIP целиком и запусти **FireTunnel.exe**.
2. Укажи адрес OpenFlux Direct с портом и общий hex-ключ сервера. Контекст меняй только если он настроен на сервере.
3. Подключись. Те приложения, которые должны использовать туннель, направь на SOCKS5 **127.0.0.1:1081**. Эта сборка поддерживает TCP к IPv4-адресам, без DNS через прокси и без системного VPN.
4. Чтобы остановить туннель, нажми **Отключиться**. Закрытие FireTunnel отключает прокси.

Проверка ключа идёт на стороне Rust-движка. Индикатор активного туннеля не включается до подтверждения сервера.

## Сборка

Windows x64, .NET SDK 8, Rust 1.95.0 и Visual Studio Build Tools с Windows SDK:

~~~PowerShell
cargo +1.95.0 build --release --locked --lib --manifest-path openflux-rust/Cargo.toml
$rust = (Resolve-Path "openflux-rust/target/release/openflux_rust.dll").Path
dotnet publish winui-app/FireTunnel.WinUI.csproj -c Release -r win-x64 -p:Platform=x64 -p:RustCore="$rust" --self-contained true
~~~

Портативная сборка включает Windows App SDK и .NET. Она заметно крупнее экспериментального одиночного Rust EXE; движок при этом остаётся компактной DLL. Не запускай EXE отдельно от папки.

## 0.3: TrustTunnel
Choose **TrustTunnel · HTTP/2** in the profile selector. Enter the endpoint,
username and password. Advanced fields accept a certificate hostname,
a custom SNI, and an optional path to a public PEM certificate or CA.
See the [shared settings and limits](../native-ui/README.md).

## Интерфейс 0.5.0

В широком окне профили остаются слева, а круглая кнопка подключения и
параметры выбранного профиля находятся справа. В узком окне кнопка «Профили»
возвращает к списку. Кнопка «+» открывает кабинет подписок. Журнал показывает
изменения состояния только до закрытия приложения; время активного сеанса
показывается после подключения. Системный VPN и измерение трафика сюда не
добавлены: по-прежнему используется локальный SOCKS5.
