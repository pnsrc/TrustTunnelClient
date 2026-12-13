# FireTunnel для Windows x64

Из GitHub Actions откройте успешный запуск **Windows Installer** и скачайте
артефакт **FireTunnel-Windows-x64**. Внутри два варианта: установщик
`FireTunnel-…-Setup.exe` и переносимый архив `FireTunnel-….zip`.
Архив нужно распаковать целиком, затем запустить `trusttunnel-qt.exe`.
Сборка не подписана. Не запускайте файл неизвестного происхождения;
контрольные суммы лежат рядом с пакетами.

Для TrustTunnel используйте обычный профиль. Для OpenFlux откройте
**App → OpenFlux (SOCKS5)…** и введите адрес сервера и общий ключ.
OpenFlux v0.18.0 включён: отдельно искать `.exe` не нужно.
Приложения, которые должны ходить через OpenFlux, настройте на
SOCKS5 `127.0.0.1:1081`. Этот режим не перенаправляет всю систему.
Для OpenFlux на выходном сервере нужна совместимая защищённая сессия
(`--negotiate`); старые режимы без неё не используются.

## Сборка

В GitHub Actions запускайте **Windows Installer**. Загрузки проверяются по
SHA-256; перед упаковкой запускается GUI со штатной Qt-платформой Windows и
проверяется обмен HTTP через локальный стенд OpenFlux: рабочий ключ, неверный
ключ и остановка сервера. Это не проверка TUN на физическом компьютере.

Для локальной сборки откройте x64 Developer PowerShell для VS 2022.
Понадобятся Qt 6.7.2 MSVC x64 (с `windeployqt` в PATH), Ninja, CMake 3.24+,
Python 3.13 с Conan 2.x и PyYAML, Rust из `rust-toolchain.toml`, Go 1.26.6,
NASM, Perl и NSIS. Затем из корня репозитория:

```powershell
git submodule update --init
./scripts/build_firetunnel_windows.ps1 -Version 0.13b-openflux
```

Повторная сборка: укажите новую папку через `-Output`, чтобы не перепутать
результаты. Выкладка на GitHub Releases идёт только по тегу `v*`, обычный
пуш создаёт артефакт Actions.
