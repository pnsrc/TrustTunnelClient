# OpenFlux в FireTunnel

Ветка обновляет TrustTunnelClient до upstream commit `5ce6b672` и добавляет
отдельный профиль OpenFlux v0.18.0. Это параллельный режим, не каскад. Сервер
TrustTunnel и его профили не меняются. Доступны **direct** и **Яндекс Документы** как дополнительный транспорт
OpenFlux. Переключение между OpenFlux и TrustTunnel остаётся ручным.

## Выходной узел

На своём сервере скачайте бинарник под нужную архитектуру из
[OpenFlux v0.18.0](https://github.com/OpenFluxTeam/OpenFlux/releases/tag/v0.18.0).
Сверьте SHA-256 с GitHub, дайте бинарнику право запуска и поместите его под
именем `openflux`. Не используйте ранее опубликованные пароли вместо ключа.
Отдельный TCP-порт 8445 можно открыть только на тестовом узле; измените его,
если он занят. Выход L4 запускается без root.

```sh
umask 077
# Только при первом создании ключа; не перезаписывайте его при перезапуске.
(set -C; openssl rand -hex 32 > openflux.key)
./openflux --role=exit --mode=l4 --transports=direct:100 --negotiate \
  --direct-listen=0.0.0.0:8445 --encryption-key-file=./openflux.key
```

Перенесите ключ на свои устройства защищённо. Не отправляйте его в чат и не
коммитьте в Git. Для первого прогона достаточно одного клиента за раз; это
не настройка общего коммерческого шлюза. Если заблокирован сам IP/порт,
режим direct не поможет. В таком случае можно указать в профиле ссылку на
свой Яндекс Документ с правом редактирования на обеих сторонах. Передайте ссылку на выходе через отдельный файл `exit.conf` с правами
`0600`, чтобы ссылка не отображалась в аргументах процесса:

```ini
[Interface]
Role = exit
Mode = l4
EncryptionKeyFile = openflux.key

[Transport "direct"]
Priority = 100
Listen = 0.0.0.0:8445

[Transport "yandex"]
Priority = 50
URL = https://docs.yandex.ru/edit/d/YOUR_OWN_DOCUMENT
```

Запуск: `./openflux --config=exit.conf` из каталога с ключом. Для режима
только через документ удалите секцию `[Transport "direct"]` и не указывайте
прямой адрес на клиенте. Не используйте чужие документы. Сценарий
через Яндекс здесь не прогонялся: нужны собственный документ и условия доступа
к нему. Если сервис требует отдельную авторизацию или CAPTCHA, FireTunnel
пока не проводит её автоматически.

## Android

В «Конфигурациях» добавьте «OpenFlux», укажите `сервер:8445` и ключ.
При необходимости укажите свою ссылку на Яндекс Документ. Затем выберите профиль на главной, нажмите
«Подключить» и дайте Android разрешение на VPN. Режим создаёт IPv4 TUN
после установления сеанса, направляет IPv4 и DNS в туннель. Само приложение
исключено из маршрута Android, чтобы не зациклить соединение с узлом.
IPv6 поверх OpenFlux в этой версии не заявлен.

Для сборки нужны Android SDK 35, NDK 28.1.13356709, Go 1.26.6, Python 3 и
обычные зависимости FireTunnel. Из корня репозитория:

```sh
git submodule update --init --recursive
scripts/build_openflux_android.sh
(cd trusttunnel-android && bash ./gradlew testDebugUnitTest assembleDebug)
```

Go AAR создаётся локально из закреплённого upstream; включён обязательный
аутентифицированный сеанс. APK, включающий OpenFlux, ещё не опубликован.
При распространении сборок с OpenFlux учтите GPL-3.0-or-later и предоставьте
соответствующие исходники, включая описанные здесь изменения моста.

## ПК (Qt)

В FireTunnel: `App → OpenFlux (SOCKS5)…`. Скачайте официальный бинарник
для macOS, Windows или Linux из указанного релиза и выберите его в окне.
Приложение сверяет SHA-256 и запускает проверенную локальную копию.
На macOS/Linux исходный скачанный файл исполнять вручную не обязательно.
Введите адрес и ключ, при необходимости добавьте свой Яндекс Документ. Нажмите «Подключить». Браузер или другое приложение
нужно направить на `SOCKS5 127.0.0.1:1081`; для curl:

```sh
curl --noproxy '' --proxy socks5h://127.0.0.1:1081 https://example.com/
```

Системные маршруты на ПК не меняются. При закрытии окна OpenFlux останавливается.
Ключ в настройках Qt не сохраняется. Профиль TrustTunnel нужно отключить
перед запуском OpenFlux. Qt-адаптер хранится в родительском репозитории и
подключается к закреплённой версии подмодуля на этапе CMake/CI.

## Повторить проверку

На Linux можно запустить тест с тем же официальным бинарником. Он поднимает
свой HTTP-стенд на loopback, проверяет передачу данных и неверный ключ,
останавливает выход и проверяет, что запрос не проходит напрямую:

```sh
python3 integrations/openflux/tests/direct_smoke.py /absolute/path/to/openflux
```

Тест не меняет системные маршруты и не использует сторонние аккаунты. Полный
прогон APK на устройстве, графического приложения для macOS/Windows и
доступности в сети пользователя остаётся отдельной проверкой.

### TrustTunnel TLS settings

The TrustTunnel profile constructor on Android and the desktop connection
wizard offer **Custom SNI** and **TLS profile**. An empty profile leaves the
core default (Chrome); a selected preset is stored in `[endpoint].tls_profile`.
This changes the TLS handshake, not device identifiers, system browser settings,
or OpenFlux. Certificate verification is independent of the selected preset.
OpenFlux direct TCP does not have a TLS SNI field.
