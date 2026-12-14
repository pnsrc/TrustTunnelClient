#!/usr/bin/env python3
"""Wire the tracked OpenFlux adapter into the pinned FireTunnel Qt submodule."""
from pathlib import Path
import shutil

root = Path(__file__).resolve().parents[1]
qt = root / "trusttunnel-qt"
target = qt / "src/ui/MainWindow.cpp"
changes = [
    ("#include <QProcess>", '#include <QProcess>\n#include "OpenFluxDialog.h"'),
    ('auto *appMenu = m_appMenu;', '''auto *appMenu = m_appMenu;
        auto *openFlux = appMenu->addAction(tr("OpenFlux (SOCKS5)…"));
        connect(openFlux, &QAction::triggered, this, [this] {
            const auto state = m_vpnClient->state();
            if (state != QtTrustTunnelClient::State::Disconnected && state != QtTrustTunnelClient::State::Error) {
                QMessageBox::information(this, tr("OpenFlux"), tr("Disconnect TrustTunnel first."));
                return;
            }
            OpenFluxDialog dialog(this);
            dialog.exec();
        });'''),
]
original = target.read_text(encoding="utf-8")
result = original
for old, new in changes:
    if new not in result:
        if result.count(old) != 1:
            raise SystemExit(f"Qt source changed: expected one anchor {old!r}")
        result = result.replace(old, new, 1)
shutil.copyfile(root / "integrations/openflux/desktop/OpenFluxDialog.h", qt / "src/ui/OpenFluxDialog.h")
if result != original:
    target.write_text(result, encoding="utf-8")

# The upstream core now takes explicit connection options. Preserve the fork's
# previous recovery behavior for both desktop entry points.
old = "connect(ag::TrustTunnelClient::AutoSetup{})"
new = "connect(ag::TrustTunnelClient::AutoSetup{}, {.fall_into_recovery = true})"
for unit in ("src/vpn/qt_trusttunnel_client.cpp", "src/vpn/helper_main.cpp"):
    path = qt / unit
    original = path.read_text(encoding="utf-8")
    if new not in original:
        if original.count(old) != 1:
            raise SystemExit(f"Qt connection API changed: {unit}")
        path.write_text(original.replace(old, new, 1), encoding="utf-8")


# Use the actual packaged GUI entry point for runtime dependency checks.
main = qt / "main.cpp"
original = main.read_text(encoding="utf-8")
result = original
for old, new in [
    ('#include <QIcon>', '#include <QIcon>\n#include <QAction>'),
    ('    return app.exec();', """    if (app.arguments().contains(QStringLiteral("--smoke-test"))) {
        app.processEvents();
        for (auto *action : w->findChildren<QAction *>()) {
            if (action->text().startsWith(QStringLiteral("OpenFlux (SOCKS5)"))) {
                delete w;
                return 0;
            }
        }
        delete w;
        return 2;
    }
    return app.exec();"""),
]:
    if new not in result:
        if result.count(old) != 1:
            raise SystemExit(f"Qt entry point changed: {old}")
        result = result.replace(old, new, 1)
if result != original:
    main.write_text(result, encoding="utf-8")

# Read macOS bundle assets from Resources, not the code directory.
for unit, old, new in [
    (
        "src/core/AppUiUtils.cpp",
        '        if (!QFile::exists(assetPath)) {',
        '        if (!QFile::exists(assetPath)) {\n'
        '            assetPath = QCoreApplication::applicationDirPath() + "/../Resources/assets/logo.png";\n'
        '        }\n'
        '        if (!QFile::exists(assetPath)) {',
    ),
    (
        "src/core/ConfigInspector.cpp",
        '    QStringList candidates = {\n            QCoreApplication::applicationDirPath()',
        '    QStringList candidates = {\n'
        '            QCoreApplication::applicationDirPath() + "/../Resources/assets/LICENSE",\n'
        '            QCoreApplication::applicationDirPath()',
    ),
]:
    path = qt / unit
    original = path.read_text(encoding="utf-8")
    if new not in original:
        if original.count(old) != 1:
            raise SystemExit(f"Qt bundle resource lookup changed: {unit}")
        path.write_text(original.replace(old, new, 1), encoding="utf-8")

# Include the staged engine and notices in NSIS, and remove only those files
# on uninstall (do not recursively delete user additions in that directory).
installer = qt / "win/installer.nsi"
original = installer.read_text(encoding="utf-8")
result = original
for old, new in [
    ('  ; Qt plugins required at runtime', """  SetOutPath "$INSTDIR\\openflux"
  File "${BUILD_DIR}\\openflux\\openflux.exe"
  File "${BUILD_DIR}\\openflux\\LICENSE"
  File "${BUILD_DIR}\\openflux\\NOTICE"
  File "${BUILD_DIR}\\openflux\\SOURCE.txt"
  SetOutPath "$INSTDIR"
  File "${BUILD_DIR}\\WINTUN_LICENSE.txt"
  File "${BUILD_DIR}\\LICENSE"

  SetOutPath "$INSTDIR\\networkinformation"
  File /nonfatal "${BUILD_DIR}\\networkinformation\\*.dll"
  SetOutPath "$INSTDIR\\iconengines"
  File /nonfatal "${BUILD_DIR}\\iconengines\\*.dll"
  SetOutPath "$INSTDIR"

  ; Qt plugins required at runtime"""),
    ('  Delete "$INSTDIR\\Uninstall.exe"', """  Delete "$INSTDIR\\Uninstall.exe"
  Delete "$INSTDIR\\WINTUN_LICENSE.txt"
  Delete "$INSTDIR\\LICENSE"
  Delete "$INSTDIR\\openflux\\openflux.exe"
  Delete "$INSTDIR\\openflux\\LICENSE"
  Delete "$INSTDIR\\openflux\\NOTICE"
  Delete "$INSTDIR\\openflux\\SOURCE.txt"
  RMDir "$INSTDIR\\openflux"
  Delete "$INSTDIR\\networkinformation\\*.dll"
  RMDir "$INSTDIR\\networkinformation"
  Delete "$INSTDIR\\iconengines\\*.dll"
  RMDir "$INSTDIR\\iconengines" """.rstrip()),
]:
    if new not in result:
        if result.count(old) != 1:
            raise SystemExit(f"NSIS template changed: {old}")
        result = result.replace(old, new, 1)
if result != original:
    installer.write_text(result, encoding="utf-8")

# These presets are implemented in TrustTunnel's TLS stack, not OpenFlux.
def patch_unique(path, edits):
    old_text = path.read_text(encoding="utf-8")
    new_text = old_text
    for old, new in edits:
        if new in new_text:
            continue
        if new_text.count(old) != 1:
            raise SystemExit(f"Unexpected FireTunnel source: {path.name}: {old!r}")
        new_text = new_text.replace(old, new, 1)
    if new_text != old_text:
        path.write_text(new_text, encoding="utf-8")


patch_unique(qt / "include/ui/ConfigWizard.h", [
    ("    QLineEdit *m_customSniEdit  = nullptr;", """    QLineEdit *m_customSniEdit  = nullptr;
    QComboBox *m_tlsProfileCombo = nullptr;"""),
])
patch_unique(qt / "src/ui/ConfigWizard.cpp", [
    ('''    layout->addRow(m_ru ? "Custom SNI:" : "Custom SNI:", m_customSniEdit);''', '''    layout->addRow(m_ru ? "Свой SNI:" : "Custom SNI:", m_customSniEdit);

    m_tlsProfileCombo = new QComboBox(page);
    m_tlsProfileCombo->setObjectName(QStringLiteral("TrustTunnelTlsProfile"));
    m_tlsProfileCombo->addItem(m_ru ? "По умолчанию (Chrome)" : "Default (Chrome)", QString());
    m_tlsProfileCombo->addItem("Chrome", QStringLiteral("chrome"));
    m_tlsProfileCombo->addItem("Chrome Canary", QStringLiteral("chrome_canary"));
    m_tlsProfileCombo->addItem("Safari", QStringLiteral("safari"));
    m_tlsProfileCombo->addItem("Firefox", QStringLiteral("firefox"));
    m_tlsProfileCombo->addItem("OkHttp", QStringLiteral("okhttp"));
    m_tlsProfileCombo->addItem("OpenSSL", QStringLiteral("openssl"));
    m_tlsProfileCombo->addItem("BoringSSL", QStringLiteral("boringssl"));
    m_tlsProfileCombo->setToolTip(m_ru
        ? "Меняет TLS ClientHello, а не идентификатор устройства."
        : "Changes TLS ClientHello, not your device identifier.");
    layout->addRow(m_ru ? "TLS-профиль:" : "TLS profile:", m_tlsProfileCombo);'''),
    ('    const QString crandom = tomlField(text, QStringLiteral("client_random"));', '''    QString profile = tomlField(text, QStringLiteral("tls_profile"));
    if (profile == QStringLiteral("default")) profile = QStringLiteral("boringssl");
    const int profileIndex = m_tlsProfileCombo->findData(profile);
    if (!profile.isEmpty() && profileIndex < 0) {
        m_importStatus->setText(m_ru ? "Неизвестный TLS-профиль" : "Unknown TLS profile");
        m_importStatus->setStyleSheet("color: #cc3333;");
        return;
    }
    const QString crandom = tomlField(text, QStringLiteral("client_random"));'''),
    ('    m_customSniEdit->setText(sni);', '''    m_customSniEdit->setText(sni);
    m_tlsProfileCombo->setCurrentIndex(profileIndex < 0 ? 0 : profileIndex);'''),
    (r'    toml += QString("custom_sni = \"%1\"\n").arg(m_customSniEdit->text().trimmed());', r'''    toml += QString("custom_sni = \"%1\"\n").arg(m_customSniEdit->text().trimmed());
    const QString profile = m_tlsProfileCombo->currentData().toString();
    if (!profile.isEmpty()) {
        toml += QString("tls_profile = \"%1\"\n").arg(profile);
    }'''),
    ('''    row("Custom SNI", sni.isEmpty() ? "-" : sni);''', '''    row("Custom SNI", sni.isEmpty() ? "-" : sni);
    row(m_ru ? "TLS-профиль" : "TLS profile", m_tlsProfileCombo->currentText());'''),
])

# The upstream monitor takes a callback rather than a TrustTunnelClient pointer.
# Both desktop entry points stop the monitor before destroying that client.
patch_unique(qt / "src/vpn/qt_trusttunnel_client.cpp", [
    ('            m_networkMonitor = std::make_unique<ag::AutoNetworkMonitor>(m_client.get(), "");',
     '''            m_networkMonitor = std::make_unique<ag::AutoNetworkMonitor>(
                    [client = m_client.get()](ag::VpnNetworkState state) {
                        client->notify_network_change(state);
                    }, "");'''),
])
patch_unique(qt / "src/vpn/helper_main.cpp", [
    ('    auto network_monitor = std::make_unique<ag::AutoNetworkMonitor>(client.get(), "");',
     '''    auto network_monitor = std::make_unique<ag::AutoNetworkMonitor>(
            [target = client.get()](ag::VpnNetworkState state) {
                target->notify_network_change(state);
            }, "");'''),
    ('    client->disconnect();\n    network_monitor->stop();',
     '    network_monitor->stop();\n    client->disconnect();'),
])
