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
