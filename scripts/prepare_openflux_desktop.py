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
