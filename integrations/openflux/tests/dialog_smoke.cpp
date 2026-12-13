#include "../desktop/OpenFluxDialog.h"
#include <QApplication>
#include <QTextStream>

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    const auto args = app.arguments();
    if (args.size() != 4) {
        return 2;
    }
    QFile key(args.at(3));
    if (!key.open(QIODevice::ReadOnly)) {
        return 3;
    }
    OpenFluxDialog dialog(nullptr, args.at(1));
    dialog.findChild<QLineEdit *>(QStringLiteral("OpenFluxServer"))->setText(args.at(2));
    dialog.findChild<QLineEdit *>(QStringLiteral("OpenFluxKey"))->setText(QString::fromUtf8(key.readAll()).trimmed());
    dialog.show();
    dialog.findChild<QPushButton *>(QStringLiteral("OpenFluxConnect"))->click();
    QTimer watchdog;
    bool reported = false;
    QObject::connect(&watchdog, &QTimer::timeout, &dialog, [&] {
        const auto status = dialog.findChild<QLabel *>(QStringLiteral("OpenFluxStatus"))->text();
        if (QFileInfo::exists(QStringLiteral("stop-dialog"))) {
            dialog.close();
            return;
        }
        if (!reported && status.startsWith(QStringLiteral("Connected:"))) {
            QTextStream output(stdout);
            output << "DIALOG_CONNECTED" << Qt::endl;
            reported = true;
        }
    });
    watchdog.start(100);
    QTimer::singleShot(45000, &app, &QApplication::quit);
    return app.exec();
}
