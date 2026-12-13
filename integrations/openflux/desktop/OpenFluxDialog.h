#pragma once

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QProcessEnvironment>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QSysInfo>
#include <QTemporaryDir>
#include <QTimer>
#include <QTcpSocket>
#include <memory>

class OpenFluxDialog final : public QDialog {
public:
    explicit OpenFluxDialog(QWidget *parent, QString selectedEngine = {}) : QDialog(parent), m_path(selectedEngine) {
        setWindowTitle(tr("OpenFlux (SOCKS5)"));
#if defined(Q_OS_WIN)
        const QString bundled = QDir(QCoreApplication::applicationDirPath())
                .filePath(QStringLiteral("openflux/openflux.exe"));
        if (m_path.isEmpty() && QFileInfo(bundled).isFile()) {
            m_path = bundled;
        }
#endif
        auto *form = new QFormLayout(this);
        m_server = new QLineEdit(this);
        m_server->setObjectName(QStringLiteral("OpenFluxServer"));
        m_server->setPlaceholderText(QStringLiteral("vpn.example.net:8445"));
        m_document = new QLineEdit(this);
        m_document->setPlaceholderText(tr("Your editable Yandex Docs URL (optional)"));
        m_secret = new QLineEdit(this);
        m_secret->setObjectName(QStringLiteral("OpenFluxKey"));
        m_secret->setEchoMode(QLineEdit::Password);
        m_status = new QLabel(tr("Only apps configured to use 127.0.0.1:1081 are tunneled."), this);
        m_status->setWordWrap(true);
        m_status->setObjectName(QStringLiteral("OpenFluxStatus"));
        m_engine = new QPushButton(m_path.isEmpty() ? tr("Select official OpenFlux v0.18.0 binary")
                                                   : tr("Bundled OpenFlux v0.18.0 (change…)"), this);
        m_start = new QPushButton(tr("Connect"), this);
        m_stop = new QPushButton(tr("Disconnect"), this);
        m_start->setObjectName(QStringLiteral("OpenFluxConnect"));
        m_stop->setEnabled(false);
        form->addRow(tr("Exit host:port"), m_server);
        form->addRow(tr("Yandex Docs"), m_document);
        form->addRow(tr("Shared key"), m_secret);
        form->addRow(m_engine);
        form->addRow(m_start, m_stop);
        form->addRow(m_status);

        m_timeout.setSingleShot(true);
        connect(&m_timeout, &QTimer::timeout, this, [this] {
            m_failure = tr("OpenFlux did not authenticate and open the local proxy.");
            requestStop();
        });
        connect(m_engine, &QPushButton::clicked, this, [this] {
            const QString selected = QFileDialog::getOpenFileName(this, tr("Select official OpenFlux executable"));
            if (selected.isEmpty()) {
                return;
            }
            m_path = selected;
            m_status->setText(tr("Executable selected; SHA-256 will be verified when connecting."));
        });
        connect(m_start, &QPushButton::clicked, this, [this] { start(); });
        connect(m_stop, &QPushButton::clicked, this, [this] { requestStop(); });
        connect(&m_probe, &QTcpSocket::connected, this, [this] {
            m_probe.write(QByteArray::fromHex("050100"));
        });
        connect(&m_probe, &QTcpSocket::readyRead, this, [this] {
            if (m_probe.bytesAvailable() < 2) {
                return;
            }
            const QByteArray reply = m_probe.read(2);
            m_probe.abort();
            if (reply == QByteArray::fromHex("0500") && !m_stopRequested && active()) {
                m_timeout.stop();
                m_status->setText(tr("Connected: SOCKS5 at 127.0.0.1:1081"));
            }
        });
        connect(&m_process, &QProcess::readyReadStandardError, this, [this] { readStatus(); });
        connect(&m_process, &QProcess::readyReadStandardOutput, this, [this] { readStatus(); });
        connect(&m_process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart) {
                reset(tr("OpenFlux could not be started."));
            }
        });
        connect(&m_process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
                [this](int, QProcess::ExitStatus) {
                    reset(m_failure.isEmpty() ? tr("OpenFlux stopped.") : m_failure);
                });
        connect(this, &QDialog::finished, this, [this] { requestStop(); });
    }

    ~OpenFluxDialog() override {
        if (active()) {
            m_process.kill();
            m_process.waitForFinished(2000);
        }
    }

    bool active() const { return m_process.state() != QProcess::NotRunning; }

private:
    // Digests published with the upstream v0.18.0 release. This also prevents an arbitrary file
    // selected in the UAC-elevated Windows process from being executed.
    static QByteArray digest() {
        const QString cpu = QSysInfo::buildCpuArchitecture();
        const bool arm = cpu == QStringLiteral("arm64") || cpu == QStringLiteral("aarch64");
        const bool x64 = cpu == QStringLiteral("x86_64") || cpu == QStringLiteral("amd64");
        if (!arm && !x64) {
            return {};
        }
#if defined(Q_OS_WIN)
        return arm ? "d4f1a78f3ae915bc28de083e2b97a0d33e6587a787952424698f561fdaa84056"
                   : "f498bb3a81cd371c5808e4519a092d1e659f24a5f9bbbe7be4962b2ab3d8328b";
#elif defined(Q_OS_MACOS)
        return arm ? "fda40c22f4274a7c8c124328d83053ca2b35a94c13903cf0f99ee6251faac978"
                   : "3ddf488c9b6b2734d294d9f1db3fe69c1a5392ac6a1083afdae581baa5cb0e85";
#else
        return arm ? "c81f7d48fbc47f951491d13e0e1bc4f8528ec44ef24c0f66d0aff37b439c1a16"
                   : "bc908ede7b3384cca600c1146528963943a462b6d344171ca08f2e1f85efbb38";
#endif
    }

    void start() {
        if (active()) {
            return;
        }
        const QString server = m_server->text().trimmed();
        const QString key = m_secret->text();
        const QString doc = m_document->text().trimmed();
        const QRegularExpression endpoint(QStringLiteral("^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?:([0-9]{1,5})$"));
        const QRegularExpressionMatch match = endpoint.match(server);
        const int port = match.captured(1).toInt();
        const QRegularExpression secret(QStringLiteral("^[0-9a-fA-F]{64}$"));
        const QRegularExpression document(QStringLiteral("^https://docs[.]yandex[.]ru/edit/d/[A-Za-z0-9_-]{1,256}$"));
        if ((server.isEmpty() && doc.isEmpty())
                || (!server.isEmpty() && (!match.hasMatch() || port < 1 || port > 65535))
                || (!doc.isEmpty() && !document.match(doc).hasMatch()) || !secret.match(key).hasMatch()) {
            m_status->setText(tr("Enter a hostname:port or your editable Yandex Docs URL and a 64-digit hexadecimal key."));
            return;
        }
        QTcpSocket existing;
        existing.connectToHost(QStringLiteral("127.0.0.1"), 1081);
        if (existing.waitForConnected(100)) {
            m_status->setText(tr("Port 1081 is already in use."));
            return;
        }
        auto dir = std::make_unique<QTemporaryDir>();
        QFile input(m_path);
        if (!dir->isValid() || digest().isEmpty() || !input.open(QIODevice::ReadOnly)
                || input.size() <= 0 || input.size() > 40 * 1024 * 1024) {
            m_status->setText(tr("Select the official OpenFlux executable for this OS and CPU."));
            return;
        }
        // Verify bytes before writing the executable in our private directory, not the selected path.
        const QByteArray executable = input.readAll();
        if (QCryptographicHash::hash(executable, QCryptographicHash::Sha256).toHex() != digest()) {
            m_status->setText(tr("SHA-256 mismatch. No executable was started."));
            return;
        }
        const QString executablePath = dir->filePath(QStringLiteral("openflux.exe"));
        const QString keyPath = dir->filePath(QStringLiteral("key"));
        if (!saveFile(executablePath, executable, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner)
                || !saveFile(keyPath, key.toUtf8(), QFileDevice::ReadOwner | QFileDevice::WriteOwner)) {
            m_status->setText(tr("Could not prepare private OpenFlux files."));
            return;
        }
        // A document's edit link is sensitive; keep it out of the command line.
        const QString configPath = dir->filePath(QStringLiteral("openflux.conf"));
        QByteArray config = "[Interface]\nRole = client\nInbound = socks5\nSocks5 = 127.0.0.1:1081\nEncryptionKeyFile = key\n";
        if (!server.isEmpty()) {
            config += "\n[Transport \"direct\"]\nPriority = 100\nDial = " + server.toUtf8() + '\n';
        }
        if (!doc.isEmpty()) {
            config += "\n[Transport \"yandex\"]\nPriority = 50\nURL = " + doc.toUtf8() + '\n';
        }
        if (!saveFile(configPath, config, QFileDevice::ReadOwner | QFileDevice::WriteOwner)) {
            m_status->setText(tr("Could not write private OpenFlux configuration."));
            return;
        }
        m_secret->clear();
        m_dir = std::move(dir);
        m_failure.clear();
        m_stopRequested = false;
        m_received.clear();
        m_authenticated = false;
        m_start->setEnabled(false);
        m_engine->setEnabled(false);
        m_stop->setEnabled(true);
        m_status->setText(tr("Connecting to OpenFlux…"));
        m_process.setWorkingDirectory(m_dir->path());
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        for (const QString &name : {QStringLiteral("DYLD_INSERT_LIBRARIES"), QStringLiteral("LD_PRELOAD"),
                                   QStringLiteral("LD_LIBRARY_PATH"), QStringLiteral("DYLD_LIBRARY_PATH")}) {
            env.remove(name);
        }
        m_process.setProcessEnvironment(env);
        m_timeout.start(25000);
        m_process.start(executablePath, {QStringLiteral("--negotiate"), QStringLiteral("--config=") + configPath});
    }

    static bool saveFile(const QString &path, const QByteArray &bytes, QFileDevice::Permissions perms) {
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
            return false;
        }
#if !defined(Q_OS_WIN)
        if (!f.setPermissions(perms)) {
            return false;
        }
#else
        Q_UNUSED(perms);
#endif
        return f.write(bytes) == bytes.size() && f.flush();
    }

    void readStatus() {
        m_received += m_process.readAllStandardError() + m_process.readAllStandardOutput();
        m_received = m_received.right(4096);
        if (!m_stopRequested && !m_authenticated && m_received.contains("Authenticated peer:")
                && m_received.contains("Running as CLIENT (SOCKS5 on 127.0.0.1:1081")) {
            m_authenticated = true;
            probe();
        }
    }

    void probe() {
        if (!m_timeout.isActive() || m_stopRequested || !active()) {
            return;
        }
        m_probe.abort();
        m_probe.connectToHost(QStringLiteral("127.0.0.1"), 1081);
        QTimer::singleShot(200, this, [this] { probe(); });
    }

    void requestStop() {
        m_timeout.stop();
        if (active()) {
            m_stopRequested = true;
            m_stop->setEnabled(false);
            m_process.terminate();
            QTimer::singleShot(1500, this, [this] {
                if (m_stopRequested && active()) {
                    m_process.kill();
                }
            });
        }
    }

    void reset(const QString &status) {
        m_timeout.stop();
        m_probe.abort();
        m_dir.reset();
        m_start->setEnabled(true);
        m_engine->setEnabled(true);
        m_stop->setEnabled(false);
        m_status->setText(status);
    }

    QLineEdit *m_server{};
    QLineEdit *m_secret{};
    QLineEdit *m_document{};
    QLabel *m_status{};
    QPushButton *m_engine{};
    QPushButton *m_start{};
    QPushButton *m_stop{};
    std::unique_ptr<QTemporaryDir> m_dir;
    QProcess m_process;
    QTimer m_timeout;
    QTcpSocket m_probe;
    QString m_path;
    QString m_failure;
    QByteArray m_received;
    bool m_stopRequested{};
    bool m_authenticated{};
};
