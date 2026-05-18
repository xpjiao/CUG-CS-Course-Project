#pragma once
#include <QWidget>
#include <QString>

#include "app/session/SessionContext.h"

namespace app::transfer {
class TransferOrchestrator;
}

QT_BEGIN_NAMESPACE
class QLineEdit;
class QLabel;
class QPushButton;
class QTextEdit;
class QFrame;
QT_END_NAMESPACE

class TransferPage : public QWidget {
    Q_OBJECT
public:
    TransferPage(const app::session::SessionContext& session,
                 QWidget* parent = nullptr);

signals:
    void transferDone();

public slots:
    void refreshBalance();

private slots:
    void onTransfer();
    void validateInput();
    void onTransferStateChanged(int state);
    void onTransferLogChunk(const QString& text);
    void onTransferFinished();

private:
    void setupUi();
    void showStatus(const QString& msg, bool ok);
    void loadBalance();
    void resetStepBar();

    QString      m_dbPath;
    QString      m_accountId;
    QString      m_clientId;
    QString      m_defaultTo;
    double       m_balance = 0.0;

    QLineEdit*   m_editTo;
    QLineEdit*   m_editAmount;
    QLabel*      m_lblStatus;
    QLabel*      m_lblAvail;
    QPushButton* m_btnTransfer;
    QTextEdit*   m_logBox;       // 协议日志面板
    QFrame*      m_logCard;      // 包裹日志的卡片
    QPushButton* m_btnToggleLog; // 展开/折叠

    // 三阶段进度条
    QWidget*     m_stepBar;
    QLabel*      m_stepIcons[3];
    QLabel*      m_stepTexts[3];
    app::transfer::TransferOrchestrator* m_orchestrator = nullptr;

public:
    void setStepActive(int step);
};
