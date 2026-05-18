#include "TransferPage.h"

#include "app/data/repositories/AccountRepository.h"
#include "app/transfer/TransferOrchestrator.h"
#include "app/transfer/TransferPresentation.h"
#include "app/transfer/TransferTypes.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTextEdit>
#include <QTextCursor>
#include <QMessageBox>
#include <QScrollBar>
#include <QDoubleValidator>

using app::data::repositories::AccountRepository;

using app::transfer::TransferOrchestrator;
using app::transfer::TransferDialogModel;
using app::transfer::TransferRequest;
using app::transfer::TransferResult;
using app::transfer::TransferState;

TransferPage::TransferPage(const app::session::SessionContext& session,
                           QWidget* parent)
    : QWidget(parent)
    , m_dbPath(session.dbPath)
    , m_accountId(session.accountId)
    , m_clientId(session.clientId)
    , m_defaultTo(session.defaultTo)
{
    setupUi();
        m_orchestrator = new TransferOrchestrator(this);
        connect(m_orchestrator, &TransferOrchestrator::stateChanged,
            this, &TransferPage::onTransferStateChanged);
        connect(m_orchestrator, &TransferOrchestrator::logChunk,
            this, &TransferPage::onTransferLogChunk);
        connect(m_orchestrator, &TransferOrchestrator::transferFinished,
            this, &TransferPage::onTransferFinished);
    loadBalance();
}

void TransferPage::setupUi() {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(16);

    auto* title = new QLabel("转账汇款", this);
    title->setObjectName("sectionTitle");
    layout->addWidget(title);

    // 表单卡片
    auto* card = new QFrame(this);
    card->setObjectName("card");
    auto* fl = new QVBoxLayout(card);
    fl->setContentsMargins(32, 28, 32, 28);
    fl->setSpacing(16);

    fl->addWidget(new QLabel("收款方账号", card));
    m_editTo = new QLineEdit(card);
    m_editTo->setPlaceholderText("如 ACC_B001");
    m_editTo->setText(m_defaultTo);
    fl->addWidget(m_editTo);

    fl->addWidget(new QLabel("转账金额（元）", card));
    m_editAmount = new QLineEdit(card);
    m_editAmount->setPlaceholderText("如 100.00");
    m_editAmount->setValidator(new QDoubleValidator(0.01, 9999999.0, 2, m_editAmount));
    fl->addWidget(m_editAmount);

    // 可用余额提示行
    m_lblAvail = new QLabel("", card);
    m_lblAvail->setStyleSheet("color: #546E7A; font-size: 12px;");
    fl->addWidget(m_lblAvail);

    // 状态标签
    m_lblStatus = new QLabel("", card);
    m_lblStatus->setAlignment(Qt::AlignCenter);
    m_lblStatus->hide();
    fl->addWidget(m_lblStatus);

    // 三阶段进度条（转账开始后显示）
    m_stepBar = new QWidget(card);
    auto* stepLayout = new QHBoxLayout(m_stepBar);
    stepLayout->setContentsMargins(0, 4, 0, 4);
    stepLayout->setSpacing(6);
    const char* stepNames[] = {"1 AS 身份认证", "2 TGS 票据授权", "3 V 执行转账"};
    for (int i = 0; i < 3; i++) {
        if (i > 0) {
            auto* arrow = new QLabel("──►", m_stepBar);
            arrow->setStyleSheet("color:#CFD8DC; font-size:11px;");
            stepLayout->addWidget(arrow);
        }
        auto* cell = new QWidget(m_stepBar);
        auto* cellLayout = new QHBoxLayout(cell);
        cellLayout->setContentsMargins(0,0,0,0);
        cellLayout->setSpacing(4);
        m_stepIcons[i] = new QLabel("\xe2\x97\x8b", cell); // ○
        m_stepIcons[i]->setStyleSheet("color:#B0BEC5; font-size:14px;");
        m_stepTexts[i] = new QLabel(stepNames[i], cell);
        m_stepTexts[i]->setStyleSheet("color:#B0BEC5; font-size:12px;");
        cellLayout->addWidget(m_stepIcons[i]);
        cellLayout->addWidget(m_stepTexts[i]);
        stepLayout->addWidget(cell);
    }
    stepLayout->addStretch();
    m_stepBar->hide();
    fl->addWidget(m_stepBar);

    fl->addSpacing(8);

    // 转账按钮（初始禁用，待输入合法后启用）
    m_btnTransfer = new QPushButton("确认转账", card);
    m_btnTransfer->setMinimumHeight(44);
    m_btnTransfer->setEnabled(false);
    connect(m_btnTransfer, &QPushButton::clicked, this, &TransferPage::onTransfer);
    fl->addWidget(m_btnTransfer);

    // 实时校验：任一输入变化时触发
    connect(m_editTo,     &QLineEdit::textChanged, this, &TransferPage::validateInput);
    connect(m_editAmount, &QLineEdit::textChanged, this, &TransferPage::validateInput);

    // 提示
    auto* hint = new QLabel(
        "安全提示：转账通过 Kerberos 票据认证 + RSA 数字签名，确保资金安全。", card);
    hint->setWordWrap(true);
    hint->setStyleSheet("color: #90A4AE; font-size: 11px;");
    fl->addWidget(hint);

    layout->addWidget(card);

    // ---- 协议日志面板 ----
    m_logCard = new QFrame(this);
    m_logCard->setObjectName("card");
    auto* logLayout = new QVBoxLayout(m_logCard);
    logLayout->setContentsMargins(16, 12, 16, 12);
    logLayout->setSpacing(8);

    // 标题行 + 折叠按钮
    auto* logTitleRow = new QHBoxLayout();
    auto* logTitle = new QLabel("\xf0\x9f\x94\x90  Kerberos \u534f\u8bae\u4f20\u8f93\u65e5\u5fd7\uff08\u660e\u6587 / \u5bc6\u6587\uff09", m_logCard);
    logTitle->setStyleSheet("font-size: 13px; font-weight: bold; color: #1A2740;");
    m_btnToggleLog = new QPushButton("\u5c55\u5f00", m_logCard);
    m_btnToggleLog->setObjectName("secondaryBtn");
    m_btnToggleLog->setFixedSize(60, 28);
    logTitleRow->addWidget(logTitle);
    logTitleRow->addStretch();
    logTitleRow->addWidget(m_btnToggleLog);
    logLayout->addLayout(logTitleRow);

    m_logBox = new QTextEdit(m_logCard);
    m_logBox->setReadOnly(true);
    m_logBox->setMinimumHeight(260);
    m_logBox->setFont(QFont("Consolas, Courier New", 11));
    m_logBox->setStyleSheet(
        "QTextEdit {"
        "  background: #0D1117;"
        "  color: #C9D1D9;"
        "  border: 1px solid #30363D;"
        "  border-radius: 6px;"
        "  padding: 8px;"
        "  font-family: 'Consolas', 'Courier New', monospace;"
        "  font-size: 11px;"
        "}");
    m_logBox->setPlaceholderText(
        "\u8f6c\u8d26\u5f00\u59cb\u540e\uff0c\u6b64\u5904\u5c06\u5b9e\u65f6\u663e\u793a Kerberos "
        "\u5404\u9636\u6bb5\u660e\u6587\u4e0e\u5bc6\u6587\u4fe1\u606f\u2026");
    m_logBox->hide(); // 默认折叠

    logLayout->addWidget(m_logBox);
    layout->addWidget(m_logCard);

    connect(m_btnToggleLog, &QPushButton::clicked, this, [this]{
        bool visible = !m_logBox->isVisible();
        m_logBox->setVisible(visible);
        m_btnToggleLog->setText(visible ? "\u6536\u8d77" : "\u5c55\u5f00");
    });
}

void TransferPage::showStatus(const QString& msg, bool ok) {
    m_lblStatus->setStyleSheet(ok ? "color: #27AE60; font-weight: bold;"
                                  : "color: #C8102E; font-weight: bold;");
    m_lblStatus->setText(msg);
    m_lblStatus->show();
}

void TransferPage::loadBalance() {
    AccountRepository repository(m_dbPath, QStringLiteral("transferPage"));
    double balance = 0.0;
    if (repository.findBalance(m_accountId, &balance)) {
        m_balance = balance;
        m_lblAvail->setText(QString("\u53ef\u7528\u4f59\u989d\uff1a\xc2\xa5 %1").arg(m_balance, 0, 'f', 2));
    }
}

void TransferPage::refreshBalance() {
    loadBalance();
    validateInput();
}

void TransferPage::resetStepBar() {
    m_stepBar->show();
    for (int i = 0; i < 3; i++) {
        m_stepIcons[i]->setText("\xe2\x97\x8b"); // ○
        m_stepIcons[i]->setStyleSheet("color:#B0BEC5; font-size:14px;");
        m_stepTexts[i]->setStyleSheet("color:#B0BEC5; font-size:12px;");
    }
}

void TransferPage::validateInput() {
    QString to     = m_editTo->text().trimmed();
    QString amtStr = m_editAmount->text().trimmed();
    bool ok = false;
    double amt = amtStr.toDouble(&ok);

    bool valid = !to.isEmpty()
              && ok
              && amt > 0.0
              && amt <= m_balance
              && to != m_accountId;

    m_btnTransfer->setEnabled(valid);

    // 动态提示：金额超出余额时变红
    if (ok && amt > 0.0 && amt > m_balance) {
        m_lblAvail->setStyleSheet("color: #C8102E; font-size: 12px; font-weight: bold;");
        m_lblAvail->setText(QString("\u53ef\u7528\u4f59\u989d\uff1a\xc2\xa5 %1  \u2014  \u91d1\u989d\u8d85\u51fa\u4f59\u989d\uff01").arg(m_balance, 0, 'f', 2));
    } else {
        m_lblAvail->setStyleSheet("color: #546E7A; font-size: 12px;");
        m_lblAvail->setText(QString("\u53ef\u7528\u4f59\u989d\uff1a\xc2\xa5 %1").arg(m_balance, 0, 'f', 2));
    }
}

void TransferPage::onTransfer() {
    QString toAcc  = m_editTo->text().trimmed();
    QString amount = m_editAmount->text().trimmed();

    if (toAcc.isEmpty() || amount.isEmpty()) {
        showStatus("请填写收款方账号和金额", false);
        return;
    }
    if (toAcc == m_accountId) {
        showStatus("不能向自己转账", false);
        return;
    }

    // 禁用按钮防止重复提交
    m_btnTransfer->setEnabled(false);
    m_btnTransfer->setText("\u8f6c\u8d26\u4e2d...");
    showStatus("\u6b63\u5728\u8fdb\u884c Kerberos \u8ba4\u8bc1\uff0c\u8bf7\u7a0d\u5019...", true);
    resetStepBar();

    // 自动展开日志面板
    m_logBox->clear();
    m_logBox->setVisible(true);
    m_btnToggleLog->setText("\u6536\u8d77");
    m_logBox->append(QString("\u25ba \u5f00\u59cb Kerberos+RSA \u8f6c\u8d26  %1 \u2192 %2  \u91d1\u989d: \xc2\xa5%3")
                     .arg(m_accountId, toAcc, amount));
    m_logBox->append("----------------------------------------");

    TransferRequest request;
    request.dbPath = m_dbPath;
    request.accountId = m_accountId;
    request.clientId = m_clientId;
    request.toAccount = toAcc;
    request.amount = amount;
    m_orchestrator->startTransfer(request);
}

void TransferPage::onTransferStateChanged(int state) {
    const int step = app::transfer::transferStepIndexForState(
        static_cast<TransferState>(state));
    if (step >= 0) {
        setStepActive(step);
    }
}

void TransferPage::onTransferLogChunk(const QString& text) {
    m_logBox->moveCursor(QTextCursor::End);
    m_logBox->insertPlainText(text);
    m_logBox->verticalScrollBar()->setValue(
        m_logBox->verticalScrollBar()->maximum());
}

void TransferPage::onTransferFinished() {
    const TransferResult& result = m_orchestrator->lastResult();
    const TransferRequest& request = m_orchestrator->lastRequest();

    m_logBox->moveCursor(QTextCursor::End);
    m_logBox->insertPlainText(QStringLiteral("----------------------------------------\n"));
    m_logBox->insertPlainText(app::transfer::transferCompletionLogLine(result));
    m_logBox->verticalScrollBar()->setValue(
        m_logBox->verticalScrollBar()->maximum());

    m_btnTransfer->setEnabled(true);
    m_btnTransfer->setText("确认转账");
    m_lblStatus->hide();

    if (result.success) {
        for (int i = 0; i < 3; i++) {
            m_stepIcons[i]->setText("\xe2\x9c\x94");
            m_stepIcons[i]->setStyleSheet("color:#27AE60; font-weight:bold; font-size:14px;");
            m_stepTexts[i]->setStyleSheet("color:#27AE60; font-size:12px;");
        }

        loadBalance();
        emit transferDone();
        const TransferDialogModel dialog =
            app::transfer::buildTransferDialogModel(result, request, m_balance);
        QMessageBox::information(this, dialog.title, dialog.body);
        m_editAmount->clear();
        validateInput();
        return;
    }

    const int failStep = app::transfer::transferFailureStepIndex(result);
    for (int i = 0; i < 3; i++) {
        if (i < failStep) {
            m_stepIcons[i]->setText("\xe2\x9c\x94");
            m_stepIcons[i]->setStyleSheet("color:#27AE60; font-weight:bold; font-size:14px;");
            m_stepTexts[i]->setStyleSheet("color:#27AE60; font-size:12px;");
        } else if (i == failStep) {
            m_stepIcons[i]->setText("\xe2\x9c\x96");
            m_stepIcons[i]->setStyleSheet("color:#C8102E; font-weight:bold; font-size:14px;");
            m_stepTexts[i]->setStyleSheet("color:#C8102E; font-weight:bold; font-size:12px;");
        }
    }

    const TransferDialogModel dialog =
        app::transfer::buildTransferDialogModel(result, request, m_balance);
    QMessageBox::warning(this, dialog.title, dialog.body);
}

void TransferPage::setStepActive(int step) {
    // step: 0=AS, 1=TGS, 2=V
    // 已完成的步骤变绿, 当前步骤变红+加粗, 未到步骤保持灰色
    for (int i = 0; i < 3; i++) {
        if (i < step) {
            m_stepIcons[i]->setText("\xe2\x9c\x94"); // ✔
            m_stepIcons[i]->setStyleSheet("color:#27AE60; font-weight:bold; font-size:14px;");
            m_stepTexts[i]->setStyleSheet("color:#27AE60; font-size:12px;");
        } else if (i == step) {
            m_stepIcons[i]->setText("\xe2\x97\x8f"); // ●
            m_stepIcons[i]->setStyleSheet("color:#C8102E; font-weight:bold; font-size:14px;");
            m_stepTexts[i]->setStyleSheet("color:#C8102E; font-weight:bold; font-size:12px;");
        } else {
            m_stepIcons[i]->setText("\xe2\x97\x8b"); // ○
            m_stepIcons[i]->setStyleSheet("color:#B0BEC5; font-size:14px;");
            m_stepTexts[i]->setStyleSheet("color:#B0BEC5; font-size:12px;");
        }
    }
}
