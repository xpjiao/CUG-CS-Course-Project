#include "AccountPage.h"

#include "app/data/repositories/AccountRepository.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QLabel>
#include <QGridLayout>

using app::data::repositories::AccountRepository;

AccountPage::AccountPage(const app::session::SessionContext& session, QWidget* parent)
    : QWidget(parent), m_dbPath(session.dbPath), m_accountId(session.accountId)
{
    setupUi();
    refresh();
}

void AccountPage::setupUi() {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(16);

    // 标题
    auto* title = new QLabel("账户概览", this);
    title->setObjectName("sectionTitle");
    layout->addWidget(title);

    // 余额卡片（白底 + 左侧红色竖条）
    auto* balCard = new QFrame(this);
    balCard->setObjectName("balCard");
    balCard->setStyleSheet(
        "QFrame#balCard {"
        "  background: white;"
        "  border-radius: 12px;"
        "  border-left: 6px solid #C8102E;"
        "  border-top: 1px solid #ECEFF1;"
        "  border-right: 1px solid #ECEFF1;"
        "  border-bottom: 1px solid #ECEFF1;"
        "}");
    balCard->setMinimumHeight(160);

    auto* balLayout = new QVBoxLayout(balCard);
    balLayout->setContentsMargins(28, 24, 28, 24);
    balLayout->setSpacing(8);

    auto* lblTitle = new QLabel("\u6d3b\u671f\u50a8\u84c4\u8d26\u6237  \u53ef\u7528\u4f59\u989d", balCard);
    lblTitle->setStyleSheet("color: #607D8B; font-size: 13px;");
    balLayout->addWidget(lblTitle);

    m_lblBal = new QLabel("\xc2\xa5 0.00", balCard);
    m_lblBal->setObjectName("bigBalance");
    m_lblBal->setStyleSheet("color: #C8102E; font-size: 42px; font-weight: bold; letter-spacing: 2px;");
    balLayout->addWidget(m_lblBal);

    m_lblAccId = new QLabel("", balCard);
    m_lblAccId->setStyleSheet("color: #37474F; font-size: 13px; font-weight: bold; letter-spacing: 4px;");
    balLayout->addWidget(m_lblAccId);

    layout->addWidget(balCard);

    // 账户信息网格
    auto* infoCard = new QFrame(this);
    infoCard->setObjectName("card");
    auto* grid = new QGridLayout(infoCard);
    grid->setContentsMargins(24, 20, 24, 20);
    grid->setSpacing(16);

    auto addRow = [&](int row, const QString& key, const QString& val) {
        auto* k = new QLabel(key, infoCard);
        k->setStyleSheet("color: #90A4AE; font-size: 12px;");
        auto* v = new QLabel(val, infoCard);
        v->setStyleSheet("color: #2C3E50; font-size: 14px; font-weight: bold;");
        grid->addWidget(k, row, 0);
        grid->addWidget(v, row, 1);
    };

    addRow(0, "账号",   m_accountId);
    addRow(1, "账户类型", "活期储蓄");
    addRow(2, "开户行",  "工银网络银行 总行");
    addRow(3, "币种",   "人民币（CNY）");

    layout->addWidget(infoCard);
    layout->addStretch();
}

void AccountPage::refresh() {
    AccountRepository repository(m_dbPath, QStringLiteral("accPage"));
    double bal = 0.0;
    if (repository.findBalance(m_accountId, &bal)) {
        m_lblBal->setText(QString("\xc2\xa5 %1").arg(bal, 0, 'f', 2));
    }
    m_lblAccId->setText(m_accountId);
}
