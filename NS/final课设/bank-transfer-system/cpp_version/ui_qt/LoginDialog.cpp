#include "LoginDialog.h"

#include "app/data/repositories/UserRepository.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QFrame>
#include <QSpacerItem>
#include <QKeyEvent>

using app::data::repositories::UserAuthRecord;
using app::data::repositories::UserRepository;

LoginDialog::LoginDialog(const QString& dbPath, QWidget* parent)
    : QDialog(parent), m_dbPath(dbPath)
{
    setObjectName("loginDialog");
    setFixedSize(380, 480);
    setWindowTitle("工银·网络银行  登录");
    setWindowFlags(Qt::Window | Qt::FramelessWindowHint);
    setAttribute(Qt::WA_TranslucentBackground);
    setupUi();
}

void LoginDialog::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);

    // 白色卡片容器
    auto* card = new QFrame(this);
    card->setObjectName("card");
    card->setStyleSheet("QFrame#card { border-radius: 12px; background: white;"
                        " border: 1px solid #E8ECF0; }");
    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(40, 40, 40, 40);
    layout->setSpacing(16);

    // Logo
    auto* logo = new QLabel("工银·网络银行", card);
    logo->setObjectName("loginLogo");
    logo->setAlignment(Qt::AlignCenter);
    layout->addWidget(logo);

    auto* sub = new QLabel("Kerberos 安全认证", card);
    sub->setObjectName("loginSubtitle");
    sub->setAlignment(Qt::AlignCenter);
    layout->addWidget(sub);

    layout->addSpacing(20);

    // 账号输入
    auto* lblUser = new QLabel("账号", card);
    layout->addWidget(lblUser);
    m_editUser = new QLineEdit(card);
    m_editUser->setPlaceholderText("请输入账号（如 ACC_A001）");
    layout->addWidget(m_editUser);

    // 密码输入
    auto* lblPass = new QLabel("密码", card);
    layout->addWidget(lblPass);
    m_editPass = new QLineEdit(card);
    m_editPass->setEchoMode(QLineEdit::Password);
    m_editPass->setPlaceholderText("请输入密码");
    layout->addWidget(m_editPass);

    // 错误提示
    m_labelError = new QLabel("", card);
    m_labelError->setStyleSheet("color: #C8102E; font-size: 12px;");
    m_labelError->setAlignment(Qt::AlignCenter);
    m_labelError->hide();
    layout->addWidget(m_labelError);

    layout->addSpacing(8);

    // 登录按钮
    m_btnLogin = new QPushButton("登  录", card);
    m_btnLogin->setMinimumHeight(44);
    connect(m_btnLogin, &QPushButton::clicked, this, &LoginDialog::onLoginClicked);
    layout->addWidget(m_btnLogin);

    // 回车触发登录
    connect(m_editPass, &QLineEdit::returnPressed, this, &LoginDialog::onLoginClicked);
    connect(m_editUser, &QLineEdit::returnPressed, [this]{ m_editPass->setFocus(); });

    layout->addStretch();

    // 版权
    auto* copy = new QLabel("© 2026 课设安全系统  ·  Kerberos+RSA 认证", card);
    copy->setStyleSheet("color: #B0BEC5; font-size: 11px;");
    copy->setAlignment(Qt::AlignCenter);
    layout->addWidget(copy);

    root->addWidget(card);
}

void LoginDialog::showError(const QString& msg) {
    m_labelError->setText(msg);
    m_labelError->show();
}

app::session::SessionContext LoginDialog::sessionContext() const {
    app::session::SessionContext session;
    session.dbPath = m_dbPath;
    session.accountId = m_accountId;
    session.clientId = m_clientId;
    session.defaultTo = m_defaultTo;
    return session;
}

void LoginDialog::onLoginClicked() {
    m_labelError->hide();
    QString user = m_editUser->text().trimmed();
    QString pass = m_editPass->text();

    if (user.isEmpty() || pass.isEmpty()) {
        showError("账号和密码不能为空");
        return;
    }

    UserRepository repository(m_dbPath);
    UserAuthRecord record;
    const int rc = repository.authenticate(user, pass, &record);

    if (rc == -3) {
        showError("数据库连接失败，请联系管理员");
        return;
    }

    if (rc == -1) {
        showError("\u8d26\u53f7\u4e0d\u5b58\u5728\uff0c\u8bf7\u68c0\u67e5\u8f93\u5165");
        m_editUser->selectAll();
        m_editUser->setFocus();
        return;
    }
    if (rc == -2) {
        showError("\u5bc6\u7801\u9519\u8bef\uff0c\u8bf7\u91cd\u65b0\u8f93\u5165");
        m_editPass->clear();
        m_editPass->setFocus();
        return;
    }

    m_accountId = user;
    m_clientId  = record.clientId;
    m_defaultTo = record.defaultTo;
    accept();
}
