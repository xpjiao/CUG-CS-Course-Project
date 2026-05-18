#include "MainWindow.h"
#include "AccountPage.h"
#include "TransactionPage.h"
#include "TransferPage.h"

#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QFrame>
#include <QLabel>
#include <QPushButton>
#include <QStackedWidget>
#include <QTimer>
#include <QApplication>
#include <QScreen>

MainWindow::MainWindow(const app::session::SessionContext& session,
                       QWidget* parent)
    : QMainWindow(parent)
    , m_sessionUi(session)
{
    setWindowTitle("工银·网络银行");
    resize(1050, 680);
    setupUi();

    // 自动刷新余额，每30秒一次
    auto* timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, &MainWindow::refreshBalance);
    timer->start(30000);
    refreshBalance();
}

void MainWindow::setupUi() {
    auto* central = new QWidget(this);
    setCentralWidget(central);
    auto* mainLayout = new QHBoxLayout(central);
    mainLayout->setContentsMargins(0, 0, 0, 0);
    mainLayout->setSpacing(0);

    // ---- 左侧导航栏 ----
    auto* nav = new QFrame(central);
    nav->setObjectName("navBar");
    auto* navLayout = new QVBoxLayout(nav);
    navLayout->setContentsMargins(0, 0, 0, 0);
    navLayout->setSpacing(0);

    // LOGO
    auto* navLogo = new QLabel("工银\n网络银行", nav);
    navLogo->setAlignment(Qt::AlignCenter);
    navLogo->setStyleSheet("color: white; font-size: 16px; font-weight: bold;"
                           " padding: 24px 0; background: #C8102E;");
    navLayout->addWidget(navLogo);

    QStringList navLabels = { "  账户概览", "  交易流水", "  转账汇款" };
    for (int i = 0; i < 3; i++) {
        m_navBtns[i] = new QPushButton(navLabels[i], nav);
        m_navBtns[i]->setCheckable(true);
        m_navBtns[i]->setMinimumHeight(48);
        int idx = i;
        connect(m_navBtns[i], &QPushButton::clicked, [this, idx]{
            switchPage(idx);
        });
        navLayout->addWidget(m_navBtns[i]);
    }

    navLayout->addStretch();

    // 退出按钮
    auto* btnLogout = new QPushButton("  退出登录", nav);
    btnLogout->setStyleSheet("color: #78909C; background: transparent;"
                             " border: none; padding: 14px 20px; text-align: left;"
                             " font-size: 13px;");
    btnLogout->setMinimumHeight(44);
    connect(btnLogout, &QPushButton::clicked, this, &MainWindow::logoutRequested);
    navLayout->addWidget(btnLogout);

    mainLayout->addWidget(nav);

    // ---- 右侧内容区 ----
    auto* rightArea = new QWidget(central);
    auto* rightLayout = new QVBoxLayout(rightArea);
    rightLayout->setContentsMargins(0, 0, 0, 0);
    rightLayout->setSpacing(0);

    // 顶部 Header
    auto* header = new QFrame(rightArea);
    header->setObjectName("headerBar");
    auto* headerLayout = new QHBoxLayout(header);
    headerLayout->setContentsMargins(24, 0, 24, 0);

    auto* lblWelcome = new QLabel("欢迎您，", header);
    lblWelcome->setStyleSheet("color: #607D8B; font-size: 13px;");
    m_lblAccount = new QLabel(m_sessionUi.session().accountId, header);
    m_lblAccount->setObjectName("headerTitle");

    headerLayout->addWidget(lblWelcome);
    headerLayout->addWidget(m_lblAccount);
    headerLayout->addStretch();

    auto* lblBalTitle = new QLabel("可用余额：", header);
    lblBalTitle->setStyleSheet("color: #607D8B; font-size: 13px;");
    m_lblBalance = new QLabel("加载中...", header);
    m_lblBalance->setObjectName("headerBalance");

    auto* btnRefresh = new QPushButton("\u5237\u65b0", header);
    btnRefresh->setObjectName("secondaryBtn");
    btnRefresh->setFixedSize(80, 36);
    connect(btnRefresh, &QPushButton::clicked, this, &MainWindow::refreshBalance);

    headerLayout->addWidget(lblBalTitle);
    headerLayout->addWidget(m_lblBalance);
    headerLayout->addSpacing(16);
    headerLayout->addWidget(btnRefresh);

    rightLayout->addWidget(header);

    // StackedWidget
    m_stack = new QStackedWidget(rightArea);
    m_stack->setContentsMargins(16, 16, 16, 16);

        m_pageAccount  = m_sessionUi.createAccountPage(m_stack);
        m_pageTxn      = m_sessionUi.createTransactionPage(m_stack);
        m_pageTransfer = m_sessionUi.createTransferPage(m_stack);

    m_stack->addWidget(m_pageAccount);
    m_stack->addWidget(m_pageTxn);
    m_stack->addWidget(m_pageTransfer);

        m_sessionUi.bindTransferRefresh(m_pageTransfer,
                        [this] { refreshBalance(); },
                        m_pageTxn);

    rightLayout->addWidget(m_stack);
    mainLayout->addWidget(rightArea);

    switchPage(0);
}

void MainWindow::switchPage(int index) {
    for (int i = 0; i < 3; i++)
        m_navBtns[i]->setChecked(i == index);
    m_stack->setCurrentIndex(index);
}

void MainWindow::refreshBalance() {
    m_sessionUi.refreshSummaryViews(m_lblBalance, m_pageAccount);
}
