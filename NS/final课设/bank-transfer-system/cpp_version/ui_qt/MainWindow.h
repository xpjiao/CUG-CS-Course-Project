#pragma once
#include <QMainWindow>
#include <QString>

#include "app/session/SessionUiCoordinator.h"

QT_BEGIN_NAMESPACE
class QStackedWidget;
class QLabel;
class QPushButton;
QT_END_NAMESPACE

class AccountPage;
class TransactionPage;
class TransferPage;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(const app::session::SessionContext& session,
                        QWidget* parent = nullptr);

signals:
    void logoutRequested();

public slots:
    void refreshBalance();

private:
    void setupUi();
    void switchPage(int index);

    app::session::SessionUiCoordinator m_sessionUi;

    QStackedWidget* m_stack;
    QLabel*         m_lblBalance;
    QLabel*         m_lblAccount;

    AccountPage*     m_pageAccount;
    TransactionPage* m_pageTxn;
    TransferPage*    m_pageTransfer;

    QPushButton*    m_navBtns[3];
};
