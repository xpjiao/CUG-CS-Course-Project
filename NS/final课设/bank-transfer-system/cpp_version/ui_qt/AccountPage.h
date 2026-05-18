#pragma once
#include <QWidget>
#include <QString>

#include "app/session/SessionContext.h"

QT_BEGIN_NAMESPACE
class QLabel;
QT_END_NAMESPACE

class AccountPage : public QWidget {
    Q_OBJECT
public:
    AccountPage(const app::session::SessionContext& session, QWidget* parent = nullptr);

public slots:
    void refresh();

private:
    void setupUi();

    QString  m_dbPath;
    QString  m_accountId;
    QLabel*  m_lblBal;
    QLabel*  m_lblAccId;
};
