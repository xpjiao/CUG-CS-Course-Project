#pragma once
#include <QDialog>
#include <QString>

#include "app/session/SessionContext.h"

QT_BEGIN_NAMESPACE
class QLineEdit;
class QLabel;
class QPushButton;
QT_END_NAMESPACE

class LoginDialog : public QDialog {
    Q_OBJECT
public:
    explicit LoginDialog(const QString& dbPath, QWidget* parent = nullptr);

    // 登录成功后可读取
    QString accountId()  const { return m_accountId;  }
    QString clientId()   const { return m_clientId;   }
    QString defaultTo()  const { return m_defaultTo;  }
    app::session::SessionContext sessionContext() const;

private slots:
    void onLoginClicked();

private:
    void setupUi();
    void showError(const QString& msg);

    QString      m_dbPath;
    QString      m_accountId;
    QString      m_clientId;
    QString      m_defaultTo;

    QLineEdit*   m_editUser;
    QLineEdit*   m_editPass;
    QLabel*      m_labelError;
    QPushButton* m_btnLogin;
};
