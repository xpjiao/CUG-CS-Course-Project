#pragma once

#include <QString>

#include "app/session/SessionContext.h"

class MainWindow;

namespace app::session {

class LoginFlowCoordinator {
public:
    explicit LoginFlowCoordinator(const QString& dbPath);
    ~LoginFlowCoordinator();

    bool start();

private:
    bool doLogin();
    void showMainWindow();

    QString m_dbPath;
    SessionContext m_session;
    MainWindow* m_mainWindow = nullptr;
};

} // namespace app::session