#include "app/session/LoginFlowCoordinator.h"

#include "ui_qt/LoginDialog.h"
#include "ui_qt/MainWindow.h"

#include <QApplication>
#include <QObject>

namespace app::session {

LoginFlowCoordinator::LoginFlowCoordinator(const QString& dbPath)
    : m_dbPath(dbPath) {}

LoginFlowCoordinator::~LoginFlowCoordinator() {
    delete m_mainWindow;
}

bool LoginFlowCoordinator::start() {
    if (!doLogin()) {
        return false;
    }

    showMainWindow();
    return true;
}

bool LoginFlowCoordinator::doLogin() {
    LoginDialog dialog(m_dbPath);
    if (dialog.exec() != QDialog::Accepted) {
        return false;
    }

    m_session = dialog.sessionContext();
    return true;
}

void LoginFlowCoordinator::showMainWindow() {
    MainWindow* previousWindow = m_mainWindow;
    m_mainWindow = new MainWindow(m_session);

    QObject::connect(m_mainWindow, &MainWindow::logoutRequested, m_mainWindow, [this] {
        if (m_mainWindow) {
            m_mainWindow->hide();
        }

        if (doLogin()) {
            showMainWindow();
            return;
        }

        qApp->quit();
    });

    if (previousWindow) {
        previousWindow->deleteLater();
    }

    m_mainWindow->show();
}

} // namespace app::session