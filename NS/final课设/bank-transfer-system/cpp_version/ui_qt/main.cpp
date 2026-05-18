/*
 * ui_qt/main.cpp  ——  Qt6 客户端入口
 *
 * 流程：
 *   1. 确定 bank.db 路径
 *   2. 显示 LoginDialog
 *   3. 登录成功 → 显示 MainWindow
 */

#include <QApplication>
#include <QFile>
#include <QString>
#include <QDir>
#include <QMessageBox>

#include "app/session/LoginFlowCoordinator.h"

// 获取 bank.db 路径：优先查同一父目录下的 db/bank.db，再向上一级找，最后用工作目录
static QString findDbPath() {
    QDir dir(QApplication::applicationDirPath()); // .../bin

    // 向上逐级找 db/bank.db（最多3层）
    for (int i = 0; i < 3; ++i) {
        QString path = dir.absoluteFilePath("db/bank.db");
        if (QFile::exists(path)) return path;
        dir.cdUp();
    }

    // 回退：当前工作目录
    return QDir::current().absoluteFilePath("db/bank.db");
}

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);

    // 高 DPI 支持
    QApplication::setHighDpiScaleFactorRoundingPolicy(
        Qt::HighDpiScaleFactorRoundingPolicy::PassThrough);

    // 加载 QSS 样式
    QFile qssFile(":/style.qss");
    if (qssFile.open(QFile::ReadOnly)) {
        app.setStyleSheet(qssFile.readAll());
        qssFile.close();
    }

    app.setApplicationName("工银·网络银行");
    app.setOrganizationName("CUG-CS Kerberos Bank");

    QString dbPath = argc > 1 ? QString::fromLocal8Bit(argv[1]) : findDbPath();

    if (!QFile::exists(dbPath)) {
        QMessageBox::critical(nullptr, "\u542f\u52a8\u5931\u8d25",
            QString("\u627e\u4e0d\u5230\u6570\u636e\u5e93\u6587\u4ef6\uff1a\n%1\n\n"
                    "\u8bf7\u5148\u8fd0\u884c migrate.exe \u521d\u59cb\u5316\u6570\u636e\u5e93\u3002").arg(dbPath));
        return 1;
    }

    app::session::LoginFlowCoordinator loginFlow(dbPath);
    if (!loginFlow.start()) return 0;

    return app.exec();
}
