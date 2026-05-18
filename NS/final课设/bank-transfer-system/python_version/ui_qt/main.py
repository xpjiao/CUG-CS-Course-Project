"""
ui_qt/main.py — PyQt6 客户端程序入口
对应 C++ ui_qt/main.cpp

用法：
  cd python_version
  python ui_qt/main.py
"""

from __future__ import annotations
import argparse
import os
import sys

# 将 python_version/ 加入 sys.path
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from PyQt6.QtWidgets import QApplication, QMessageBox

from ui_qt.login_dialog import LoginDialog
from ui_qt.main_window import MainWindow

# ---- 路径配置 ----
def _find_resource(rel_path: str) -> str:
    """在 python_version/ 目录下查找文件"""
    return os.path.join(_ROOT, rel_path)


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Kerberos 银行系统 Python 客户端")
    parser.add_argument("--username", help="自动登录用户名，例如 ACC_A001")
    parser.add_argument("--password", help="自动登录密码")
    parser.add_argument("--config-path", help="配置文件路径")
    return parser.parse_args(argv)


def _auto_login(config_path: str,
                username: str, password: str):
    dlg = LoginDialog(config_path=config_path)
    dlg._user_edit.setText(username)
    dlg._pass_edit.setText(password)
    dlg._on_login()   # 启动后台 Kerberos 认证线程
    dlg.exec()        # 运行事件循环直到线程回调 accept()/reject()
    return dlg.get_session()


def main():
    args = _parse_args(sys.argv[1:])
    app = QApplication(sys.argv)
    app.setApplicationName("KerberosBank")
    app.setStyle("Fusion")

    # 全局样式（与 C++ 版保持相似外观）
    app.setStyleSheet("""
        QWidget { font-family: "Microsoft YaHei", "Segoe UI", sans-serif; }
        QGroupBox { font-weight: bold; border: 1px solid #e2e8f0;
                    border-radius: 6px; margin-top: 8px; padding-top: 8px; }
        QGroupBox::title { subcontrol-origin: margin; left: 8px; color: #475569; }
        QPushButton { border: 1px solid #cbd5e1; border-radius: 4px;
                      padding: 6px 14px; background: #f8fafc; }
        QPushButton:hover { background: #e2e8f0; }
        QPushButton:pressed { background: #cbd5e1; }
        QLineEdit { border: 1px solid #cbd5e1; border-radius: 4px;
                    padding: 4px 8px; background: white; }
        QLineEdit:focus { border-color: #3b82f6; }
    """)

    config_path = os.path.abspath(args.config_path) if args.config_path else _find_resource("system.cfg")

    if bool(args.username) != bool(args.password):
        QMessageBox.warning(None, "启动参数错误", "自动登录需要同时提供 --username 和 --password")
        sys.exit(1)

    if args.username and args.password:
        session = _auto_login(config_path, args.username, args.password)
        if session is None:
            QMessageBox.warning(None, "自动登录失败", "账号或密码错误")
            sys.exit(1)

        win = MainWindow(session)
        win.show()
        sys.exit(app.exec())

    # 登录循环（支持退出后重新登录）
    while True:
        dlg = LoginDialog(config_path=config_path)
        if dlg.exec() != LoginDialog.DialogCode.Accepted:
            break   # 用户关闭/取消登录

        session = dlg.get_session()
        if session is None:
            break

        win = MainWindow(session)
        win.show()
        app.exec()
        # 窗口关闭后循环回登录（支持重新登录）

    sys.exit(0)


if __name__ == "__main__":
    main()

