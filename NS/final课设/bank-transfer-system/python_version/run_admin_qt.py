from __future__ import annotations

import argparse
import os
import sys

from PyQt6.QtWidgets import QApplication, QMessageBox

from app.services.admin_remote_service import AdminRemoteService
from ui_qt.admin_login_dialog import AdminLoginDialog
from ui_qt.admin_window import AdminMainWindow


ROOT = os.path.dirname(os.path.abspath(__file__))


def _find_resource(rel_path: str) -> str:
    return os.path.abspath(os.path.join(ROOT, rel_path))


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Kerberos 银行系统管理员 PyQt 控制台")
    parser.add_argument("--config-path", help="system.cfg 路径")
    parser.add_argument("--admin-user", default="admin", help="管理员账号")
    parser.add_argument("--admin-pass", default="admin123", help="管理员密码")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv or sys.argv[1:])
    config_path = os.path.abspath(args.config_path) if args.config_path else _find_resource("system.cfg")

    if not os.path.exists(config_path):
        QMessageBox.critical(None, "启动失败", f"找不到配置文件：\n{config_path}")
        return 1

    app = QApplication(sys.argv)
    app.setApplicationName("KerberosBankAdmin")
    app.setStyle("Fusion")
    app.setStyleSheet(
        "QWidget { font-family: 'Microsoft YaHei', 'Segoe UI', sans-serif; }"
        "QWidget#AdminRoot { background: #eef4fb; }"
        "QGroupBox { font-weight: 700; border: 1px solid #d2ddeb; border-radius: 10px; margin-top: 10px; padding-top: 10px; background: #f7fbff; }"
        "QGroupBox::title { left: 12px; color: #14304a; }"
        "QPushButton { border: 1px solid #c6d2e0; border-radius: 6px; padding: 8px 14px; background: white; }"
        "QPushButton:hover { background: #edf4fb; }"
        "QLineEdit, QComboBox { border: 1px solid #c6d2e0; border-radius: 6px; padding: 6px 8px; background: white; }"
        "QLineEdit:focus, QComboBox:focus { border-color: #114b7d; }"
        "QTableWidget { background: white; alternate-background-color: #f5f8fc; gridline-color: #dde6f0; border: 1px solid #d2ddeb; }"
        "QHeaderView::section { background: #eaf1f8; color: #16304a; padding: 8px; border: none; border-right: 1px solid #d2ddeb; }"
    )

    try:
        service = AdminRemoteService(
            config_path=config_path,
            admin_username=args.admin_user,
            admin_password=args.admin_pass,
        )
    except Exception as exc:
        QMessageBox.critical(None, "启动失败", str(exc))
        return 1

    dialog = AdminLoginDialog(service)
    if dialog.exec() != AdminLoginDialog.DialogCode.Accepted:
        return 0

    session = dialog.get_session()
    if session is None:
        return 1

    window = AdminMainWindow(service, session.username)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())