from __future__ import annotations

import os
import sys
from dataclasses import dataclass

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from app.services.admin_remote_service import AdminRemoteService


@dataclass
class AdminSession:
    username: str


class AdminLoginDialog(QDialog):
    def __init__(self, service: AdminRemoteService, parent=None):
        super().__init__(parent)
        self._service = service
        self._session: AdminSession | None = None
        self._setup_ui()

    def _setup_ui(self) -> None:
        self.setWindowTitle("管理员登录")
        self.setFixedSize(460, 300)
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.setStyleSheet(
            "QDialog { background: #f7fbff; }"
            "QLabel { color: #10253a; font-size: 13px; }"
            "QLineEdit { color: #081b2d; font-size: 13px; min-height: 30px; padding: 4px 8px; border: 1px solid #8ba7c4; border-radius: 8px; background: white; }"
            "QLineEdit:focus { border: 2px solid #15548a; }"
            "QPushButton { min-height: 34px; font-size: 13px; font-weight: 600; }"
            "QCheckBox { color: #36506b; font-size: 11px; spacing: 4px; }"
        )

        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 22, 26, 18)
        layout.setSpacing(10)

        title = QLabel("Kerberos 银行系统\n管理员控制台")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet("font-size: 18px; font-weight: 700; color: #0f2740;")
        layout.addWidget(title)

        subtitle = QLabel("桌面管理端通过 V 服务统一访问数据库与审核能力")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        subtitle.setStyleSheet("color: #47637d; font-size: 12px;")
        layout.addWidget(subtitle)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setFormAlignment(Qt.AlignmentFlag.AlignCenter)
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(10)

        self._user_edit = QLineEdit(self._service.admin_username)
        self._user_edit.setPlaceholderText("管理员账号")
        self._pass_edit = QLineEdit()
        self._pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._pass_edit.setPlaceholderText("管理员密码")
        self._show_pass = QCheckBox("显示密码")
        self._show_pass.toggled.connect(self._toggle_password_visible)
        pass_container = QWidget()
        pass_layout = QVBoxLayout(pass_container)
        pass_layout.setContentsMargins(0, 0, 0, 0)
        pass_layout.setSpacing(4)
        pass_layout.addWidget(self._pass_edit)
        pass_layout.addWidget(self._show_pass, alignment=Qt.AlignmentFlag.AlignLeft)
        form.addRow("账号:", self._user_edit)
        form.addRow("密码:", pass_container)
        layout.addLayout(form)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self._login_btn = QPushButton("进入控制台")
        self._login_btn.setDefault(True)
        cancel_btn = QPushButton("取消")
        self._login_btn.setMinimumWidth(124)
        cancel_btn.setMinimumWidth(82)
        self._login_btn.clicked.connect(self._on_login)
        cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(self._login_btn)
        btn_row.addWidget(cancel_btn)
        layout.addLayout(btn_row)

        self._pass_edit.returnPressed.connect(self._on_login)

    def _toggle_password_visible(self, checked: bool) -> None:
        self._pass_edit.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        )

    def _on_login(self) -> None:
        username = self._user_edit.text().strip()
        password = self._pass_edit.text()

        if not username or not password:
            QMessageBox.warning(self, "输入错误", "请输入管理员账号和密码")
            return

        if self._service.authenticate(username, password):
            self._service.append_log("管理员登录", f"{username} 登录后台", status="success", operator=username)
            self._session = AdminSession(username=username)
            self.accept()
            return

        self._service.append_log("管理员登录", f"登录失败: {username}", status="failed", operator=username)
        QMessageBox.warning(self, "登录失败", "管理员账号或密码错误")
        self._pass_edit.clear()
        self._pass_edit.setFocus()

    def get_session(self) -> AdminSession | None:
        return self._session