"""
ui_qt/login_dialog.py — 登录对话框
对应 C++ ui_qt/LoginDialog.cpp
"""
from __future__ import annotations
import os
import sys
from dataclasses import dataclass
from typing import Optional

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel,
    QLineEdit, QPushButton, QMessageBox, QFormLayout,
)

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from app.services.bank_query_service import BankQueryService, RemoteUserInfo
from ui_qt.account_application_dialog import AccountApplicationDialog


class _KerberosLoginWorker(QThread):
    """在后台线程执行 Kerberos 四步登录，避免阻塞 GUI 事件循环。"""
    progress = pyqtSignal(str)              # 进度消息
    finished = pyqtSignal(bool, object, str)  # (success, RemoteUserInfo|None, error_msg)

    def __init__(self, service: BankQueryService, username: str, password: str, parent=None):
        super().__init__(parent)
        self._service  = service
        self._username = username
        self._password = password

    def run(self):
        try:
            user_info = self._service.kerberos_login(
                self._username,
                self._password,
                trace_fn=lambda msg: self.progress.emit(msg),
            )
            if user_info is None:
                self.finished.emit(False, None, "账号或密码错误")
            else:
                self.finished.emit(True, user_info, "")
        except Exception as exc:
            self.finished.emit(False, None, str(exc))


@dataclass
class SessionContext:
    account_id: str   # 账户 ID（等同 client_id）
    client_id:  str
    default_to: str
    config_path: str
    access_token: str


class LoginDialog(QDialog):
    def __init__(self, config_path: str, parent=None):
        super().__init__(parent)
        self._config_path = config_path
        self._bank_query_service = BankQueryService(config_path)
        self._session: Optional[SessionContext] = None
        self._setup_ui()

    def _setup_ui(self):
        self.setWindowTitle("Kerberos 银行系统 — 登录")
        self.setFixedSize(410, 310)
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.setStyleSheet(
            "QDialog { background: #f8fbff; }"
            "QLabel { color: #10253a; font-size: 14px; }"
            "QLineEdit { color: #081b2d; font-size: 15px; min-height: 36px; padding: 6px 8px; border: 1px solid #8ba7c4; border-radius: 8px; background: white; }"
            "QLineEdit:focus { border: 2px solid #15548a; }"
            "QPushButton { min-height: 38px; font-size: 14px; font-weight: 600; }"
        )

        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 18)
        layout.setSpacing(14)

        title = QLabel("🏦  安全银行转账系统")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet("font-size: 18px; font-weight: 700; margin-bottom: 8px; color: #0f2740;")
        layout.addWidget(title)

        subtitle = QLabel("已有账号可直接登录，没有账号可先提交开户申请")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        subtitle.setStyleSheet("color: #47637d; font-size: 13px;")
        layout.addWidget(subtitle)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setHorizontalSpacing(14)
        form.setVerticalSpacing(12)
        self._user_edit = QLineEdit()
        self._user_edit.setPlaceholderText("账号 (如 ACC_A001)")
        self._pass_edit = QLineEdit()
        self._pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._pass_edit.setPlaceholderText("密码")
        form.addRow("账号:", self._user_edit)
        form.addRow("密码:", self._pass_edit)
        layout.addLayout(form)

        # Kerberos 认证进度标签
        self._status_lbl = QLabel("")
        self._status_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status_lbl.setStyleSheet(
            "color: #2563eb; font-size: 12px; min-height: 20px;"
        )
        layout.addWidget(self._status_lbl)

        btn_layout = QHBoxLayout()
        self._btn_login  = QPushButton("登录")
        btn_apply = QPushButton("开户注册")
        btn_cancel = QPushButton("取消")
        self._btn_login.setDefault(True)
        self._btn_login.clicked.connect(self._on_login)
        btn_apply.clicked.connect(self._open_account_application)
        btn_cancel.clicked.connect(self.reject)
        btn_layout.addWidget(self._btn_login)
        btn_layout.addWidget(btn_apply)
        btn_layout.addWidget(btn_cancel)
        layout.addLayout(btn_layout)

        self._pass_edit.returnPressed.connect(self._on_login)

    def _open_account_application(self):
        dlg = AccountApplicationDialog(self._bank_query_service, self)
        dlg.exec()

    def _on_login(self):
        username = self._user_edit.text().strip()
        password = self._pass_edit.text()

        if not username or not password:
            QMessageBox.warning(self, "输入错误", "请输入账号和密码")
            return

        # 禁用按钮，启动后台 Kerberos 认证
        self._btn_login.setEnabled(False)
        self._btn_login.setText("认证中…")
        self._status_lbl.setText("正在启动 Kerberos 认证…")

        self._worker = _KerberosLoginWorker(
            self._bank_query_service, username, password, self
        )
        self._worker.progress.connect(self._status_lbl.setText)
        self._worker.finished.connect(self._on_login_finished)
        self._worker.start()

    def _on_login_finished(self, success: bool, user_info: object, error_msg: str):
        self._btn_login.setEnabled(True)
        self._btn_login.setText("登录")
        if not success:
            self._status_lbl.setText("")
            QMessageBox.warning(self, "登录失败", error_msg or "账号或密码错误")
            self._pass_edit.clear()
            self._pass_edit.setFocus()
            return

        info: RemoteUserInfo = user_info  # type: ignore[assignment]
        self._session = SessionContext(
            account_id=info.account_id,
            client_id=info.client_id,
            default_to=info.default_to,
            config_path=self._config_path,
            access_token=info.access_token,
        )
        self.accept()

    def get_session(self) -> Optional[SessionContext]:
        return self._session
