from __future__ import annotations

import os
import sys
from pathlib import Path

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from Crypto.PublicKey import RSA
from app.services.bank_query_service import BankQueryService
from common.config import config_load


class AccountApplicationDialog(QDialog):
    def __init__(self, service: BankQueryService, parent=None):
        super().__init__(parent)
        self._service = service
        self._setup_ui()
        self._load_accounts()

    def _setup_ui(self) -> None:
        self.setWindowTitle("提交开户申请")
        self.setFixedSize(460, 372)
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.setStyleSheet(
            "QDialog { background: #f8fbff; }"
            "QLabel { color: #10253a; font-size: 14px; }"
            "QLineEdit, QComboBox { color: #081b2d; font-size: 15px; min-height: 36px; padding: 6px 8px; border: 1px solid #8ba7c4; border-radius: 8px; background: white; }"
            "QLineEdit:focus, QComboBox:focus { border: 2px solid #15548a; }"
            "QPushButton { min-height: 38px; font-size: 14px; font-weight: 600; }"
        )

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 18)
        layout.setSpacing(14)

        title = QLabel("开户注册申请")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet("font-size: 20px; font-weight: 700; color: #0f2740;")
        layout.addWidget(title)

        subtitle = QLabel("提交后进入管理员审核列表，通过后即可使用账号登录")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        subtitle.setStyleSheet("color: #47637d; font-size: 13px;")
        layout.addWidget(subtitle)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setHorizontalSpacing(14)
        form.setVerticalSpacing(12)

        self._account_edit = QLineEdit()
        self._account_edit.setPlaceholderText("例如 ACC_E001")
        self._password_edit = QLineEdit()
        self._password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._password_edit.setPlaceholderText("登录密码")
        self._pay_password_edit = QLineEdit()
        self._pay_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._pay_password_edit.setPlaceholderText("6位数字转账密码")
        self._owner_edit = QLineEdit()
        self._owner_edit.setPlaceholderText("账户持有人")
        self._default_to_combo = QComboBox()
        self._default_to_combo.setEditable(True)
        self._initial_balance_edit = QLineEdit("0")
        form.addRow("申请账号:", self._account_edit)
        form.addRow("登录密码:", self._password_edit)
        form.addRow("转账密码:", self._pay_password_edit)
        form.addRow("持有人:", self._owner_edit)
        form.addRow("默认转入:", self._default_to_combo)
        form.addRow("初始金额:", self._initial_balance_edit)
        layout.addLayout(form)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        submit_btn = QPushButton("提交申请")
        cancel_btn = QPushButton("取消")
        submit_btn.clicked.connect(self._submit)
        cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(submit_btn)
        btn_row.addWidget(cancel_btn)
        layout.addLayout(btn_row)

    def _load_accounts(self) -> None:
        try:
            account_ids = self._service.list_public_account_ids()
        except Exception:
            account_ids = []
        self._default_to_combo.clear()
        self._default_to_combo.addItem("")
        self._default_to_combo.addItems(account_ids)

    def _submit(self) -> None:
        account_id = self._account_edit.text().strip()
        password = self._password_edit.text()
        pay_password = self._pay_password_edit.text().strip()
        owner = self._owner_edit.text().strip()
        initial_balance = self._initial_balance_edit.text().strip() or "0"

        if not account_id or not password or not pay_password:
            QMessageBox.warning(self, "输入错误", "请填写申请账号、登录密码和转账密码")
            return

        # 在客户端本地生成 RSA 密钥对，私钥不离开本机
        try:
            rsa_key = RSA.generate(2048)
            private_pem = rsa_key.export_key(format="PEM", pkcs=1).decode("utf-8")
            public_pem  = rsa_key.publickey().export_key(format="PEM", pkcs=1).decode("utf-8")

            cfg = config_load(self._service._config_path)
            skc_dir = Path(cfg.resolve_path(cfg.skc_dir))
            skc_dir.mkdir(parents=True, exist_ok=True)
            # 先用 account_id 暂存，登录后由 BankQueryService.login() 重命名为 {client_id}.pem
            pending_path = skc_dir / f"pending_{account_id}.pem"
            pending_path.write_text(private_pem, encoding="utf-8")
        except Exception as exc:
            QMessageBox.critical(self, "密钥生成失败", str(exc))
            return

        try:
            self._service.submit_application(
                account_id=account_id,
                password=password,
                pay_password=pay_password,
                default_to=self._default_to_combo.currentText(),
                owner=owner or account_id,
                initial_balance=initial_balance,
                operator=f"申请用户:{account_id}",
                public_key_pem=public_pem,
            )
        except Exception as exc:
            # 提交失败则删除已生成的私钥
            try:
                pending_path.unlink(missing_ok=True)
            except Exception:
                pass
            QMessageBox.critical(self, "提交失败", str(exc))
            return

        QMessageBox.information(self, "提交成功", "开户申请已提交，请等待管理员审核")
        self.accept()