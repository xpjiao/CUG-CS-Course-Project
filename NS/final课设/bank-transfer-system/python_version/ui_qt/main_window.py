"""
ui_qt/main_window.py — 主窗口
对应 C++ ui_qt/MainWindow.cpp
"""
from __future__ import annotations
import sys, os

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout,
    QLabel, QListWidget, QListWidgetItem, QStackedWidget,
    QPushButton,
)

from app.services.bank_query_service import BankQueryService
from app.transfer.transfer_types import TransferState
from ui_qt.login_dialog import SessionContext
from ui_qt.account_page import AccountPage
from ui_qt.transaction_page import TransactionPage
from ui_qt.transfer_page import TransferPage
from ui_qt.other_bank_page import OtherBankPage


_BADGE_PENDING = "pending"
_BADGE_ACTIVE = "active"
_BADGE_SUCCESS = "success"
_BADGE_FAILED = "failed"

CLIENT_SECURITY_ITEMS = {
    "auth": "登录认证通过",
    "ticket": "等待 Kerberos 票据",
    "verify": "等待服务验证",
    "transfer": "尚未发起转账",
}


def _badge_style(level: str) -> str:
    styles = {
        _BADGE_PENDING: "background: #334155; color: #dbe7f3; border: 1px solid #475569;",
        _BADGE_ACTIVE: "background: #1d4ed8; color: white; border: 1px solid #60a5fa;",
        _BADGE_SUCCESS: "background: #166534; color: white; border: 1px solid #4ade80;",
        _BADGE_FAILED: "background: #991b1b; color: white; border: 1px solid #f87171;",
    }
    return styles.get(level, styles[_BADGE_PENDING])


class MainWindow(QMainWindow):
    def __init__(self, session: SessionContext, parent=None):
        super().__init__(parent)
        self._session = session
        self._security_badges: dict[str, QLabel] = {}
        self._setup_ui()

    def _setup_ui(self):
        self.setWindowTitle(
            f"Kerberos 银行系统 — {self._session.account_id}"
        )
        self.resize(900, 600)
        self.setMinimumSize(700, 480)

        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QHBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # ---- 左侧导航栏 ----
        nav = QWidget()
        nav.setFixedWidth(160)
        nav.setStyleSheet("background: #1e293b;")
        nav_layout = QVBoxLayout(nav)
        nav_layout.setContentsMargins(0, 0, 0, 0)
        nav_layout.setSpacing(0)

        # 用户信息头部
        header_widget = QWidget()
        header_widget.setStyleSheet("background: #0f172a; padding: 16px;")
        header_layout = QVBoxLayout(header_widget)
        header_layout.setContentsMargins(12, 16, 12, 16)
        lbl_name = QLabel(self._session.account_id)
        lbl_name.setStyleSheet("color: white; font-weight: bold; font-size: 13px;")
        lbl_name.setWordWrap(True)
        self._lbl_balance_nav = QLabel("余额加载中...")
        self._lbl_balance_nav.setStyleSheet("color: #94a3b8; font-size: 11px;")
        header_layout.addWidget(lbl_name)
        header_layout.addWidget(self._lbl_balance_nav)
        nav_layout.addWidget(header_widget)

        # 导航菜单
        self._nav_list = QListWidget()
        self._nav_list.setStyleSheet("""
            QListWidget { background: #1e293b; border: none; color: #cbd5e1; }
            QListWidget::item { padding: 12px 16px; font-size: 13px; }
            QListWidget::item:selected { background: #3b82f6; color: white; }
            QListWidget::item:hover { background: #334155; }
        """)
        for name in ["账户概览", "交易流水", "发起转账", "他行充値/提现"]:
            QListWidgetItem(name, self._nav_list)
        nav_layout.addWidget(self._nav_list)
        nav_layout.addStretch()

        # 退出按钮
        btn_logout = QPushButton("退出登录")
        btn_logout.setStyleSheet("""
            QPushButton { background: #334155; color: #cbd5e1; border: none;
                          padding: 10px; font-size: 12px; }
            QPushButton:hover { background: #ef4444; color: white; }
        """)
        btn_logout.clicked.connect(self.close)
        nav_layout.addWidget(btn_logout)

        root_layout.addWidget(nav)

        # ---- 右侧内容区 ----
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)

        security_bar = QWidget()
        security_bar.setStyleSheet("background: #0f2740; border-bottom: 1px solid #1e3a5f;")
        security_layout = QHBoxLayout(security_bar)
        security_layout.setContentsMargins(16, 10, 16, 10)
        security_layout.setSpacing(8)
        badge_title = QLabel("会话安全状态")
        badge_title.setStyleSheet("color: white; font-size: 12px; font-weight: bold;")
        security_layout.addWidget(badge_title)
        for key, text in CLIENT_SECURITY_ITEMS.items():
            badge = QLabel(text)
            badge.setStyleSheet(f"{_badge_style(_BADGE_PENDING)} border-radius: 10px; padding: 4px 10px;")
            self._security_badges[key] = badge
            security_layout.addWidget(badge)
        security_layout.addStretch()
        content_layout.addWidget(security_bar)

        self._stack = QStackedWidget()
        self._account_page      = AccountPage(self._session)
        self._transaction_page  = TransactionPage(self._session)
        self._transfer_page     = TransferPage(self._session)
        self._other_bank_page   = OtherBankPage(self._session)
        self._stack.addWidget(self._account_page)
        self._stack.addWidget(self._transaction_page)
        self._stack.addWidget(self._transfer_page)
        self._stack.addWidget(self._other_bank_page)
        content_layout.addWidget(self._stack)
        root_layout.addWidget(content)

        # 联动：转账成功后刷新余额和流水
        self._transfer_page.transferCompleted.connect(self._on_transfer_completed)
        self._transfer_page.transferStateChanged.connect(self._on_transfer_state_changed)
        # 联动：他行充値/提现后刷新余额
        self._other_bank_page.balanceChanged.connect(self._on_other_bank_balance_changed)

        # 导航切换
        self._nav_list.currentRowChanged.connect(self._stack.setCurrentIndex)
        self._nav_list.setCurrentRow(0)

        # 刷新导航栏余额
        self._refresh_nav_balance()
        self._set_security_badge("auth", "登录认证通过", _BADGE_SUCCESS)
        self._set_security_badge("ticket", "Kerberos 票据已获取", _BADGE_SUCCESS)
        self._set_security_badge("verify", "服务端身份验证通过", _BADGE_SUCCESS)
        self._set_security_badge("transfer", "尚未发起转账", _BADGE_PENDING)

    def _set_security_badge(self, key: str, text: str, level: str) -> None:
        badge = self._security_badges[key]
        badge.setText(text)
        badge.setStyleSheet(f"{_badge_style(level)} border-radius: 10px; padding: 4px 10px;")

    def _refresh_nav_balance(self):
        try:
            service = BankQueryService(self._session.config_path, self._session.access_token)
            bal = service.get_balance()
            self._lbl_balance_nav.setText(f"¥ {bal:,.2f}" if bal is not None else "¥ --")
        except Exception:
            self._lbl_balance_nav.setText("¥ --")

    def _on_transfer_completed(self):
        self._account_page.refresh()
        self._transaction_page.refresh()
        self._refresh_nav_balance()

    def _on_other_bank_balance_changed(self, balance: float):
        self._lbl_balance_nav.setText(f"¥ {balance:,.2f}")
        self._account_page.refresh()
        self._transaction_page.refresh()

    def _on_transfer_state_changed(self, state: TransferState, msg: str):
        if state == TransferState.PREPARING:
            self._set_security_badge("ticket", "准备建立 Kerberos 会话", _BADGE_ACTIVE)
            self._set_security_badge("verify", "等待服务验证", _BADGE_PENDING)
            self._set_security_badge("transfer", "安全转账准备中", _BADGE_ACTIVE)
            return

        if state == TransferState.AS_AUTH:
            self._set_security_badge("ticket", "AS 认证进行中", _BADGE_ACTIVE)
            self._set_security_badge("verify", "等待服务验证", _BADGE_PENDING)
            self._set_security_badge("transfer", "安全转账进行中", _BADGE_ACTIVE)
            return

        if state == TransferState.TGS_TICKET:
            self._set_security_badge("ticket", "TGS 票据获取中", _BADGE_ACTIVE)
            self._set_security_badge("verify", "等待服务验证", _BADGE_PENDING)
            self._set_security_badge("transfer", "安全转账进行中", _BADGE_ACTIVE)
            return

        if state == TransferState.V_VERIFY:
            self._set_security_badge("ticket", "Kerberos 票据已获取", _BADGE_SUCCESS)
            self._set_security_badge("verify", "V 服务验证中", _BADGE_ACTIVE)
            self._set_security_badge("transfer", "安全转账进行中", _BADGE_ACTIVE)
            return

        if state == TransferState.COMPLETED:
            self._set_security_badge("ticket", "Kerberos 票据已获取", _BADGE_SUCCESS)
            self._set_security_badge("verify", "服务端身份验证通过", _BADGE_SUCCESS)
            self._set_security_badge("transfer", "最近一次转账安全完成", _BADGE_SUCCESS)
            return

        if state == TransferState.FAILED:
            self._set_security_badge("transfer", f"最近一次转账失败: {msg}", _BADGE_FAILED)
