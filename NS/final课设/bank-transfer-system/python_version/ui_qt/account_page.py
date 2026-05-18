"""
ui_qt/account_page.py — 账户概览页
对应 C++ ui_qt/AccountPage.cpp
"""
from __future__ import annotations
import sys, os

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QLabel, QPushButton, QFrame

from app.services.bank_query_service import BankQueryService
from ui_qt.login_dialog import SessionContext


class AccountPage(QWidget):
    def __init__(self, session: SessionContext, parent=None):
        super().__init__(parent)
        self._session = session
        self._setup_ui()
        self.refresh()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 32, 32, 32)
        layout.setSpacing(16)

        title = QLabel("账户概览")
        title.setStyleSheet("font-size: 18px; font-weight: bold;")
        layout.addWidget(title)

        # 账户信息卡片
        card = QFrame()
        card.setFrameShape(QFrame.Shape.StyledPanel)
        card.setStyleSheet("""
            QFrame { background: #f8fafc; border: 1px solid #e2e8f0;
                     border-radius: 8px; }
        """)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(20, 16, 20, 16)
        card_layout.setSpacing(8)

        self._lbl_id      = QLabel()
        self._lbl_balance = QLabel()
        self._lbl_id.setStyleSheet("font-size: 13px; color: #64748b;")
        self._lbl_balance.setStyleSheet(
            "font-size: 28px; font-weight: bold; color: #0f172a;"
        )
        card_layout.addWidget(self._lbl_id)
        card_layout.addWidget(self._lbl_balance)
        layout.addWidget(card)

        btn_refresh = QPushButton("刷新余额")
        btn_refresh.setFixedWidth(120)
        btn_refresh.clicked.connect(self.refresh)
        layout.addWidget(btn_refresh)
        layout.addStretch()

    def refresh(self):
        try:
            service = BankQueryService(self._session.config_path, self._session.access_token)
            balance = service.get_balance()
        except Exception:
            balance = None

        self._lbl_id.setText(f"账户：{self._session.account_id}")
        if balance is not None:
            self._lbl_balance.setText(f"¥ {balance:,.2f}")
        else:
            self._lbl_balance.setText("¥ --")
