"""
ui_qt/transaction_page.py — 交易流水页
对应 C++ ui_qt/TransactionPage.cpp
"""
from __future__ import annotations
import sys, os
from datetime import datetime

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QPushButton,
    QTableWidget, QTableWidgetItem, QHeaderView,
)

from app.services.bank_query_service import BankQueryService
from ui_qt.login_dialog import SessionContext


class TransactionPage(QWidget):
    def __init__(self, session: SessionContext, parent=None):
        super().__init__(parent)
        self._session = session
        self._setup_ui()
        self.refresh()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 16)
        layout.setSpacing(12)

        header = QHBoxLayout() if False else self._make_header(layout)

        self._table = QTableWidget(0, 5)
        self._table.setHorizontalHeaderLabels(["时间", "类型", "金额", "对方账户", "流水号"])
        self._table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self._table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.ResizeMode.ResizeToContents
        )
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setAlternatingRowColors(True)
        layout.addWidget(self._table)

    def _make_header(self, parent_layout):
        from PyQt6.QtWidgets import QHBoxLayout
        row = QHBoxLayout()
        title = QLabel("交易流水")
        title.setStyleSheet("font-size: 18px; font-weight: bold;")
        btn_refresh = QPushButton("刷新")
        btn_refresh.setFixedWidth(80)
        btn_refresh.clicked.connect(self.refresh)
        row.addWidget(title)
        row.addStretch()
        row.addWidget(btn_refresh)
        parent_layout.addLayout(row)

    def refresh(self):
        try:
            service = BankQueryService(self._session.config_path, self._session.access_token)
            txns = service.get_transactions(limit=50)
        except Exception:
            txns = []

        self._table.setRowCount(len(txns))
        for row, txn in enumerate(txns):
            ts_str = datetime.fromtimestamp(txn["timestamp"] / 1000).strftime("%m-%d %H:%M:%S")
            type_str = "支出" if txn["type"] == "debit" else "收入"
            color    = "#ef4444" if txn["type"] == "debit" else "#22c55e"
            amount_str = f"{'- ' if txn['type'] == 'debit' else '+ '}¥{txn['amount']:,.2f}"
            txn_id_text = txn["txn_id"] if len(txn["txn_id"]) <= 16 else txn["txn_id"][:16] + "..."

            def cell(text: str, align=Qt.AlignmentFlag.AlignCenter) -> QTableWidgetItem:
                item = QTableWidgetItem(text)
                item.setTextAlignment(align)
                return item

            self._table.setItem(row, 0, cell(ts_str))
            t_item = cell(type_str)
            t_item.setForeground(__import__('PyQt6.QtGui', fromlist=['QColor']).QColor(color))
            self._table.setItem(row, 1, t_item)
            a_item = cell(amount_str)
            a_item.setForeground(__import__('PyQt6.QtGui', fromlist=['QColor']).QColor(color))
            self._table.setItem(row, 2, a_item)
            self._table.setItem(row, 3, cell(txn["counterparty"]))
            txn_item = cell(txn_id_text, Qt.AlignmentFlag.AlignLeft)
            txn_item.setToolTip(txn["txn_id"])
            self._table.setItem(row, 4, txn_item)
