"""
ui_qt/other_bank_page.py — 他行卡充值 / 提现（模拟外部渠道，接口可扩展）

本模块仅模拟操作流程，不实际连接外部银行网络。
接口设计为可插拔：替换 BankQueryService.other_bank_deposit/withdraw 实现即可接入真实渠道。
"""
from __future__ import annotations

import sys
import os
from typing import Optional

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QGroupBox, QFormLayout, QComboBox,
    QMessageBox, QTabWidget,
)

from app.services.bank_query_service import BankQueryService
from ui_qt.login_dialog import SessionContext

# 经典银行列表（可扩展）
CLASSIC_BANKS = [
    "中国工商银行 (ICBC)",
    "中国建设银行 (CCB)",
    "中国农业银行 (ABC)",
    "中国银行 (BOC)",
    "交通银行 (BOCOM)",
    "招商银行 (CMB)",
    "中国邮政储蓄银行 (PSBC)",
    "浦发银行 (SPDB)",
    "中信银行 (CITIC)",
    "兴业银行 (CIB)",
    "光大银行 (CEB)",
    "平安银行 (PAB)",
]


class _DepositWorker(QThread):
    finished = pyqtSignal(object)   # float balance or Exception

    def __init__(self, svc: BankQueryService, amount: float, bank_name: str, parent=None):
        super().__init__(parent)
        self._svc = svc
        self._amount = amount
        self._bank = bank_name

    def run(self):
        try:
            balance = self._svc.other_bank_deposit(self._amount, self._bank)
            self.finished.emit(balance)
        except Exception as exc:
            self.finished.emit(exc)


class _WithdrawWorker(QThread):
    finished = pyqtSignal(object)   # float balance or Exception

    def __init__(self, svc: BankQueryService, amount: float, bank_name: str,
                 pay_password: str, parent=None):
        super().__init__(parent)
        self._svc = svc
        self._amount = amount
        self._bank = bank_name
        self._pay_password = pay_password

    def run(self):
        try:
            balance = self._svc.other_bank_withdraw(self._amount, self._bank, self._pay_password)
            self.finished.emit(balance)
        except Exception as exc:
            self.finished.emit(exc)


class OtherBankPage(QWidget):
    """
    客户端他行卡充值 / 提现页

    充值：选来源银行 → 输金额 → 提交（模拟他行转入，写"他行转入"流水）
    提现：选目标银行 → 输金额 + 转账密码 → 提交（写"他行转出"流水）
    """

    # 余额变化信号（供 MainWindow 刷新余额）
    balanceChanged = pyqtSignal(float)

    def __init__(self, session: SessionContext, parent=None):
        super().__init__(parent)
        self._session = session
        self._worker: Optional[QThread] = None
        self._setup_ui()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 16, 24, 16)
        root.setSpacing(14)

        title = QLabel("他行卡充值 / 提现")
        title.setStyleSheet("font-size: 18px; font-weight: bold;")
        subtitle = QLabel("通过其他银行卡向本账户充值，或将资金提现到他行卡（模拟渠道）")
        subtitle.setStyleSheet("color: #64748b; font-size: 12px;")
        root.addWidget(title)
        root.addWidget(subtitle)

        tabs = QTabWidget()
        tabs.addTab(self._make_deposit_tab(), "充值（他行转入）")
        tabs.addTab(self._make_withdraw_tab(), "提现（他行转出）")
        root.addWidget(tabs)
        root.addStretch(1)

    # ------------------------------------------------------------------ 充值 tab
    def _make_deposit_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        info = QLabel(
            "从指定银行卡向本账户充值。\n"
            "实际划账通过银行间结算网络完成（本系统为模拟演示，操作即时到账）。"
        )
        info.setWordWrap(True)
        info.setStyleSheet("color: #475569; font-size: 12px; background: #f1f5f9; "
                           "border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px;")
        layout.addWidget(info)

        box = QGroupBox("充值信息")
        form = QFormLayout(box)
        form.setSpacing(10)

        self._dep_bank = QComboBox()
        self._dep_bank.addItems(CLASSIC_BANKS)
        form.addRow("来源银行:", self._dep_bank)

        self._dep_card = QLineEdit()
        self._dep_card.setPlaceholderText("来源卡号（选填，仅做记录）")
        form.addRow("来源卡号:", self._dep_card)

        self._dep_amount = QLineEdit()
        self._dep_amount.setPlaceholderText("充值金额（元）")
        form.addRow("充值金额:", self._dep_amount)

        layout.addWidget(box)

        self._dep_status = QLabel("")
        self._dep_status.setWordWrap(True)
        self._dep_status.setStyleSheet("font-weight: 600; padding: 4px;")
        layout.addWidget(self._dep_status)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        self._dep_btn = QPushButton("确认充值")
        self._dep_btn.setFixedHeight(34)
        self._dep_btn.setStyleSheet(
            "background: #0f4c81; color: white; border-radius: 4px; font-weight: bold; padding: 0 20px;"
        )
        self._dep_btn.clicked.connect(self._do_deposit)
        btn_row.addWidget(self._dep_btn)
        layout.addLayout(btn_row)
        layout.addStretch(1)
        return w

    # ------------------------------------------------------------------ 提现 tab
    def _make_withdraw_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        info = QLabel(
            "将本账户资金提现到指定银行卡。\n"
            "需验证转账密码。实际出金通过银行间结算网络完成（本系统为模拟演示）。"
        )
        info.setWordWrap(True)
        info.setStyleSheet("color: #475569; font-size: 12px; background: #fff7ed; "
                           "border: 1px solid #fed7aa; border-radius: 6px; padding: 10px;")
        layout.addWidget(info)

        box = QGroupBox("提现信息")
        form = QFormLayout(box)
        form.setSpacing(10)

        self._wth_bank = QComboBox()
        self._wth_bank.addItems(CLASSIC_BANKS)
        form.addRow("目标银行:", self._wth_bank)

        self._wth_card = QLineEdit()
        self._wth_card.setPlaceholderText("目标卡号（选填，仅做记录）")
        form.addRow("目标卡号:", self._wth_card)

        self._wth_amount = QLineEdit()
        self._wth_amount.setPlaceholderText("提现金额（元）")
        form.addRow("提现金额:", self._wth_amount)

        self._wth_pay_pwd = QLineEdit()
        self._wth_pay_pwd.setPlaceholderText("6 位数字转账密码")
        self._wth_pay_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("转账密码:", self._wth_pay_pwd)

        layout.addWidget(box)

        self._wth_status = QLabel("")
        self._wth_status.setWordWrap(True)
        self._wth_status.setStyleSheet("font-weight: 600; padding: 4px;")
        layout.addWidget(self._wth_status)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        self._wth_btn = QPushButton("确认提现")
        self._wth_btn.setFixedHeight(34)
        self._wth_btn.setStyleSheet(
            "background: #b45309; color: white; border-radius: 4px; font-weight: bold; padding: 0 20px;"
        )
        self._wth_btn.clicked.connect(self._do_withdraw)
        btn_row.addWidget(self._wth_btn)
        layout.addLayout(btn_row)
        layout.addStretch(1)
        return w

    # ------------------------------------------------------------------ 业务逻辑
    def _make_service(self) -> BankQueryService:
        return BankQueryService(self._session.config_path, access_token=self._session.access_token)

    def _do_deposit(self) -> None:
        bank = self._dep_bank.currentText()
        raw_amount = self._dep_amount.text().strip()
        try:
            amount = float(raw_amount)
            if amount <= 0:
                raise ValueError
        except ValueError:
            self._dep_status.setStyleSheet("color: #b63c3c; font-weight: 600;")
            self._dep_status.setText("请输入有效的充值金额")
            return

        self._dep_btn.setEnabled(False)
        self._dep_status.setStyleSheet("color: #475569; font-weight: 600;")
        self._dep_status.setText("正在处理，请稍候…")

        svc = self._make_service()
        worker = _DepositWorker(svc, amount, bank, self)
        worker.finished.connect(self._on_deposit_done)
        worker.start()
        self._worker = worker

    def _on_deposit_done(self, result) -> None:
        self._dep_btn.setEnabled(True)
        if isinstance(result, Exception):
            self._dep_status.setStyleSheet("color: #b63c3c; font-weight: 600;")
            self._dep_status.setText(f"充值失败：{result}")
        else:
            self._dep_status.setStyleSheet("color: #177245; font-weight: 600;")
            self._dep_status.setText(f"充值成功！当前余额：{result:,.2f} 元")
            self._dep_amount.clear()
            self._dep_card.clear()
            self.balanceChanged.emit(float(result))

    def _do_withdraw(self) -> None:
        bank = self._wth_bank.currentText()
        raw_amount = self._wth_amount.text().strip()
        pay_password = self._wth_pay_pwd.text().strip()
        try:
            amount = float(raw_amount)
            if amount <= 0:
                raise ValueError
        except ValueError:
            self._wth_status.setStyleSheet("color: #b63c3c; font-weight: 600;")
            self._wth_status.setText("请输入有效的提现金额")
            return
        if not (len(pay_password) == 6 and pay_password.isdigit()):
            self._wth_status.setStyleSheet("color: #b63c3c; font-weight: 600;")
            self._wth_status.setText("请输入 6 位数字转账密码")
            return

        self._wth_btn.setEnabled(False)
        self._wth_status.setStyleSheet("color: #475569; font-weight: 600;")
        self._wth_status.setText("正在处理，请稍候…")

        svc = self._make_service()
        worker = _WithdrawWorker(svc, amount, bank, pay_password, self)
        worker.finished.connect(self._on_withdraw_done)
        worker.start()
        self._worker = worker

    def _on_withdraw_done(self, result) -> None:
        self._wth_btn.setEnabled(True)
        if isinstance(result, Exception):
            self._wth_status.setStyleSheet("color: #b63c3c; font-weight: 600;")
            self._wth_status.setText(f"提现失败：{result}")
        else:
            self._wth_status.setStyleSheet("color: #177245; font-weight: 600;")
            self._wth_status.setText(f"提现成功！当前余额：{result:,.2f} 元")
            self._wth_amount.clear()
            self._wth_pay_pwd.clear()
            self.balanceChanged.emit(float(result))
