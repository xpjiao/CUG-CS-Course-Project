from __future__ import annotations

import os
import sys
from typing import Any, Callable

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from app.services.admin_remote_service import AdminRemoteService


NAV_ITEMS = [
    ("系统总览", "dashboard"),
    ("用户账号管理", "users"),
    ("开户申请审核", "applications"),
    ("交易记录审计", "transactions"),
    ("柜台存取款", "counter"),
    ("异常风控监控", "risk"),
    ("系统操作日志", "logs"),
]


def _money_text(value: Any) -> str:
    try:
        return f"{float(value):,.2f}"
    except Exception:
        return str(value or "")


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _make_table(columns: list[str]) -> QTableWidget:
    table = QTableWidget(0, len(columns))
    table.setHorizontalHeaderLabels(columns)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setAlternatingRowColors(True)
    table.verticalHeader().setVisible(False)
    header = table.horizontalHeader()
    header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    header.setStretchLastSection(True)
    return table


def _fill_table(
    table: QTableWidget,
    rows: list[dict[str, Any]],
    columns: list[tuple[str, str, Callable[[Any], str] | None]],
) -> None:
    table.setRowCount(len(rows))
    table.setColumnCount(len(columns))
    table.setHorizontalHeaderLabels([column[0] for column in columns])
    for row_index, row in enumerate(rows):
        for column_index, (_, key, formatter) in enumerate(columns):
            raw_value = row.get(key)
            text = formatter(raw_value) if formatter else _text(raw_value)
            item = QTableWidgetItem(text)
            if column_index == 0:
                item.setData(Qt.ItemDataRole.UserRole, row)
            table.setItem(row_index, column_index, item)


class StatCard(QFrame):
    def __init__(self, title: str, accent: str, parent=None):
        super().__init__(parent)
        self.setObjectName("StatCard")
        self.setStyleSheet(f"QFrame#StatCard {{ background: white; border: 1px solid #d5dfeb; border-left: 4px solid {accent}; border-radius: 10px; }}")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)
        title_label = QLabel(title)
        title_label.setStyleSheet("color: #61778d; font-size: 12px;")
        self._value_label = QLabel("--")
        self._value_label.setStyleSheet("color: #11283f; font-size: 24px; font-weight: 700;")
        layout.addWidget(title_label)
        layout.addWidget(self._value_label)

    def set_value(self, value: str) -> None:
        self._value_label.setText(value)


class DashboardPage(QWidget):
    def __init__(self, window: AdminMainWindow, parent=None):
        super().__init__(parent)
        self._window = window
        self._cards: dict[str, StatCard] = {}
        self._risk_table = _make_table(["账户", "今日笔数", "单笔峰值", "今日累计"])
        self._setup_ui()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(16)

        header = QHBoxLayout()
        title = QLabel("系统总览看板")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #10253a;")
        subtitle = QLabel("实时查看开户审核、风险交易与系统运行摘要")
        subtitle.setStyleSheet("color: #61778d;")
        title_box = QVBoxLayout()
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        refresh_btn = QPushButton("刷新看板")
        refresh_btn.clicked.connect(self.refresh)
        header.addLayout(title_box)
        header.addStretch(1)
        header.addWidget(refresh_btn)
        root.addLayout(header)

        cards = QGridLayout()
        cards.setHorizontalSpacing(12)
        cards.setVerticalSpacing(12)
        specs = [
            ("registered_users", "注册用户数", "#0f4c81"),
            ("pending_apps", "待审核申请", "#cf7a1e"),
            ("today_txn_count", "今日交易数", "#177245"),
            ("risk_accounts", "风险账户数", "#b63c3c"),
        ]
        for index, (key, title_text, accent) in enumerate(specs):
            card = StatCard(title_text, accent)
            self._cards[key] = card
            cards.addWidget(card, index // 2, index % 2)
        root.addLayout(cards)

        risk_box = QGroupBox("重点风险账户")
        risk_layout = QVBoxLayout(risk_box)
        risk_layout.addWidget(self._risk_table)
        root.addWidget(risk_box)

    def refresh(self) -> None:
        overview = self._window.service.load_overview()
        self._cards["registered_users"].set_value(str(overview["registered_users"]))
        self._cards["pending_apps"].set_value(str(overview["pending_apps"]))
        self._cards["today_txn_count"].set_value(str(overview["today_txn_count"]))
        self._cards["risk_accounts"].set_value(str(overview["risk_accounts"]))
        _fill_table(
            self._risk_table,
            overview["risk_rows"],
            [
                ("账户", "account_id", None),
                ("今日笔数", "txn_count", None),
                ("单笔峰值", "max_amount", _money_text),
                ("今日累计", "total_amount", _money_text),
            ],
        )


class UsersPage(QWidget):
    def __init__(self, window: AdminMainWindow, parent=None):
        super().__init__(parent)
        self._window = window
        self._users_table = _make_table(["账号", "客户端", "默认转入", "持有人", "余额"])
        self._default_to_combo = QComboBox()
        self._default_to_combo.setEditable(True)
        self._setup_ui()

    def _setup_ui(self) -> None:
        root = QHBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(16)

        form_box = QGroupBox("新增用户")
        form_box.setFixedWidth(320)
        form_layout = QVBoxLayout(form_box)
        form_layout.setSpacing(10)
        form = QFormLayout()
        self._account_edit = QLineEdit()
        self._password_edit = QLineEdit()
        self._password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._pay_password_edit = QLineEdit()
        self._pay_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._pay_password_edit.setPlaceholderText("6位数字")
        self._owner_edit = QLineEdit()
        self._initial_balance_edit = QLineEdit("0")
        form.addRow("账号", self._account_edit)
        form.addRow("密码", self._password_edit)
        form.addRow("转账密码", self._pay_password_edit)
        form.addRow("默认转入", self._default_to_combo)
        form.addRow("持有人", self._owner_edit)
        form.addRow("初始余额", self._initial_balance_edit)
        form_layout.addLayout(form)
        create_btn = QPushButton("立即开户")
        create_btn.clicked.connect(self._create_user)
        form_layout.addWidget(create_btn)
        form_layout.addStretch(1)

        right_box = QGroupBox("用户列表")
        right_layout = QVBoxLayout(right_box)
        action_row = QHBoxLayout()
        refresh_btn = QPushButton("刷新")
        refresh_btn.clicked.connect(self.refresh)
        delete_btn = QPushButton("删除选中用户")
        delete_btn.clicked.connect(self._delete_user)
        action_row.addWidget(refresh_btn)
        action_row.addWidget(delete_btn)
        action_row.addStretch(1)
        right_layout.addLayout(action_row)
        right_layout.addWidget(self._users_table)

        root.addWidget(form_box)
        root.addWidget(right_box, 1)

    def refresh(self) -> None:
        account_ids = self._window.service.list_account_ids()
        current_text = self._default_to_combo.currentText()
        self._default_to_combo.blockSignals(True)
        self._default_to_combo.clear()
        self._default_to_combo.addItem("")
        self._default_to_combo.addItems(account_ids)
        self._default_to_combo.setCurrentText(current_text)
        self._default_to_combo.blockSignals(False)

        _fill_table(
            self._users_table,
            self._window.service.list_users(),
            [
                ("账号", "username", None),
                ("客户端", "client_id", None),
                ("默认转入", "default_to", None),
                ("持有人", "owner", None),
                ("余额", "balance", _money_text),
            ],
        )

    def _create_user(self) -> None:
        try:
            initial_balance = float(self._initial_balance_edit.text().strip() or 0)
            result = self._window.service.create_user(
                account_id=self._account_edit.text(),
                password=self._password_edit.text(),
                pay_password=self._pay_password_edit.text(),
                default_to=self._default_to_combo.currentText(),
                initial_balance=initial_balance,
                owner=self._owner_edit.text() or None,
                operator=self._window.admin_user,
            )
        except Exception as exc:
            QMessageBox.critical(self, "新增用户失败", str(exc))
            return

        QMessageBox.information(self, "新增用户成功", f"{result['account_id']} -> {result['client_id']}")
        self._account_edit.clear()
        self._password_edit.clear()
        self._pay_password_edit.clear()
        self._owner_edit.clear()
        self._initial_balance_edit.setText("0")
        self._window.refresh_all()

    def _delete_user(self) -> None:
        row = self._users_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "请选择用户", "请先选择要删除的用户")
            return

        account_id = self._users_table.item(row, 0).text()
        confirm = QMessageBox.question(self, "确认删除", f"确认删除用户 {account_id} 吗？")
        if confirm != QMessageBox.StandardButton.Yes:
            return

        try:
            self._window.service.delete_user(account_id, operator=self._window.admin_user)
        except Exception as exc:
            QMessageBox.critical(self, "删除用户失败", str(exc))
            return

        QMessageBox.information(self, "删除用户成功", account_id)
        self._window.refresh_all()


class ApplicationsPage(QWidget):
    def __init__(self, window: AdminMainWindow, parent=None):
        super().__init__(parent)
        self._window = window
        self._default_to_combo = QComboBox()
        self._default_to_combo.setEditable(True)
        self._pending_table = _make_table(["申请号", "账号", "默认转入", "余额", "创建时间"])
        self._history_table = _make_table(["申请号", "账号", "状态", "客户端", "审核时间"])
        self._setup_ui()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(16)

        form_box = QGroupBox("发起开户申请")
        form_layout = QGridLayout(form_box)
        self._account_edit = QLineEdit()
        self._password_edit = QLineEdit()
        self._password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._pay_password_edit = QLineEdit()
        self._pay_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._pay_password_edit.setPlaceholderText("6位数字")
        self._owner_edit = QLineEdit()
        self._initial_balance_edit = QLineEdit("0")
        form_layout.addWidget(QLabel("账号"), 0, 0)
        form_layout.addWidget(self._account_edit, 0, 1)
        form_layout.addWidget(QLabel("密码"), 0, 2)
        form_layout.addWidget(self._password_edit, 0, 3)
        form_layout.addWidget(QLabel("转账密码"), 1, 0)
        form_layout.addWidget(self._pay_password_edit, 1, 1)
        form_layout.addWidget(QLabel("默认转入"), 1, 2)
        form_layout.addWidget(self._default_to_combo, 1, 3)
        form_layout.addWidget(QLabel("持有人"), 2, 0)
        form_layout.addWidget(self._owner_edit, 2, 1)
        form_layout.addWidget(QLabel("初始余额"), 2, 2)
        form_layout.addWidget(self._initial_balance_edit, 2, 3)
        create_btn = QPushButton("加入待审核列表")
        create_btn.clicked.connect(self._create_application)
        form_layout.addWidget(create_btn, 3, 3)
        root.addWidget(form_box)

        pending_box = QGroupBox("待审核申请")
        pending_layout = QVBoxLayout(pending_box)
        pending_actions = QHBoxLayout()
        refresh_btn = QPushButton("刷新")
        refresh_btn.clicked.connect(self.refresh)
        approve_btn = QPushButton("批准选中申请")
        approve_btn.clicked.connect(self._approve_application)
        reject_btn = QPushButton("拒绝选中申请")
        reject_btn.clicked.connect(self._reject_application)
        pending_actions.addWidget(refresh_btn)
        pending_actions.addWidget(approve_btn)
        pending_actions.addWidget(reject_btn)
        pending_actions.addStretch(1)
        pending_layout.addLayout(pending_actions)
        pending_layout.addWidget(self._pending_table)
        root.addWidget(pending_box)

        history_box = QGroupBox("审核历史")
        history_layout = QVBoxLayout(history_box)
        history_layout.addWidget(self._history_table)
        root.addWidget(history_box)

    def refresh(self) -> None:
        account_ids = self._window.service.list_account_ids()
        current_text = self._default_to_combo.currentText()
        self._default_to_combo.blockSignals(True)
        self._default_to_combo.clear()
        self._default_to_combo.addItem("")
        self._default_to_combo.addItems(account_ids)
        self._default_to_combo.setCurrentText(current_text)
        self._default_to_combo.blockSignals(False)

        items = self._window.service.list_applications()
        pending = [item for item in items if item.get("status") == "pending"]
        history = [item for item in items if item.get("status") != "pending"]
        _fill_table(
            self._pending_table,
            pending,
            [
                ("申请号", "id", None),
                ("账号", "account_id", None),
                ("默认转入", "default_to", None),
                ("余额", "initial_balance", None),
                ("创建时间", "created_at", None),
            ],
        )
        _fill_table(
            self._history_table,
            history,
            [
                ("申请号", "id", None),
                ("账号", "account_id", None),
                ("状态", "status", None),
                ("客户端", "client_id", None),
                ("审核时间", "reviewed_at", None),
            ],
        )

    def _create_application(self) -> None:
        try:
            item = self._window.service.create_application(
                account_id=self._account_edit.text(),
                password=self._password_edit.text(),
                pay_password=self._pay_password_edit.text(),
                default_to=self._default_to_combo.currentText(),
                owner=self._owner_edit.text(),
                initial_balance=self._initial_balance_edit.text(),
                operator=self._window.admin_user,
            )
        except Exception as exc:
            QMessageBox.critical(self, "开户申请失败", str(exc))
            return

        QMessageBox.information(self, "已提交申请", f"申请号：{item['id']}")
        self._account_edit.clear()
        self._password_edit.clear()
        self._pay_password_edit.clear()
        self._owner_edit.clear()
        self._initial_balance_edit.setText("0")
        self._window.refresh_all()

    def _approve_application(self) -> None:
        row = self._pending_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "请选择申请", "请先选择待批准的申请")
            return

        app_id = self._pending_table.item(row, 0).text()
        try:
            item = self._window.service.approve_application(app_id, operator=self._window.admin_user)
        except Exception as exc:
            QMessageBox.critical(self, "批准失败", str(exc))
            return

        QMessageBox.information(self, "批准成功", f"{item['account_id']} 已开户")
        self._window.refresh_all()

    def _reject_application(self) -> None:
        row = self._pending_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "请选择申请", "请先选择待拒绝的申请")
            return

        app_id = self._pending_table.item(row, 0).text()
        try:
            item = self._window.service.reject_application(app_id, operator=self._window.admin_user)
        except Exception as exc:
            QMessageBox.critical(self, "拒绝失败", str(exc))
            return

        QMessageBox.information(self, "已拒绝申请", item["account_id"])
        self._window.refresh_all()


class CounterPage(QWidget):
    def __init__(self, window: AdminMainWindow, parent=None):
        super().__init__(parent)
        self._window = window
        self._setup_ui()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(20)

        header = QHBoxLayout()
        title = QLabel("柜台存取款")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #10253a;")
        subtitle = QLabel("柜台工作人员直接对应存款 / 取款，无需用户转账密码")
        subtitle.setStyleSheet("color: #61778d;")
        title_box = QVBoxLayout()
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header.addLayout(title_box)
        header.addStretch(1)
        root.addLayout(header)

        form_area = QHBoxLayout()
        form_area.setSpacing(20)

        # 存款表单
        deposit_box = QGroupBox("存款")
        deposit_box.setFixedWidth(380)
        deposit_layout = QFormLayout(deposit_box)
        deposit_layout.setSpacing(10)
        deposit_layout.setContentsMargins(16, 20, 16, 20)
        self._dep_acct = QComboBox()
        self._dep_acct.setEditable(True)
        self._dep_acct.setPlaceholderText("输入或选择账号")
        self._dep_amount = QLineEdit()
        self._dep_amount.setPlaceholderText("存入金额")
        self._dep_remark = QLineEdit()
        self._dep_remark.setPlaceholderText("可留空")
        deposit_layout.addRow("账号", self._dep_acct)
        deposit_layout.addRow("金额 (元)", self._dep_amount)
        deposit_layout.addRow("备注", self._dep_remark)
        self._dep_result = QLabel("")
        self._dep_result.setStyleSheet("color: #177245; font-weight: 700;")
        self._dep_result.setWordWrap(True)
        deposit_layout.addRow(self._dep_result)
        dep_btn = QPushButton("确认存款")
        dep_btn.setStyleSheet("background: #177245; color: white; padding: 8px; font-weight: 700; border-radius: 4px;")
        dep_btn.clicked.connect(self._do_deposit)
        deposit_layout.addRow(dep_btn)

        # 取款表单
        withdraw_box = QGroupBox("取款")
        withdraw_box.setFixedWidth(380)
        withdraw_layout = QFormLayout(withdraw_box)
        withdraw_layout.setSpacing(10)
        withdraw_layout.setContentsMargins(16, 20, 16, 20)
        self._wth_acct = QComboBox()
        self._wth_acct.setEditable(True)
        self._wth_acct.setPlaceholderText("输入或选择账号")
        self._wth_amount = QLineEdit()
        self._wth_amount.setPlaceholderText("取出金额")
        self._wth_remark = QLineEdit()
        self._wth_remark.setPlaceholderText("可留空")
        withdraw_layout.addRow("账号", self._wth_acct)
        withdraw_layout.addRow("金额 (元)", self._wth_amount)
        withdraw_layout.addRow("备注", self._wth_remark)
        self._wth_result = QLabel("")
        self._wth_result.setStyleSheet("color: #b63c3c; font-weight: 700;")
        self._wth_result.setWordWrap(True)
        withdraw_layout.addRow(self._wth_result)
        wth_btn = QPushButton("确认取款")
        wth_btn.setStyleSheet("background: #b63c3c; color: white; padding: 8px; font-weight: 700; border-radius: 4px;")
        wth_btn.clicked.connect(self._do_withdraw)
        withdraw_layout.addRow(wth_btn)

        form_area.addWidget(deposit_box)
        form_area.addWidget(withdraw_box)
        form_area.addStretch(1)
        root.addLayout(form_area)
        root.addStretch(1)

    def refresh(self) -> None:
        account_ids = self._window.service.list_account_ids()
        for combo in (self._dep_acct, self._wth_acct):
            current = combo.currentText()
            combo.blockSignals(True)
            combo.clear()
            combo.addItems(account_ids)
            combo.setCurrentText(current)
            combo.blockSignals(False)

    def _do_deposit(self) -> None:
        acct = self._dep_acct.currentText().strip()
        remark = self._dep_remark.text().strip()
        try:
            amount = float(self._dep_amount.text().strip())
        except ValueError:
            self._dep_result.setStyleSheet("color: #b63c3c; font-weight: 700;")
            self._dep_result.setText("金额格式错误")
            return
        try:
            result = self._window.service.counter_deposit(
                account_id=acct, amount=amount, remark=remark, operator=self._window.admin_user
            )
        except Exception as exc:
            self._dep_result.setStyleSheet("color: #b63c3c; font-weight: 700;")
            self._dep_result.setText(f"存款失败：{exc}")
            return
        self._dep_result.setStyleSheet("color: #177245; font-weight: 700;")
        self._dep_result.setText(f"存入 {result['amount']:.2f} 元成功，账户余额：{result['balance']:.2f}")
        self._dep_amount.clear()
        self._dep_remark.clear()
        self._window.refresh_all()

    def _do_withdraw(self) -> None:
        acct = self._wth_acct.currentText().strip()
        remark = self._wth_remark.text().strip()
        try:
            amount = float(self._wth_amount.text().strip())
        except ValueError:
            self._wth_result.setStyleSheet("color: #b63c3c; font-weight: 700;")
            self._wth_result.setText("金额格式错误")
            return
        try:
            result = self._window.service.counter_withdraw(
                account_id=acct, amount=amount, remark=remark, operator=self._window.admin_user
            )
        except Exception as exc:
            self._wth_result.setStyleSheet("color: #b63c3c; font-weight: 700;")
            self._wth_result.setText(f"取款失败：{exc}")
            return
        self._wth_result.setStyleSheet("color: #177245; font-weight: 700;")
        self._wth_result.setText(f"取出 {result['amount']:.2f} 元成功，账户余额：{result['balance']:.2f}")
        self._wth_amount.clear()
        self._wth_remark.clear()
        self._window.refresh_all()


class TransactionsPage(QWidget):
    def __init__(self, window: AdminMainWindow, parent=None):
        super().__init__(parent)
        self._window = window
        self._table = _make_table(["流水号", "时间", "类型", "账户", "客户端", "对手方", "金额", "余额"])
        self._setup_ui()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(16)
        header = QHBoxLayout()
        title = QLabel("交易记录审计")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #10253a;")
        refresh_btn = QPushButton("刷新交易")
        refresh_btn.clicked.connect(self.refresh)
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(refresh_btn)
        root.addLayout(header)
        root.addWidget(self._table)

    def refresh(self) -> None:
        _fill_table(
            self._table,
            self._window.service.list_transactions(),
            [
                ("流水号", "id", None),
                ("时间", "ts", None),
                ("类型", "type", None),
                ("账户", "account_id", None),
                ("客户端", "client_id", None),
                ("对手方", "peer", None),
                ("金额", "amount", _money_text),
                ("余额", "balance_after", _money_text),
            ],
        )


class RiskPage(QWidget):
    def __init__(self, window: AdminMainWindow, parent=None):
        super().__init__(parent)
        self._window = window
        self._table = _make_table(["账户", "今日笔数", "单笔峰值", "今日累计"])
        self._setup_ui()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(16)
        header = QHBoxLayout()
        title = QLabel("异常风控监控")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #10253a;")
        refresh_btn = QPushButton("刷新风险")
        refresh_btn.clicked.connect(self.refresh)
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(refresh_btn)
        root.addLayout(header)
        root.addWidget(self._table)

    def refresh(self) -> None:
        _fill_table(
            self._table,
            self._window.service.list_risk_rows(),
            [
                ("账户", "account_id", None),
                ("今日笔数", "txn_count", None),
                ("单笔峰值", "max_amount", _money_text),
                ("今日累计", "total_amount", _money_text),
            ],
        )


class LogsPage(QWidget):
    def __init__(self, window: AdminMainWindow, parent=None):
        super().__init__(parent)
        self._window = window
        self._table = _make_table(["时间", "操作人", "动作", "结果", "详情"])
        self._setup_ui()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(16)
        header = QHBoxLayout()
        title = QLabel("系统操作日志")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #10253a;")
        refresh_btn = QPushButton("刷新日志")
        refresh_btn.clicked.connect(self.refresh)
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(refresh_btn)
        root.addLayout(header)
        root.addWidget(self._table)

    def refresh(self) -> None:
        _fill_table(
            self._table,
            self._window.service.list_logs(),
            [
                ("时间", "time", None),
                ("操作人", "operator", None),
                ("动作", "action", None),
                ("结果", "status", None),
                ("详情", "detail", None),
            ],
        )


class AdminMainWindow(QMainWindow):
    def __init__(self, service: AdminRemoteService, admin_user: str, parent=None):
        super().__init__(parent)
        self.service = service
        self.admin_user = admin_user
        self._logout_logged = False
        self._stack = QStackedWidget()
        self._nav_list = QListWidget()
        self._pages: list[QWidget] = []
        self._setup_ui()
        self.refresh_all()

    def _setup_ui(self) -> None:
        self.setWindowTitle("Kerberos 银行系统 - 管理员控制台")
        self.resize(1280, 820)
        self.setMinimumSize(1120, 720)

        central = QWidget()
        central.setObjectName("AdminRoot")
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        nav = QWidget()
        nav.setFixedWidth(220)
        nav.setStyleSheet("background: #0d2238;")
        nav_layout = QVBoxLayout(nav)
        nav_layout.setContentsMargins(0, 0, 0, 0)
        nav_layout.setSpacing(0)

        header_widget = QWidget()
        header_widget.setStyleSheet("background: #08172a; padding: 18px 16px;")
        header_layout = QVBoxLayout(header_widget)
        header_layout.setContentsMargins(16, 18, 16, 18)
        title = QLabel("管理员控制台")
        title.setStyleSheet("color: white; font-size: 16px; font-weight: 700;")
        user_label = QLabel(self.admin_user)
        user_label.setStyleSheet("color: #9db0c5; font-size: 12px;")
        hint = QLabel("远程 V 管理端")
        hint.setStyleSheet("color: #5f7893; font-size: 11px;")
        header_layout.addWidget(title)
        header_layout.addWidget(user_label)
        header_layout.addWidget(hint)
        nav_layout.addWidget(header_widget)

        self._nav_list.setStyleSheet(
            "QListWidget { background: #0d2238; border: none; color: #d7e2ee; }"
            "QListWidget::item { padding: 14px 18px; font-size: 13px; }"
            "QListWidget::item:selected { background: #114b7d; color: white; }"
            "QListWidget::item:hover { background: #16365a; }"
        )
        for label, _ in NAV_ITEMS:
            QListWidgetItem(label, self._nav_list)
        self._nav_list.currentRowChanged.connect(self._stack.setCurrentIndex)
        nav_layout.addWidget(self._nav_list, 1)

        exit_btn = QPushButton("退出管理员")
        exit_btn.setStyleSheet(
            "QPushButton { background: #132d48; color: #d7e2ee; border: none; padding: 12px; }"
            "QPushButton:hover { background: #b63c3c; color: white; }"
        )
        exit_btn.clicked.connect(self.close)
        nav_layout.addWidget(exit_btn)
        root.addWidget(nav)

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)

        self._pages = [
            DashboardPage(self),
            UsersPage(self),
            ApplicationsPage(self),
            TransactionsPage(self),
            CounterPage(self),
            RiskPage(self),
            LogsPage(self),
        ]
        for page in self._pages:
            self._stack.addWidget(page)
        content_layout.addWidget(self._stack, 1)
        root.addWidget(content, 1)

        self._nav_list.setCurrentRow(0)

    def refresh_all(self) -> None:
        for page in self._pages:
            refresh = getattr(page, "refresh", None)
            if callable(refresh):
                refresh()

    def closeEvent(self, event) -> None:
        if not self._logout_logged:
            self.service.append_log("管理员退出", f"{self.admin_user} 退出后台", status="success", operator=self.admin_user)
            self._logout_logged = True
        super().closeEvent(event)