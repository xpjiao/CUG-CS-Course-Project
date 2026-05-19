"""
ui_qt/transfer_page.py — 转账页（含三阶段进度条 + Kerberos 协议日志）
对应 C++ ui_qt/TransferPage.cpp
"""
from __future__ import annotations
import json
import sys, os
from pathlib import Path
from typing import Optional

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from PyQt6.QtCore import Qt, QThread, pyqtSignal, QMetaObject, Q_ARG
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QTextEdit, QProgressBar, QGroupBox,
    QFormLayout, QMessageBox, QComboBox, QDialog, QDialogButtonBox,
)
from PyQt6.QtGui import QColor

from app.transfer.transfer_types import TransferRequest, TransferResult, TransferState
from app.transfer.transfer_orchestrator import TransferOrchestrator

# 大额转账阈值（单位：元）
_LARGE_AMOUNT_THRESHOLD = 10_000.0


class _ConfirmLargeTransferDialog(QDialog):
    """大额转账二次确认对话框（金额 ≥ 阈值时弹出）"""

    def __init__(
        self,
        from_account: str,
        to_account: str,
        owner: str,
        amount: float,
        purpose: str,
        parent=None,
    ):
        super().__init__(parent)
        self.setWindowTitle("⚠  大额转账确认")
        self.setFixedWidth(380)
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.setStyleSheet("QDialog { background: #fffbeb; }")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 16)
        layout.setSpacing(12)

        warn_lbl = QLabel("⚠  您即将进行大额转账，请仔细核对以下信息")
        warn_lbl.setStyleSheet("color: #b45309; font-weight: bold; font-size: 14px;")
        warn_lbl.setWordWrap(True)
        layout.addWidget(warn_lbl)

        owner_disp = owner if owner not in ("", "—", "(查询失败)") else "未知"
        info_html = (
            f"转出账号：<b>{from_account}</b><br>"
            f"收款账号：<b>{to_account}</b><br>"
            f"收款人名：<b>{owner_disp}</b><br>"
            f"转账金额：<b style='color:#dc2626'>¥&thinsp;{amount:,.2f}</b><br>"
            f"备    注：{purpose}"
        )
        info_lbl = QLabel(info_html)
        info_lbl.setTextFormat(Qt.TextFormat.RichText)
        info_lbl.setStyleSheet(
            "background:#fef9c3; border:1px solid #fde68a; border-radius:6px;"
            "padding:10px 12px; font-size:13px; line-height:1.6;"
        )
        info_lbl.setWordWrap(True)
        layout.addWidget(info_lbl)

        remind_lbl = QLabel("转账一旦成功不可撤销，确认无误后再点击「确认转账」。")
        remind_lbl.setStyleSheet("color: #6b7280; font-size: 12px;")
        remind_lbl.setWordWrap(True)
        layout.addWidget(remind_lbl)

        btn_box = QDialogButtonBox()
        confirm_btn = btn_box.addButton("确认转账", QDialogButtonBox.ButtonRole.AcceptRole)
        confirm_btn.setStyleSheet(
            "background:#dc2626; color:white; font-weight:bold; "
            "min-height:34px; border-radius:4px; padding: 0 18px;"
        )
        cancel_btn = btn_box.addButton("取消", QDialogButtonBox.ButtonRole.RejectRole)
        cancel_btn.setStyleSheet(
            "background:#6b7280; color:white; min-height:34px; "
            "border-radius:4px; padding: 0 18px;"
        )
        btn_box.accepted.connect(self.accept)
        btn_box.rejected.connect(self.reject)
        layout.addWidget(btn_box)
from app.services.bank_query_service import BankQueryService
from ui_qt.login_dialog import SessionContext

# 阶段标签
_STAGE_LABELS = {
    TransferState.PREPARING:   "准备中",
    TransferState.AS_AUTH:     "AS 认证",
    TransferState.TGS_TICKET:  "TGS 票据",
    TransferState.V_VERIFY:    "V 验证",
    TransferState.COMPLETED:   "完成",
    TransferState.FAILED:      "失败",
}

_STAGE_INDEX = {
    TransferState.PREPARING:  0,
    TransferState.AS_AUTH:    1,
    TransferState.TGS_TICKET: 2,
    TransferState.V_VERIFY:   3,
    TransferState.COMPLETED:  4,
    TransferState.FAILED:     4,
}


class _Worker(QThread):
    """在 QThread 中执行转账，通过信号通知主线程"""
    progress = pyqtSignal(object, str)   # (TransferState, msg)
    finished = pyqtSignal(object)        # TransferResult

    def __init__(self, orchestrator: TransferOrchestrator,
                 request: TransferRequest, parent=None):
        super().__init__(parent)
        self._orch    = orchestrator
        self._request = request

    def run(self):
        def on_progress(state: TransferState, msg: str):
            self.progress.emit(state, msg)

        def on_finished(result: TransferResult):
            self.finished.emit(result)

        self._orch._on_progress = on_progress
        self._orch._on_finished = on_finished
        self._orch.start_transfer(self._request)
        # 等待 orchestrator 内部线程完成
        if self._orch._thread:
            self._orch._thread.join(timeout=60)


class TransferPage(QWidget):
    # 转账完成信号，供 MainWindow 刷新余额用
    transferCompleted = pyqtSignal()
    transferStateChanged = pyqtSignal(object, str)

    def __init__(self, session: SessionContext, parent=None):
        super().__init__(parent)
        self._session = session
        self._worker: Optional[_Worker] = None
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 16, 24, 16)
        layout.setSpacing(12)

        title = QLabel("Kerberos+RSA 安全转账")
        title.setStyleSheet("font-size: 18px; font-weight: bold;")
        layout.addWidget(title)

        # 表单
        form_box = QGroupBox("转账信息")
        form = QFormLayout(form_box)

        # 常用收款人下拉
        self._fav_combo = QComboBox()
        self._fav_combo.setPlaceholderText("从常用收款人中选择…")
        self._fav_combo.currentIndexChanged.connect(self._on_fav_selected)
        form.addRow("常用收款人:", self._fav_combo)
        self._load_fav_combo()

        # 收款账号 + 查询按鈕
        to_widget = QWidget()
        to_row = QHBoxLayout(to_widget)
        to_row.setContentsMargins(0, 0, 0, 0)
        self._to_edit = QLineEdit()
        self._to_edit.setPlaceholderText("输入收款账号")
        self._to_edit.editingFinished.connect(self._lookup_owner)
        self._lookup_btn = QPushButton("查询")
        self._lookup_btn.setFixedWidth(52)
        self._lookup_btn.clicked.connect(self._lookup_owner)
        to_row.addWidget(self._to_edit)
        to_row.addWidget(self._lookup_btn)
        form.addRow("收款账号:", to_widget)

        # 持有人只读显示 + 加入常用
        owner_widget = QWidget()
        owner_row = QHBoxLayout(owner_widget)
        owner_row.setContentsMargins(0, 0, 0, 0)
        self._owner_label = QLabel("—")
        self._owner_label.setStyleSheet("color: #475569; font-weight: 600;")
        self._add_fav_btn = QPushButton("＋ 加入常用")
        self._add_fav_btn.setFixedWidth(88)
        self._add_fav_btn.setEnabled(False)
        self._add_fav_btn.clicked.connect(self._add_favorite)
        owner_row.addWidget(self._owner_label)
        owner_row.addStretch(1)
        owner_row.addWidget(self._add_fav_btn)
        form.addRow("持有人:", owner_widget)

        self._amount_edit = QLineEdit()
        self._amount_edit.setPlaceholderText("如 100.00")
        self._purpose_edit = QLineEdit()
        self._purpose_edit.setPlaceholderText("转账备注（可选）")
        self._pay_password_edit = QLineEdit()
        self._pay_password_edit.setPlaceholderText("6位数字转账密码")
        self._pay_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("转账金额:", self._amount_edit)
        form.addRow("备注:", self._purpose_edit)
        form.addRow("转账密码:", self._pay_password_edit)
        layout.addWidget(form_box)

        # 三阶段进度条
        prog_box = QGroupBox("协议执行进度")
        prog_layout = QVBoxLayout(prog_box)
        self._progress_bar = QProgressBar()
        self._progress_bar.setRange(0, 4)
        self._progress_bar.setValue(0)
        self._progress_label = QLabel("等待操作")
        self._progress_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        prog_layout.addWidget(self._progress_bar)
        prog_layout.addWidget(self._progress_label)

        # 三阶段步骤标签
        steps_layout = QHBoxLayout()
        self._step_labels = []
        for name in ["① AS 认证", "② TGS 票据", "③ V 验证", "✓ 完成"]:
            lbl = QLabel(name)
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            lbl.setStyleSheet("color: #94a3b8; font-size: 11px;")
            steps_layout.addWidget(lbl)
            self._step_labels.append(lbl)
        prog_layout.addLayout(steps_layout)
        layout.addWidget(prog_box)

        # Kerberos 协议日志面板
        log_box = QGroupBox("Kerberos 协议日志")
        log_layout = QVBoxLayout(log_box)
        self._log_edit = QTextEdit()
        self._log_edit.setReadOnly(True)
        self._log_edit.setMaximumHeight(150)
        self._log_edit.setStyleSheet("""
            QTextEdit { background: #0f172a; color: #94a3b8;
                        font-family: Consolas, monospace; font-size: 13px; }
        """)
        log_layout.addWidget(self._log_edit)
        layout.addWidget(log_box)

        # 加密数据展示面板
        crypto_box = QGroupBox("本次转账加密数据")
        crypto_box.setStyleSheet("QGroupBox { font-size: 15px; font-weight: bold; }")
        crypto_outer = QHBoxLayout(crypto_box)
        crypto_outer.setSpacing(12)

        # 左：明文
        plain_col = QVBoxLayout()
        plain_title = QLabel("明  文")
        plain_title.setStyleSheet(
            "font-size: 17px; font-weight: bold; color: #1e40af; padding-bottom: 2px;"
        )
        self._plain_edit = QTextEdit()
        self._plain_edit.setReadOnly(True)
        self._plain_edit.setMinimumHeight(120)
        self._plain_edit.setStyleSheet("""
            QTextEdit {
                background: #eff6ff;
                color: #0f172a;
                border: 1px solid #93c5fd;
                border-radius: 4px;
                font-size: 18px;
                font-family: Microsoft YaHei, sans-serif;
                padding: 6px;
            }
        """)
        plain_col.addWidget(plain_title)
        plain_col.addWidget(self._plain_edit)
        crypto_outer.addLayout(plain_col)

        # 右：密文
        cipher_col = QVBoxLayout()
        cipher_title = QLabel("密  文")
        cipher_title.setStyleSheet(
            "font-size: 17px; font-weight: bold; color: #7c3aed; padding-bottom: 2px;"
        )
        self._cipher_edit = QTextEdit()
        self._cipher_edit.setReadOnly(True)
        self._cipher_edit.setMinimumHeight(120)
        self._cipher_edit.setStyleSheet("""
            QTextEdit {
                background: #1e1b4b;
                color: #c4b5fd;
                border: 1px solid #7c3aed;
                border-radius: 4px;
                font-size: 14px;
                font-family: Consolas, monospace;
                padding: 6px;
            }
        """)
        cipher_col.addWidget(cipher_title)
        cipher_col.addWidget(self._cipher_edit)
        crypto_outer.addLayout(cipher_col)

        layout.addWidget(crypto_box)

        # 按钮行
        btn_layout = QHBoxLayout()
        self._btn_transfer = QPushButton("执行转账")
        self._btn_transfer.setFixedHeight(36)
        self._btn_transfer.setStyleSheet(
            "background: #3b82f6; color: white; border-radius: 4px; font-weight: bold;"
        )
        self._btn_transfer.clicked.connect(self._on_transfer)
        btn_layout.addStretch()
        btn_layout.addWidget(self._btn_transfer)
        layout.addLayout(btn_layout)

    def _log(self, msg: str):
        self._log_edit.append(msg)

    # ------------------------------------------------------------------ 常用收款人
    def _fav_path(self) -> Path:
        p = Path.home() / ".kerberos_bank"
        p.mkdir(exist_ok=True)
        return p / f"favorites_{self._session.account_id}.json"

    def _load_favorites(self) -> list[dict]:
        try:
            fp = self._fav_path()
            if fp.exists():
                data = json.loads(fp.read_text("utf-8"))
                if isinstance(data, list):
                    return data
        except Exception:
            pass
        return []

    def _save_favorites(self, favs: list[dict]) -> None:
        try:
            self._fav_path().write_text(
                json.dumps(favs, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except Exception:
            pass

    def _load_fav_combo(self) -> None:
        self._fav_combo.blockSignals(True)
        self._fav_combo.clear()
        self._fav_combo.addItem("从常用收款人中选择…", None)
        for fav in self._load_favorites():
            label = f"{fav['account_id']}  ({fav.get('owner', '?')})"
            self._fav_combo.addItem(label, fav)
        self._fav_combo.setCurrentIndex(0)
        self._fav_combo.blockSignals(False)

    def _on_fav_selected(self, index: int) -> None:
        fav = self._fav_combo.itemData(index)
        if fav and isinstance(fav, dict):
            self._to_edit.setText(fav.get("account_id", ""))
            self._owner_label.setText(fav.get("owner", "—"))
            self._add_fav_btn.setEnabled(False)

    def _lookup_owner(self) -> None:
        account_id = self._to_edit.text().strip()
        if not account_id:
            self._owner_label.setText("—")
            self._add_fav_btn.setEnabled(False)
            return
        try:
            svc = BankQueryService(self._session.config_path)
            rep = svc._request({"action": "resolve_account", "account_id": account_id})
            if rep.get("ok"):
                owner = rep.get("owner") or "—"
                self._owner_label.setText(owner)
                # 检查是否已在常用列表
                favs = self._load_favorites()
                already = any(f.get("account_id") == account_id for f in favs)
                self._add_fav_btn.setEnabled(not already)
            else:
                self._owner_label.setText(f"（{rep.get('error', '未找到账户')}）")
                self._add_fav_btn.setEnabled(False)
        except Exception:
            self._owner_label.setText("（查询失败）")
            self._add_fav_btn.setEnabled(False)

    def _add_favorite(self) -> None:
        account_id = self._to_edit.text().strip()
        owner = self._owner_label.text()
        if not account_id or not owner or owner.startswith("（") or owner == "—":
            return
        favs = self._load_favorites()
        if any(f.get("account_id") == account_id for f in favs):
            QMessageBox.information(self, "已存在", f"{account_id} 已在常用收款人中")
            return
        favs.append({"account_id": account_id, "owner": owner})
        self._save_favorites(favs)
        self._load_fav_combo()
        self._add_fav_btn.setEnabled(False)
        QMessageBox.information(self, "已添加", f"{account_id}\uff08{owner}\uff09已加入常用收款人")

    # ------------------------------------------------------------------ 展示
    def _set_step(self, idx: int, active: bool = True):
        for i, lbl in enumerate(self._step_labels):
            if i < idx:
                lbl.setStyleSheet("color: #22c55e; font-size: 11px; font-weight: bold;")
            elif i == idx and active:
                lbl.setStyleSheet("color: #3b82f6; font-size: 11px; font-weight: bold;")
            else:
                lbl.setStyleSheet("color: #94a3b8; font-size: 11px;")

    def _on_progress(self, state: TransferState, msg: str):
        """来自 worker 线程的进度回调（在主线程通过信号调用）"""
        idx = _STAGE_INDEX.get(state, 0)
        self._progress_bar.setValue(idx)
        self._progress_label.setText(_STAGE_LABELS.get(state, "处理中"))
        self._set_step(idx)
        self._log(f"  {msg}")
        self.transferStateChanged.emit(state, msg)

        # 提取密文并填入密文区
        if "E_Kcv[Authenticator]" in msg and "=" in msg:
            val = msg.split("=", 1)[1].strip()
            self._cipher_edit.append(f"认证令牌 (E_Kcv[Authenticator]):")
            self._cipher_edit.append(val)
            self._cipher_edit.append("")
        elif "E_Kcv[TransferData]" in msg and "=" in msg:
            val = msg.split("=", 1)[1].strip()
            self._cipher_edit.append(f"转账数据 (E_Kcv[TransferData]):")
            self._cipher_edit.append(val)
            self._cipher_edit.append("")
        elif "E_Kcv[返回结果]" in msg and "=" in msg:
            val = msg.split("=", 1)[1].strip()
            self._cipher_edit.append(f"返回结果 (E_Kcv[Result]):")
            self._cipher_edit.append(val)

    def _on_finished(self, result: TransferResult):
        """转账完成回调"""
        self._btn_transfer.setEnabled(True)
        # 在明文区追加转账结果（对应右侧 E_Kcv[返回结果] 解密后的含义）
        result_text = "✓ 转账成功" if result.success else f"✗ {result.summary}"
        self._plain_edit.append(f"\n转账结果：{result_text}")
        if result.success:
            self._progress_bar.setValue(4)
            self._progress_label.setText("✓  转账成功")
            self._set_step(4)
            self._log(f"\n[✓] {result.summary}")
            self._log(f"    {result.detail}")
            self.transferStateChanged.emit(TransferState.COMPLETED, result.summary)
            self.transferCompleted.emit()
        else:
            self._progress_label.setText(f"✗  {result.summary}")
            self._log(f"\n[✗] {result.summary}: {result.detail}")
            self.transferStateChanged.emit(TransferState.FAILED, result.summary)
            QMessageBox.warning(self, "转账失败", result.summary + "\n" + result.detail)

    def _on_transfer(self):
        to_account = self._to_edit.text().strip()
        amount     = self._amount_edit.text().strip()
        purpose    = self._purpose_edit.text().strip() or "转账"
        pay_password = self._pay_password_edit.text().strip()

        if not to_account:
            QMessageBox.warning(self, "输入错误", "请填写收款账号")
            return
        if not amount:
            QMessageBox.warning(self, "输入错误", "请填写转账金额")
            return
        try:
            amt_f = float(amount)
            if amt_f <= 0:
                raise ValueError
        except ValueError:
            QMessageBox.warning(self, "输入错误", "金额必须是正数")
            return
        if to_account == self._session.account_id:
            QMessageBox.warning(self, "输入错误", "不能向自己转账")
            return
        if not (len(pay_password) == 6 and pay_password.isdigit()):
            QMessageBox.warning(self, "输入错误", "请输入 6 位数字转账密码")
            return

        # 大额转账二次确认
        if amt_f >= _LARGE_AMOUNT_THRESHOLD:
            owner_text = self._owner_label.text()
            dlg = _ConfirmLargeTransferDialog(
                from_account=self._session.account_id,
                to_account=to_account,
                owner=owner_text,
                amount=amt_f,
                purpose=purpose or "转账",
                parent=self,
            )
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return

        # 禁用按钮，清空日志，重置进度
        self._btn_transfer.setEnabled(False)
        self._log_edit.clear()
        self._progress_bar.setValue(0)
        self._progress_label.setText("准备中...")
        self._set_step(-1)
        self._log(f"[>] 发起转账：{self._session.account_id} → {to_account}  ¥{amount}")

        # 清空并预填明文区
        self._plain_edit.clear()
        self._cipher_edit.clear()
        _disp_purpose = purpose if purpose and purpose != "转账" else "(无)"
        self._plain_edit.setPlainText(
            f"发款账号：{self._session.account_id}\n"
            f"收款账号：{to_account}\n"
            f"金    额：¥{amount}\n"
            f"备    注：{_disp_purpose}"
        )

        req = TransferRequest(
            config_path=self._session.config_path,
            client_id=self._session.client_id,
            from_account=self._session.account_id,
            to_account=to_account,
            amount=amount,
            purpose=purpose,
            pay_password=pay_password,
        )

        orch = TransferOrchestrator()
        worker = _Worker(orch, req, self)
        worker.progress.connect(self._on_progress)
        worker.finished.connect(self._on_finished)
        worker.start()
        self._worker = worker
