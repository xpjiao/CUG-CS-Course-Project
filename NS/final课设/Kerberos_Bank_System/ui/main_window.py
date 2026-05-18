import base64
import random
import re
import secrets
import tkinter as tk
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText


STEP_PENDING = "pending"
STEP_RUNNING = "running"
STEP_SUCCESS = "success"
STEP_FAILED = "failed"


@dataclass
class StepItem:
    title: str
    detail: str
    status: str = STEP_PENDING
    error: str = ""
    header_preview: str = ""


class MainWindow(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Kerberos + RSA 银行转账系统演示界面")
        self.geometry("1380x920")
        self.minsize(1180, 760)

        self.project_root = Path(__file__).resolve().parents[1]
        self.logs_dir = self.project_root / "logs"
        self.audit_log = self.logs_dir / "audit.log"
        self.security_log = self.logs_dir / "security_events.log"
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.audit_log.touch(exist_ok=True)
        self.security_log.touch(exist_ok=True)

        self.alert_var = tk.StringVar(value="系统就绪：等待发起认证并转账")
        self.kerberos_status_var = tk.StringVar(value="未执行")
        self.session_id_var = tk.StringVar(value="-")
        self.ticket_check_var = tk.StringVar(value="-")
        self.rsa_check_var = tk.StringVar(value="-")
        self.hmac_check_var = tk.StringVar(value="-")
        self.result_code_var = tk.StringVar(value="-")
        self.replay_check_var = tk.StringVar(value="-")
        self.crypto_format_var = tk.StringVar(value="HEX")
        self.fail_mode_var = tk.StringVar(value="NONE")

        self.client_id_var = tk.StringVar(value="CLIENT_A")
        self.txn_id_var = tk.StringVar(value=self._generate_txn_id())
        self.from_account_var = tk.StringVar()
        self.to_account_var = tk.StringVar()
        self.amount_var = tk.StringVar()
        self.operator_id_var = tk.StringVar(value="OP_A")
        self.timestamp_var = tk.StringVar(value=self._now_str())

        self.running = False
        self.current_step_idx = 0
        self.crypto_data: dict[str, bytes | str] = {}

        self.steps = [
            StepItem("Step1 C->AS", "发送 AS_REQ，申请 TGT"),
            StepItem("Step2 AS->C", "返回 AS_REP，分发 TGT 与 Kctgs"),
            StepItem("Step3 C->TGS", "发送 TGS_REQ，申请业务服务票据"),
            StepItem("Step4 TGS->C", "返回 TGS_REP，分发 Ticket_v / Kcv / Session_ID"),
            StepItem("Step5 C->V", "发送 V_REQ，携带票据、认证器与加密业务请求"),
            StepItem("Step6 V->C", "返回 V_REP，完成身份认证与安全校验"),
        ]

        self.step_fail_mapping = {
            "HMAC_FAIL": 5,
            "TICKET_EXPIRED": 4,
            "REPLAY_DETECTED": 5,
            "SIGNATURE_INVALID": 6,
        }

        self._build_ui()
        self._update_timestamp()
        self._refresh_step_buttons()
        self._refresh_log_views()

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(4, weight=1)

        self.alert_label = tk.Label(
            self,
            textvariable=self.alert_var,
            bg="#173753",
            fg="white",
            font=("Microsoft YaHei", 10, "bold"),
            padx=12,
            pady=8,
            anchor="w",
        )
        self.alert_label.grid(row=0, column=0, sticky="ew")

        kerberos_frame = ttk.LabelFrame(self, text="Kerberos 六步过程展示")
        kerberos_frame.grid(row=1, column=0, padx=10, pady=(10, 6), sticky="ew")
        kerberos_frame.columnconfigure(0, weight=1)
        kerberos_frame.rowconfigure(1, weight=1)

        steps_row = ttk.Frame(kerberos_frame)
        steps_row.grid(row=0, column=0, sticky="ew", padx=8, pady=8)
        for col in range(6):
            steps_row.columnconfigure(col, weight=1)

        self.step_buttons: list[tk.Button] = []
        for idx, step in enumerate(self.steps):
            btn = tk.Button(
                steps_row,
                text=step.title,
                relief="flat",
                fg="white",
                bg="#6C757D",
                activebackground="#5B636A",
                activeforeground="white",
                command=lambda i=idx: self._show_step_detail(i),
                padx=6,
                pady=10,
            )
            btn.grid(row=0, column=idx, sticky="ew", padx=4)
            self.step_buttons.append(btn)

        self.step_detail = ScrolledText(kerberos_frame, height=5, wrap="word", font=("Consolas", 10))
        self.step_detail.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self.step_detail.insert("1.0", "点击任一步骤可查看报文字段预览与错误信息。")
        self.step_detail.configure(state="disabled")

        middle = ttk.Frame(self)
        middle.grid(row=2, column=0, padx=10, pady=6, sticky="nsew")
        middle.columnconfigure(0, weight=2)
        middle.columnconfigure(1, weight=1)
        middle.rowconfigure(0, weight=1)

        form_frame = ttk.LabelFrame(middle, text="转账操作主界面")
        form_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        form_frame.columnconfigure(1, weight=1)

        fields = [
            ("客户端编号", self.client_id_var),
            ("交易流水号", self.txn_id_var),
            ("付款账户", self.from_account_var),
            ("收款账户", self.to_account_var),
            ("转账金额", self.amount_var),
            ("操作员编号", self.operator_id_var),
            ("发起时间", self.timestamp_var),
        ]

        for row, (label, var) in enumerate(fields):
            ttk.Label(form_frame, text=label).grid(row=row, column=0, sticky="w", padx=8, pady=6)
            state = "readonly" if label in {"交易流水号", "发起时间"} else "normal"
            ttk.Entry(form_frame, textvariable=var, state=state).grid(row=row, column=1, sticky="ew", padx=8, pady=6)

        btn_row = ttk.Frame(form_frame)
        btn_row.grid(row=len(fields), column=0, columnspan=2, sticky="ew", padx=8, pady=(6, 4))
        btn_row.columnconfigure(0, weight=1)
        btn_row.columnconfigure(1, weight=1)
        btn_row.columnconfigure(2, weight=1)

        self.submit_btn = ttk.Button(btn_row, text="认证并转账", command=self._start_transfer)
        self.submit_btn.grid(row=0, column=0, sticky="ew", padx=(0, 6))

        ttk.Button(btn_row, text="重置", command=self._reset_form).grid(row=0, column=1, sticky="ew", padx=6)

        fail_values = ["NONE", "HMAC_FAIL", "TICKET_EXPIRED", "REPLAY_DETECTED", "SIGNATURE_INVALID"]
        ttk.Combobox(
            btn_row,
            textvariable=self.fail_mode_var,
            values=fail_values,
            state="readonly",
            width=18,
        ).grid(row=0, column=2, sticky="ew", padx=(6, 0))

        result_frame = ttk.LabelFrame(form_frame, text="执行结果")
        result_frame.grid(row=len(fields) + 1, column=0, columnspan=2, sticky="ew", padx=8, pady=(6, 8))
        result_frame.columnconfigure(1, weight=1)

        result_fields = [
            ("Kerberos状态", self.kerberos_status_var),
            ("Session_ID", self.session_id_var),
            ("Ticket验证", self.ticket_check_var),
            ("RSA验签", self.rsa_check_var),
            ("HMAC校验", self.hmac_check_var),
            ("返回码", self.result_code_var),
            ("重放检测", self.replay_check_var),
        ]

        for row, (label, var) in enumerate(result_fields):
            ttk.Label(result_frame, text=label).grid(row=row, column=0, sticky="w", padx=8, pady=4)
            ttk.Label(result_frame, textvariable=var).grid(row=row, column=1, sticky="w", padx=8, pady=4)

        verify_frame = ttk.LabelFrame(middle, text="服务端校验结果面板")
        verify_frame.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        verify_frame.columnconfigure(0, weight=1)

        self.verify_items = {
            "Ticket_v 解密": tk.StringVar(value="待执行"),
            "Authenticator 匹配": tk.StringVar(value="待执行"),
            "RSA 签名验签": tk.StringVar(value="待执行"),
            "HMAC 完整性": tk.StringVar(value="待执行"),
            "重放检测": tk.StringVar(value="待执行"),
        }

        for idx, (name, var) in enumerate(self.verify_items.items()):
            ttk.Label(verify_frame, text=name).grid(row=idx, column=0, sticky="w", padx=8, pady=(8 if idx == 0 else 4, 4))
            ttk.Label(verify_frame, textvariable=var, foreground="#0B4F6C").grid(row=idx, column=0, sticky="e", padx=8, pady=(8 if idx == 0 else 4, 4))

        crypto_frame = ttk.LabelFrame(self, text="密码学可视化面板")
        crypto_frame.grid(row=3, column=0, padx=10, pady=6, sticky="nsew")
        crypto_frame.columnconfigure(0, weight=1)
        crypto_frame.columnconfigure(1, weight=1)
        crypto_frame.columnconfigure(2, weight=1)

        mode_row = ttk.Frame(crypto_frame)
        mode_row.grid(row=0, column=0, columnspan=3, sticky="w", padx=8, pady=(8, 4))
        ttk.Label(mode_row, text="展示格式").pack(side="left")
        ttk.Radiobutton(mode_row, text="HEX", value="HEX", variable=self.crypto_format_var, command=self._render_crypto).pack(side="left", padx=(8, 4))
        ttk.Radiobutton(mode_row, text="Base64", value="B64", variable=self.crypto_format_var, command=self._render_crypto).pack(side="left")

        self.crypto_texts: dict[str, ScrolledText] = {}
        for idx, title in enumerate(["密钥信息", "摘要与签名", "加密与完整性"]):
            area = ScrolledText(crypto_frame, height=8, wrap="word", font=("Consolas", 9))
            ttk.Label(crypto_frame, text=title).grid(row=1, column=idx, sticky="w", padx=8)
            area.grid(row=2, column=idx, sticky="nsew", padx=8, pady=(0, 8))
            self.crypto_texts[title] = area

        log_frame = ttk.LabelFrame(self, text="安全日志与审计日志")
        log_frame.grid(row=4, column=0, padx=10, pady=(6, 10), sticky="nsew")
        log_frame.columnconfigure(0, weight=1)
        log_frame.columnconfigure(1, weight=1)
        log_frame.rowconfigure(1, weight=1)

        refresh_btn = ttk.Button(log_frame, text="刷新日志", command=self._refresh_log_views)
        refresh_btn.grid(row=0, column=0, columnspan=2, sticky="e", padx=8, pady=6)

        self.audit_view = ScrolledText(log_frame, height=10, wrap="none", font=("Consolas", 9))
        self.security_view = ScrolledText(log_frame, height=10, wrap="none", font=("Consolas", 9))
        ttk.Label(log_frame, text="audit.log").grid(row=1, column=0, sticky="w", padx=8)
        ttk.Label(log_frame, text="security_events.log").grid(row=1, column=1, sticky="w", padx=8)
        self.audit_view.grid(row=2, column=0, sticky="nsew", padx=(8, 4), pady=(0, 8))
        self.security_view.grid(row=2, column=1, sticky="nsew", padx=(4, 8), pady=(0, 8))

    def _set_alert(self, text: str, level: str = "info") -> None:
        colors = {
            "info": "#173753",
            "success": "#3A7D44",
            "warning": "#A44A3F",
        }
        self.alert_var.set(text)
        self.alert_label.configure(bg=colors.get(level, "#173753"))

    def _update_timestamp(self) -> None:
        if not self.running:
            self.timestamp_var.set(self._now_str())
        self.after(1000, self._update_timestamp)

    def _now_str(self) -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _generate_txn_id(self) -> str:
        return datetime.now().strftime("TXN%Y%m%d%H%M%S") + f"{random.randint(10, 99)}"

    def _validate_form(self) -> bool:
        required = [
            ("客户端编号", self.client_id_var.get()),
            ("付款账户", self.from_account_var.get()),
            ("收款账户", self.to_account_var.get()),
            ("转账金额", self.amount_var.get()),
            ("操作员编号", self.operator_id_var.get()),
        ]
        for name, value in required:
            if not value.strip():
                messagebox.showerror("输入错误", f"{name} 不能为空")
                return False

        if not re.fullmatch(r"\d{6,32}", self.from_account_var.get().strip()):
            messagebox.showerror("输入错误", "付款账户应为 6-32 位数字")
            return False

        if not re.fullmatch(r"\d{6,32}", self.to_account_var.get().strip()):
            messagebox.showerror("输入错误", "收款账户应为 6-32 位数字")
            return False

        amount = self.amount_var.get().strip()
        if not re.fullmatch(r"\d+(\.\d{1,2})?", amount):
            messagebox.showerror("输入错误", "金额格式错误，最多两位小数")
            return False

        if float(amount) <= 0:
            messagebox.showerror("输入错误", "金额必须大于 0")
            return False

        return True

    def _start_transfer(self) -> None:
        if self.running:
            return
        if not self._validate_form():
            return

        self.running = True
        self.submit_btn.configure(state="disabled")
        self.current_step_idx = 0

        for step in self.steps:
            step.status = STEP_PENDING
            step.error = ""
            step.header_preview = ""

        for var in self.verify_items.values():
            var.set("待执行")

        self.kerberos_status_var.set("执行中")
        self.session_id_var.set("-")
        self.ticket_check_var.set("-")
        self.rsa_check_var.set("-")
        self.hmac_check_var.set("-")
        self.result_code_var.set("-")
        self.replay_check_var.set("-")

        self._set_alert("安全流程启动：正在执行 Kerberos 六步认证与转账", "info")
        self._refresh_step_buttons()
        self._run_next_step()

    def _run_next_step(self) -> None:
        if self.current_step_idx >= len(self.steps):
            self._finish_success()
            return

        idx = self.current_step_idx
        self.steps[idx].status = STEP_RUNNING
        self._refresh_step_buttons()
        self._show_step_detail(idx)
        self.after(850, lambda: self._complete_step(idx))

    def _complete_step(self, idx: int) -> None:
        fail_mode = self.fail_mode_var.get()
        fail_step = self.step_fail_mapping.get(fail_mode, -1)

        if fail_step == idx + 1:
            self.steps[idx].status = STEP_FAILED
            self.steps[idx].error = fail_mode
            self.steps[idx].header_preview = self._mock_header(idx + 1)
            self._refresh_step_buttons()
            self._show_step_detail(idx)
            self._finish_failed(fail_mode)
            return

        self.steps[idx].status = STEP_SUCCESS
        self.steps[idx].header_preview = self._mock_header(idx + 1)
        self._refresh_step_buttons()
        self.current_step_idx += 1
        self._run_next_step()

    def _finish_success(self) -> None:
        self.running = False
        self.submit_btn.configure(state="normal")

        self.kerberos_status_var.set("成功")
        self.session_id_var.set(f"0x{random.randint(0x100000, 0xFFFFFF):06X}")
        self.ticket_check_var.set("通过")
        self.rsa_check_var.set("通过")
        self.hmac_check_var.set("通过")
        self.result_code_var.set("0x00 SUCCESS")
        self.replay_check_var.set("未命中")

        self.verify_items["Ticket_v 解密"].set("通过")
        self.verify_items["Authenticator 匹配"].set("通过")
        self.verify_items["RSA 签名验签"].set("通过")
        self.verify_items["HMAC 完整性"].set("通过")
        self.verify_items["重放检测"].set("未命中")

        self.crypto_data = self._mock_crypto_data()
        self._render_crypto()

        self._set_alert("交易成功：认证、验签与完整性校验全部通过", "success")
        self._append_log(
            self.audit_log,
            f"{self._now_str()}|{self.txn_id_var.get()}|{self.client_id_var.get()}|COMMITTED|amount={self.amount_var.get()}",
        )
        self._refresh_log_views()

    def _finish_failed(self, fail_code: str) -> None:
        self.running = False
        self.submit_btn.configure(state="normal")

        self.kerberos_status_var.set("失败")
        self.result_code_var.set(f"{fail_code}")

        if fail_code == "TICKET_EXPIRED":
            self.ticket_check_var.set("失败")
            self.verify_items["Ticket_v 解密"].set("过期")
        elif fail_code == "SIGNATURE_INVALID":
            self.rsa_check_var.set("失败")
            self.verify_items["RSA 签名验签"].set("失败")
        elif fail_code == "HMAC_FAIL":
            self.hmac_check_var.set("失败")
            self.verify_items["HMAC 完整性"].set("失败")
        elif fail_code == "REPLAY_DETECTED":
            self.replay_check_var.set("命中")
            self.verify_items["重放检测"].set("命中")

        self._set_alert(f"安全告警：{fail_code}，流程已终止", "warning")
        self._append_log(
            self.security_log,
            f"{self._now_str()}|{fail_code}|node=V|txn={self.txn_id_var.get()}|client={self.client_id_var.get()}",
        )
        self._refresh_log_views()

    def _append_log(self, path: Path, line: str) -> None:
        with path.open("a", encoding="utf-8") as fp:
            fp.write(line + "\n")

    def _refresh_log_views(self) -> None:
        self._load_to_view(self.audit_view, self.audit_log)
        self._load_to_view(self.security_view, self.security_log)

    def _load_to_view(self, view: ScrolledText, path: Path) -> None:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            lines = []

        content = "\n".join(lines[-120:]) if lines else ""
        view.configure(state="normal")
        view.delete("1.0", "end")
        view.insert("1.0", content)
        view.configure(state="disabled")

    def _refresh_step_buttons(self) -> None:
        color_map = {
            STEP_PENDING: ("#6C757D", "#5B636A", "未开始"),
            STEP_RUNNING: ("#E09F3E", "#CC8B2D", "进行中"),
            STEP_SUCCESS: ("#3A7D44", "#306B39", "成功"),
            STEP_FAILED: ("#A4161A", "#8C1417", "失败"),
        }

        for idx, step in enumerate(self.steps):
            bg, active_bg, status_text = color_map[step.status]
            self.step_buttons[idx].configure(
                text=f"{step.title}\n{status_text}",
                bg=bg,
                activebackground=active_bg,
            )

    def _show_step_detail(self, idx: int) -> None:
        step = self.steps[idx]
        detail_lines = [
            f"步骤: {step.title}",
            f"说明: {step.detail}",
            f"状态: {step.status}",
        ]
        if step.header_preview:
            detail_lines.extend(["", "Header预览:", step.header_preview])
        if step.error:
            detail_lines.extend(["", f"错误码: {step.error}"])

        self.step_detail.configure(state="normal")
        self.step_detail.delete("1.0", "end")
        self.step_detail.insert("1.0", "\n".join(detail_lines))
        self.step_detail.configure(state="disabled")

    def _mock_header(self, step_no: int) -> str:
        msg_types = {
            1: "AS_REQ",
            2: "AS_REP",
            3: "TGS_REQ",
            4: "TGS_REP",
            5: "V_REQ",
            6: "V_REP",
        }
        session_id = "0x00000000" if step_no <= 3 else self.session_id_var.get()
        return (
            f"Magic=0x4B52\n"
            f"Version=0x01\n"
            f"Header_Length=64\n"
            f"Message_Type={msg_types.get(step_no, 'UNKNOWN')}\n"
            f"Session_ID={session_id}\n"
            f"Timestamp_ms={int(datetime.now().timestamp() * 1000)}\n"
            f"Nonce=0x{secrets.token_hex(8)}"
        )

    def _mock_crypto_data(self) -> dict[str, bytes | str]:
        sign_base = (
            f"txn_id={self.txn_id_var.get()}|"
            f"client_id={self.client_id_var.get()}|"
            f"from={self.from_account_var.get()}|"
            f"to={self.to_account_var.get()}|"
            f"amount={self.amount_var.get()}|"
            f"ts={self.timestamp_var.get()}"
        )
        return {
            "rsa_pub": secrets.token_bytes(64),
            "rsa_pri": secrets.token_bytes(64),
            "kcv": secrets.token_bytes(8),
            "pk_root": secrets.token_bytes(64),
            "sign_base": sign_base,
            "sha256": secrets.token_bytes(32),
            "signature": secrets.token_bytes(96),
            "iv": secrets.token_bytes(8),
            "cipher": secrets.token_bytes(96),
            "hmac": secrets.token_bytes(16),
        }

    def _fmt_bytes(self, raw: bytes) -> str:
        if self.crypto_format_var.get() == "B64":
            return base64.b64encode(raw).decode("ascii")
        return raw.hex()

    def _render_crypto(self) -> None:
        if not self.crypto_data:
            self._set_crypto_text("密钥信息", "尚无数据")
            self._set_crypto_text("摘要与签名", "尚无数据")
            self._set_crypto_text("加密与完整性", "尚无数据")
            return

        key_text = (
            f"Client RSA Public Key:\n{self._fmt_bytes(self.crypto_data['rsa_pub'])}\n\n"
            f"Client RSA Private Key:\n{self._fmt_bytes(self.crypto_data['rsa_pri'])}\n\n"
            f"Session Key Kcv:\n{self._fmt_bytes(self.crypto_data['kcv'])}\n\n"
            f"Root Public Key:\n{self._fmt_bytes(self.crypto_data['pk_root'])}"
        )
        digest_text = (
            f"Sign_Base:\n{self.crypto_data['sign_base']}\n\n"
            f"SHA-256 Digest:\n{self._fmt_bytes(self.crypto_data['sha256'])}\n\n"
            f"RSA Signature:\n{self._fmt_bytes(self.crypto_data['signature'])}"
        )
        enc_text = (
            f"DES-CBC IV:\n{self._fmt_bytes(self.crypto_data['iv'])}\n\n"
            f"Encrypted_Biz_Block:\n{self._fmt_bytes(self.crypto_data['cipher'])}\n\n"
            f"Integrity_Tag(HMAC):\n{self._fmt_bytes(self.crypto_data['hmac'])}"
        )

        self._set_crypto_text("密钥信息", key_text)
        self._set_crypto_text("摘要与签名", digest_text)
        self._set_crypto_text("加密与完整性", enc_text)

    def _set_crypto_text(self, key: str, text: str) -> None:
        area = self.crypto_texts[key]
        area.configure(state="normal")
        area.delete("1.0", "end")
        area.insert("1.0", text)
        area.configure(state="disabled")

    def _reset_form(self) -> None:
        if self.running:
            return
        self.txn_id_var.set(self._generate_txn_id())
        self.from_account_var.set("")
        self.to_account_var.set("")
        self.amount_var.set("")

        self.kerberos_status_var.set("未执行")
        self.session_id_var.set("-")
        self.ticket_check_var.set("-")
        self.rsa_check_var.set("-")
        self.hmac_check_var.set("-")
        self.result_code_var.set("-")
        self.replay_check_var.set("-")
        self._set_alert("表单已重置")

        for step in self.steps:
            step.status = STEP_PENDING
            step.error = ""
            step.header_preview = ""
        self._refresh_step_buttons()

        for var in self.verify_items.values():
            var.set("待执行")

        self.crypto_data = {}
        self._render_crypto()


if __name__ == "__main__":
    app = MainWindow()
    app.mainloop()
