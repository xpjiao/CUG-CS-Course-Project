import sys
import datetime
from PyQt5.QtWidgets import *
from PyQt5.QtCore import *
from PyQt5.QtGui import *

# ==============================
# 银行转账系统 UI（对应文档第五章）
# 功能：Kerberos六步展示 + 转账界面 + 密码学可视化 + 安全告警
# ==============================
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("分布式 Kerberos+RSA 银行转账系统")
        self.setGeometry(100, 100, 1200, 800)

        # 全局状态
        self.kerberos_steps = [
            "C→AS  AS_REQ",
            "AS→C  AS_REP",
            "C→TGS TGS_REQ",
            "TGS→C TGS_REP",
            "C→V   V_REQ",
            "V→C   V_REP"
        ]
        self.step_status = [0]*6  # 0未开始 1执行中 2成功 3失败
        self.session_id = "00000000"
        self.txn_id = self.generate_txn_id()

        # 构建界面
        self.init_ui()

    def generate_txn_id(self):
        return datetime.datetime.now().strftime("TX%Y%m%d%H%M%S") + "0001"

    def init_ui(self):
        # ========== 整体中央widget ==========
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(20,20,20,20)
        layout.setSpacing(12)

        # ========== 1. 顶部安全告警条 ==========
        self.alert_bar = QLabel("安全状态：未启动认证")
        self.alert_bar.setStyleSheet("background-color:#eef;padding:6px;font-size:14px;")
        layout.addWidget(self.alert_bar)

        # ========== 2. Kerberos 六步进度条 ==========
        layout.addWidget(QLabel("<b>Kerberos 六步认证流程</b>"))
        self.step_widgets = []
        step_layout = QHBoxLayout()
        for i, text in enumerate(self.kerberos_steps):
            lbl = QLabel(f"{i+1}. {text}")
            lbl.setStyleSheet("padding:8px;border:1px solid #ccc;border-radius:4px;")
            lbl.setAlignment(Qt.AlignCenter)
            self.step_widgets.append(lbl)
            step_layout.addWidget(lbl)
        layout.addLayout(step_layout)

        # ========== 3. 会话信息栏 ==========
        info_layout = QHBoxLayout()
        self.session_label = QLabel(f"SessionID: {self.session_id}")
        self.ticket_label = QLabel("Ticket_v: 未获取")
        self.adc_label = QLabel("AD_C: 未绑定")
        info_layout.addWidget(self.session_label)
        info_layout.addWidget(self.ticket_label)
        info_layout.addWidget(self.adc_label)
        layout.addLayout(info_layout)

        # ========== 4. 转账操作区 ==========
        layout.addWidget(QLabel("<b>转账操作</b>"))
        form = QFormLayout()
        self.txn_edit = QLineEdit(self.txn_id)
        self.from_acc = QLineEdit("6227001234567890")
        self.to_acc = QLineEdit("6227009876543210")
        self.amount = QLineEdit("100.00")
        self.remark = QLineEdit("生活费")
        form.addRow("交易流水号", self.txn_edit)
        form.addRow("付款账户", self.from_acc)
        form.addRow("收款账户", self.to_acc)
        form.addRow("金额(元)", self.amount)
        form.addRow("备注", self.remark)
        layout.addLayout(form)

        # 按钮组
        btn_layout = QHBoxLayout()
        self.auth_btn = QPushButton("开始 Kerberos 认证")
        self.trans_btn = QPushButton("发起转账")
        self.reset_btn = QPushButton("重置")
        btn_layout.addWidget(self.auth_btn)
        btn_layout.addWidget(self.trans_btn)
        btn_layout.addWidget(self.reset_btn)
        layout.addLayout(btn_layout)

        # 绑定按钮
        self.auth_btn.clicked.connect(self.run_kerberos)
        self.trans_btn.clicked.connect(self.do_transfer)
        self.reset_btn.clicked.connect(self.reset_all)

        # ========== 5. 结果面板 ==========
        layout.addWidget(QLabel("<b>交易结果</b>"))
        self.result_text = QTextEdit()
        self.result_text.setPlaceholderText("认证状态、验签结果、报文状态、交易结果将显示在这里")
        self.result_text.setMaximumHeight(180)
        layout.addWidget(self.result_text)

        # ========== 6. 密码学可视化面板 ==========
        layout.addWidget(QLabel("<b>密码学可视化</b>"))
        crypto_layout = QHBoxLayout()

        # 左：密钥
        key_group = QGroupBox("密钥")
        key_layout = QVBoxLayout(key_group)
        self.kcv_label = QLabel("Kcv: 未生成")
        self.rsa_pub = QLabel("RSA公钥: 未加载")
        key_layout.addWidget(self.kcv_label)
        key_layout.addWidget(self.rsa_pub)

        # 中：签名
        sign_group = QGroupBox("签名过程")
        sign_layout = QVBoxLayout(sign_group)
        self.sign_base = QLabel("Sign_Base:")
        self.sha256 = QLabel("SHA256:")
        self.rsa_sign = QLabel("RSA签名:")
        sign_layout.addWidget(self.sign_base)
        sign_layout.addWidget(self.sha256)
        sign_layout.addWidget(self.rsa_sign)

        # 右：加密
        enc_group = QGroupBox("加密与完整性")
        enc_layout = QVBoxLayout(enc_group)
        self.iv_label = QLabel("DES-IV:")
        self.biz_enc = QLabel("业务密文:")
        self.hmac_label = QLabel("HMAC-SHA256:")
        enc_layout.addWidget(self.iv_label)
        enc_layout.addWidget(self.biz_enc)
        enc_layout.addWidget(self.hmac_label)

        crypto_layout.addWidget(key_group)
        crypto_layout.addWidget(sign_group)
        crypto_layout.addWidget(enc_group)
        layout.addLayout(crypto_layout)

        # ========== 初始化样式 ==========
        self.refresh_step_style()

    # ==============================
    # 界面工具方法
    # ==============================
    def refresh_step_style(self):
        color = ["#ccc","#ffb","#8f8","#f88"]
        for i, lbl in enumerate(self.step_widgets):
            lbl.setStyleSheet(f"padding:8px;border:1px solid #ccc;border-radius:4px;background:{color[self.step_status[i]]};")

    def log(self, msg):
        time_str = datetime.datetime.now().strftime("%H:%M:%S")
        self.result_text.append(f"[{time_str}] {msg}")

    def set_alert(self, msg, ok=True):
        if ok:
            self.alert_bar.setStyleSheet("background:#efe;padding:6px;")
        else:
            self.alert_bar.setStyleSheet("background:#fee;padding:6px;")
        self.alert_bar.setText(msg)

    def reset_all(self):
        self.step_status = [0]*6
        self.session_id = "00000000"
        self.txn_id = self.generate_txn_id()
        self.txn_edit.setText(self.txn_id)
        self.session_label.setText(f"SessionID: {self.session_id}")
        self.ticket_label.setText("Ticket_v: 未获取")
        self.result_text.clear()
        self.log("已重置界面")
        self.set_alert("安全状态：已重置")
        self.refresh_step_style()

    # ==============================
    # 执行 Kerberos 六步（模拟）
    # ==============================
    def run_kerberos(self):
        self.log("===== 开始 Kerberos 六步认证 =====")
        self.step_status = [1,0,0,0,0,0]
        self.refresh_step_style()

        # 模拟六步
        for i in range(6):
            self.step_status[i] = 2
            self.log(self.kerberos_steps[i] + " ✅ 成功")
            if i == 3:
                self.session_id = "A7F2D910"
                self.session_label.setText(f"SessionID: {self.session_id}")
                self.ticket_label.setText("Ticket_v: 已签发")
                self.adc_label.setText("AD_C: 127.0.0.1:9001")
                self.kcv_label.setText("Kcv: 8A7B2C9D0E1F325A")
            QApplication.processEvents()
            QThread.msleep(600)

        self.set_alert("安全状态：Kerberos 认证完成 ✅", ok=True)
        self.refresh_step_style()
        self.log("===== 认证完成，可发起转账 =====")

    # ==============================
    # 发起转账（模拟）
    # ==============================
    def do_transfer(self):
        if self.session_id == "00000000":
            self.set_alert("错误：未完成 Kerberos 认证", ok=False)
            self.log("❌ 拒绝转账：请先完成认证")
            return

        txn = self.txn_edit.text()
        from_a = self.from_acc.text()
        to_a = self.to_acc.text()
        amt = self.amount.text()

        self.log(f"===== 发起转账：{txn} =====")
        self.log(f"付款：{from_a} → 收款：{to_a} 金额：{amt}")

        # 模拟签名、加密
        self.sign_base.setText(f"Sign_Base: {txn}{from_a}{to_a}{amt}")
        self.sha256.setText("SHA256: A1B2C3D4...")
        self.rsa_sign.setText("RSA签名: 5F2D98AC...")
        self.iv_label.setText("DES-IV: 1A2B3C4D5E6F7089")
        self.biz_enc.setText("业务密文: 8F2C9A0D...")
        self.hmac_label.setText("HMAC: 7E29AF0D...")

        # 模拟结果
        self.log("✅ RSA签名生成完成")
        self.log("✅ DES-CBC加密业务块完成")
        self.log("✅ HMAC完整性校验完成")
        self.log("✅ 服务端验签通过")
        self.log("✅ 转账成功，已写入审计日志")
        self.set_alert(f"安全状态：交易 {txn} 执行完成 ✅", ok=True)

# ==============================
# 启动入口
# ==============================
if __name__ == "__main__":
    app = QApplication(sys.argv)
    win = MainWindow()
    win.show()
    sys.exit(app.exec_())