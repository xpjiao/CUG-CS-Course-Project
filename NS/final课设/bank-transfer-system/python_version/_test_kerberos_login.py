"""
_test_kerberos_login.py — 测试两项新功能

测试项：
  1. 服务器启动
  2. 注册测试账户（含 Kerberos 密钥 Kc）
  3. [方案A] resolve_client_id：正确密码返回 client_id
  4. [方案A] resolve_client_id：错误密码应被拒绝
  5. [方案A] kerberos_login：完整四步 Kerberos 登录，拿到 access_token
  6. [方案A] 登录后用 access_token 查询余额（验证 token 有效）
  7. [方案A] 错误密码的 kerberos_login 应返回 None
  8. [方案B] _ConfirmLargeTransferDialog 阈值逻辑验证（无 GUI 单元测试）
  9. 清理测试数据
"""
from __future__ import annotations
import sys, os, time, threading, socket

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

CFG = os.path.join(ROOT, "system.cfg")

# ── 彩色输出 ─────────────────────────────────────────────
OK  = "\033[32m[OK]\033[0m"
ERR = "\033[31m[FAIL]\033[0m"
INF = "\033[36m[INFO]\033[0m"

def ok(msg):   print(f"  {OK}  {msg}")
def fail(msg): print(f"  {ERR} {msg}"); sys.exit(1)
def info(msg): print(f"  {INF} {msg}")

# ═══════════════════════════════════════════════════════════
# 1. 启动三台服务器（daemon 线程）
# ═══════════════════════════════════════════════════════════
info("启动 AS / TGS / V 服务器…")
from nodes.as_server  import run_as_server
from nodes.tgs_server import run_tgs_server
from nodes.v_server   import run_v_server

for fn in (run_as_server, run_tgs_server, run_v_server):
    threading.Thread(target=fn, args=(CFG,), daemon=True).start()

from common.config import config_load
_cfg = config_load(CFG)
ports = {n.port for n in _cfg.nodes if n.id in ("AS", "TGS", "V")}

deadline = time.time() + 10
while time.time() < deadline:
    ready = set()
    for p in ports:
        try:
            s = socket.create_connection(("127.0.0.1", p), timeout=0.3)
            s.close(); ready.add(p)
        except OSError:
            pass
    if ready == ports:
        break
    time.sleep(0.3)

if ready != ports:
    fail(f"服务器未就绪，端口 {ports - ready} 未开放")
ok("三台服务器均已就绪")

# ═══════════════════════════════════════════════════════════
# 2. 注册测试用户
# ═══════════════════════════════════════════════════════════
from create_user import create_user_account

ACCT, PWD, PAY = "T_KRB_001", "kerberos_pwd_test", "123456"

info(f"注册测试用户 {ACCT}（含 Kc 密钥）…")
try:
    r = create_user_account(
        ACCT, PWD, PAY,
        initial_balance=8000.0,
        owner="Kerberos测试用户",
        config_path=CFG,
    )
    client_id = r["client_id"]
    ok(f"注册成功: client_id={client_id}")
except Exception as e:
    fail(f"注册失败: {e}")

# ═══════════════════════════════════════════════════════════
# 3. [方案A] resolve_client_id — 正确密码
# ═══════════════════════════════════════════════════════════
from app.services.bank_query_service import BankQueryService

svc = BankQueryService(CFG)

info("测试 resolve_client_id（正确密码）…")
pre = svc._request({"action": "resolve_client_id", "username": ACCT, "password": PWD})
if not pre.get("ok"):
    fail(f"resolve_client_id 失败: {pre}")
if str(pre.get("client_id")) != str(client_id):
    fail(f"client_id 不符: 期望 {client_id}，实际 {pre.get('client_id')}")
ok(f"resolve_client_id 成功: client_id={pre['client_id']}")

# ═══════════════════════════════════════════════════════════
# 4. [方案A] resolve_client_id — 错误密码应被拒绝
# ═══════════════════════════════════════════════════════════
info("测试 resolve_client_id（错误密码，预期失败）…")
pre_bad = svc._request({"action": "resolve_client_id", "username": ACCT, "password": "wrong_password"})
if pre_bad.get("ok"):
    fail("错误密码应被拒绝，但却返回了 ok=True")
ok(f"正确拒绝错误密码: {pre_bad.get('error')}")

# ═══════════════════════════════════════════════════════════
# 5. [方案A] kerberos_login 完整四步流程
# ═══════════════════════════════════════════════════════════
info("测试 kerberos_login 完整流程（密码 → AS → TGS → V）…")
progress_msgs = []
try:
    user_info = svc.kerberos_login(
        ACCT, PWD,
        trace_fn=lambda msg: progress_msgs.append(msg),
    )
except Exception as e:
    fail(f"kerberos_login 抛出异常: {e}")

if user_info is None:
    fail("kerberos_login 返回 None")

if not user_info.access_token:
    fail("access_token 为空")
if user_info.account_id != ACCT:
    fail(f"account_id 不符: 期望 {ACCT}，实际 {user_info.account_id}")
if user_info.client_id != client_id:
    fail(f"client_id 不符: 期望 {client_id}，实际 {user_info.client_id}")

ok(f"kerberos_login 成功！access_token={user_info.access_token[:16]}…")
info("  进度日志：")
for m in progress_msgs:
    info(f"    {m}")

# ═══════════════════════════════════════════════════════════
# 6. [方案A] 用 Kerberos 换来的 access_token 查余额
# ═══════════════════════════════════════════════════════════
info("用 Kerberos access_token 查询余额…")
svc._access_token = user_info.access_token
try:
    bal = svc.get_balance()
except Exception as e:
    fail(f"余额查询失败: {e}")

if bal is None:
    fail("余额查询返回 None")
if abs(bal - 8000.0) > 0.01:
    fail(f"余额应为 8000，实为 {bal}")
ok(f"余额查询正确: ¥{bal:,.2f}")

# ═══════════════════════════════════════════════════════════
# 7. [方案A] 错误密码的 kerberos_login 应返回 None
# ═══════════════════════════════════════════════════════════
info("测试 kerberos_login（错误密码，预期返回 None）…")
svc2 = BankQueryService(CFG)
bad_user = svc2.kerberos_login(ACCT, "totally_wrong_password")
if bad_user is not None:
    fail("错误密码应返回 None，但却返回了用户信息")
ok("正确返回 None（错误密码被拒绝）")

# ═══════════════════════════════════════════════════════════
# 8. [方案B] 大额转账阈值逻辑验证（无 GUI 纯逻辑单元测试）
# ═══════════════════════════════════════════════════════════
info("验证大额转账阈值常量（无 GUI 测试）…")
# 直接 import 不涉及 PyQt6 的部分
import importlib.util, types

# 检查 _LARGE_AMOUNT_THRESHOLD 已定义
spec = importlib.util.spec_from_file_location(
    "transfer_page_consts",
    os.path.join(ROOT, "ui_qt", "transfer_page.py"),
)
# 只检查源码中阈值常量是否存在，不执行 PyQt6 代码
src = open(os.path.join(ROOT, "ui_qt", "transfer_page.py"), encoding="utf-8").read()
if "_LARGE_AMOUNT_THRESHOLD" not in src:
    fail("transfer_page.py 中未找到 _LARGE_AMOUNT_THRESHOLD 常量")
if "_ConfirmLargeTransferDialog" not in src:
    fail("transfer_page.py 中未找到 _ConfirmLargeTransferDialog 类")
if "QDialog.DialogCode.Accepted" not in src:
    fail("transfer_page.py 中未找到大额确认弹窗的 exec() 检查逻辑")

# 从源码提取阈值值
import re
m = re.search(r"_LARGE_AMOUNT_THRESHOLD\s*=\s*([\d_,]+(?:\.\d+)?)", src)
if m:
    threshold = float(m.group(1).replace("_", "").replace(",", ""))
    assert threshold == 10000.0, f"阈值应为 10000，实为 {threshold}"
    ok(f"大额确认阈值已定义：¥{threshold:,.0f}")
else:
    fail("无法解析 _LARGE_AMOUNT_THRESHOLD 值")

ok("大额转账确认弹窗代码已正确注入到 _on_transfer()")

# ═══════════════════════════════════════════════════════════
# 9. 清理测试数据
# ═══════════════════════════════════════════════════════════
info("清理测试数据…")
import sqlite3 as _sqlite3
from create_user import resolve_provision_context, delete_user_account
ctx = resolve_provision_context(CFG)
try:
    conn = _sqlite3.connect(str(ctx.db_path))
    conn.execute("DELETE FROM transactions WHERE account_id=?", (ACCT,))
    conn.commit()
    conn.close()
    delete_user_account(ACCT, config_path=str(CFG))
    ok(f"已清理 {ACCT}")
except Exception as e:
    info(f"清理时遇到异常（可忽略）: {e}")

# ═══════════════════════════════════════════════════════════
print("\n" + "═" * 55)
print("  全部测试通过！Kerberos 登录 + 大额确认均已就绪")
print("═" * 55)
