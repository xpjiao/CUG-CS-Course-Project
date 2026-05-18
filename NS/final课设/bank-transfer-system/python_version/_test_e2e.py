"""
全功能端到端测试（独立密钥/DB 模式）
测试项：
  1. 服务器启动
  2. 用户注册 (create_user_account)
  3. 客户端登录 (BankQueryService.login)
  4. 余额查询
  5. resolve_account（收款人查询）
  6. 他行充值 (other_bank_deposit)
  7. 他行提现 (other_bank_withdraw) — 正确密码
  8. 他行提现 — 错误密码（应失败）
  9. 管理员登录
 10. 柜台存款 (counter_deposit)
 11. 柜台取款 (counter_withdraw)
 12. 柜台取款 — 余额不足（应失败）
 13. 全部清理
"""
from __future__ import annotations
import sys, os, time, threading, socket

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

CFG = os.path.join(ROOT, "system.cfg")

# ── 颜色输出 ─────────────────────────────────────────
OK  = "\033[32m[OK]\033[0m"
ERR = "\033[31m[FAIL]\033[0m"
INF = "\033[36m[INFO]\033[0m"

def ok(msg):  print(f"  {OK}  {msg}")
def err(msg): print(f"  {ERR} {msg}"); sys.exit(1)
def info(msg):print(f"  {INF} {msg}")

# ── 1. 启动三台服务器 ──────────────────────────────────
info("启动 AS / TGS / V 服务器...")
from nodes.as_server  import run_as_server
from nodes.tgs_server import run_tgs_server
from nodes.v_server   import run_v_server

for fn in (run_as_server, run_tgs_server, run_v_server):
    t = threading.Thread(target=fn, args=(CFG,), daemon=True)
    t.start()

# 等待端口就绪
from common.config import config_load
_cfg = config_load(CFG)
ports = {n.port for n in _cfg.nodes if n.id in ("AS","TGS","V")}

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
    err(f"服务器未能在 10s 内就绪，端口 {ports - ready} 未开放")
ok("三台服务器均已就绪")

# ── 2. 注册测试用户 ────────────────────────────────────
from create_user import create_user_account, delete_user_account

ACCT_A, PWD_A, PAY_A = "T_E2E_001", "pass_test_1", "111111"
ACCT_B, PWD_B, PAY_B = "T_E2E_002", "pass_test_2", "222222"

for acct, pwd, pay in [(ACCT_A, PWD_A, PAY_A), (ACCT_B, PWD_B, PAY_B)]:
    info(f"注册用户 {acct}...")
    try:
        r = create_user_account(acct, pwd, pay, initial_balance=5000.0, owner=f"测试{acct}", config_path=CFG)
        ok(f"注册成功: client_id={r['client_id']}")
    except Exception as e:
        err(f"注册 {acct} 失败: {e}")

# ── 3. 客户端登录 ──────────────────────────────────────
from app.services.bank_query_service import BankQueryService
svc = BankQueryService(CFG)

info(f"登录 {ACCT_A}...")
user = svc.login(ACCT_A, PWD_A)
if user is None:
    err("登录失败，返回 None")
ok(f"登录成功: account_id={user.account_id}, client_id={user.client_id}")
svc._access_token = user.access_token

# ── 4. 余额查询 ────────────────────────────────────────
bal = svc.get_balance()
assert abs(bal - 5000.0) < 0.01, f"初始余额应为 5000，实为 {bal}"
ok(f"余额查询: ¥{bal:,.2f}")

# ── 5. resolve_account ─────────────────────────────────
info(f"查询 {ACCT_B} 持有人...")
r = svc.resolve_account_owner(ACCT_B)
assert r["account_id"] == ACCT_B, f"account_id 不符: {r}"
assert "T_E2E_002" in r["owner"] or r["owner"], f"owner 为空: {r}"
ok(f"resolve_account: owner='{r['owner']}'")

# ── 6. 他行充值 ────────────────────────────────────────
info("他行充值 +1000 (工商银行)...")
new_bal = svc.other_bank_deposit(1000.0, "工商银行")
assert abs(new_bal - 6000.0) < 0.01, f"充值后余额应为 6000，实为 {new_bal}"
ok(f"他行充值后余额: ¥{new_bal:,.2f}")

# ── 7. 他行提现（正确密码）─────────────────────────────
info("他行提现 -500 (建设银行)...")
new_bal = svc.other_bank_withdraw(500.0, "建设银行", PAY_A)
assert abs(new_bal - 5500.0) < 0.01, f"提现后余额应为 5500，实为 {new_bal}"
ok(f"他行提现后余额: ¥{new_bal:,.2f}")

# ── 8. 他行提现（错误密码）─────────────────────────────
info("他行提现（错误密码，预期失败）...")
try:
    svc.other_bank_withdraw(100.0, "建设银行", "999999")
    err("错误密码应被拒绝，但却成功了")
except ValueError as e:
    ok(f"正确拒绝: {e}")

# ── 9. 管理员登录 ──────────────────────────────────────
from app.services.admin_remote_service import AdminRemoteService
adm = AdminRemoteService(CFG, admin_username="admin", admin_password="admin123")
info("管理员登录...")
if not adm.authenticate("admin", "admin123"):
    err("管理员登录失败")
ok("管理员登录成功")

# ── 10. 柜台存款 ────────────────────────────────────────
info(f"柜台存款 {ACCT_A} +2000...")
r = adm.counter_deposit(ACCT_A, 2000.0, remark="测试柜台存款", operator="admin")
assert abs(r["balance"] - 7500.0) < 0.01, f"柜台存款后余额应为 7500，实为 {r['balance']}"
ok(f"柜台存款后余额: ¥{r['balance']:,.2f}")

# ── 11. 柜台取款 ────────────────────────────────────────
info(f"柜台取款 {ACCT_A} -1000...")
r = adm.counter_withdraw(ACCT_A, 1000.0, remark="测试柜台取款", operator="admin")
assert abs(r["balance"] - 6500.0) < 0.01, f"柜台取款后余额应为 6500，实为 {r['balance']}"
ok(f"柜台取款后余额: ¥{r['balance']:,.2f}")

# ── 12. 柜台取款（余额不足）─────────────────────────────
info("柜台取款（余额不足，预期失败）...")
try:
    adm.counter_withdraw(ACCT_A, 99999.0, operator="admin")
    err("余额不足应被拒绝，但却成功了")
except Exception as e:
    ok(f"正确拒绝: {e}")

# ── 13. 清理测试数据 ────────────────────────────────────
info("清理测试用户...")
for acct in (ACCT_A, ACCT_B):
    try:
        # 先把交易记录删掉（绕过 create_user 的保护）
        import sqlite3
        from create_user import resolve_provision_context
        ctx = resolve_provision_context(CFG)
        conn = sqlite3.connect(str(ctx.db_path))
        conn.execute("DELETE FROM transactions WHERE account_id=?", (acct,))
        conn.commit(); conn.close()
        delete_user_account(acct, config_path=CFG)
        ok(f"用户 {acct} 已清理")
    except Exception as e:
        info(f"清理 {acct} 时出现问题（可能已清理）: {e}")

print()
print("\033[32m╔══════════════════════════════╗\033[0m")
print("\033[32m║   ALL TESTS PASSED  ✓        ║\033[0m")
print("\033[32m╚══════════════════════════════╝\033[0m")
