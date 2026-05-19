"""
nodes/v_server.py — 验证 + 业务服务器 (Verifier / Bank)
对应 C++ nodes/v_server.cpp

协议流程 Step 5-6：
  Step 5 (V_REQ)：Client → V
    Body TLV：TLV_TICKET_V(E_Kv[Ticket_v]) + TLV_AUTHENTICATOR(E_Kcv[Auth]) +
              TLV_ENC_BIZ_BLOCK(E_Kcv[TransferPlain || RSA_sig])
  Step 6 (V_REP)：V → Client
    Body TLV：TLV_ENC_V_RESULT( E_Kcv[ TS_5+1 || transfer_result(4B) ] )
"""

from __future__ import annotations
import base64
import json
import os
import socket
import sqlite3
import struct
import threading
import time
import sys
import hashlib
import uuid
from datetime import datetime
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from admin_service import AdminService
from common.config import SysConfig, config_load
from common.crypto import (
    des_cbc_encrypt, des_cbc_decrypt, gen_nonce64,
    load_des_key_file, rsa_verify, INTEGRITY_TAG_LEN, hmac_sha256_truncated,
)
from common.security import decrypt_text, encrypt_text, validate_payment_password, verify_secret_hash
from common.storage_security import ensure_secure_storage
from common.protocol import (
    PacketHeader, KR_HEADER_LENGTH,
    MSG_BANK_API_REP, MSG_BANK_API_REQ, MSG_V_REQ, MSG_V_REP,
    FLAGS_AUTH_KERBEROS,
    TLV_BANK_PAYLOAD, TLV_TICKET_V, TLV_AUTHENTICATOR, TLV_ENC_BIZ_BLOCK, TLV_ENC_V_RESULT,
    tlv_decode, tlv_find, tlv_encode,
    unpack_ticket_v, unpack_transfer_plain, TRANSFER_PLAIN_SIZE, now_ms,
    build_error_rep,
    ERR_BAD_MAGIC, ERR_BAD_LENGTH, ERR_TICKET_DECRYPT_FAIL,
    ERR_TICKET_EXPIRED, ERR_REPLAY_DETECTED, ERR_SIGNATURE_INVALID, ERR_HMAC_FAIL,
)

NODE_ID_V = "V"

# 会话缓存（内存中）
_sessions: dict[int, dict] = {}   # session_id -> {kcv, client_id, expire_ms, replay_cache}
_query_tokens: dict[str, dict] = {}
_admin_tokens: dict[str, dict] = {}
_session_lock = threading.Lock()
QUERY_TOKEN_LIFETIME_MS = 30 * 60 * 1000

# 重放缓存深度
REPLAY_CACHE_DEPTH = 10


def _get_db_path(cfg: SysConfig, config_path: str) -> str:
    """返回 bank.db 路径，优先使用 python_version/db/bank.db（自包含模式）"""
    # 优先：与 system.cfg 同目录下的 db/bank.db
    local = os.path.join(os.path.dirname(os.path.abspath(config_path)), "db", "bank.db")
    if os.path.exists(local):
        return local
    # 备选：与 v_server.py 同包目录下的 db/bank.db
    local2 = os.path.join(_ROOT, "db", "bank.db")
    if os.path.exists(local2):
        return local2
    # 兜底：cpp_version/db/bank.db（向后兼容）
    cpp_candidate = os.path.join(os.path.dirname(_ROOT), "cpp_version", "db", "bank.db")
    return cpp_candidate


def _open_db(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS idempotency("
        "txn_id TEXT PRIMARY KEY, "
        "result INTEGER NOT NULL, "
        "ts INTEGER NOT NULL"
        ")"
    )
    return conn


def _verify_replay(session: dict, nonce_c5: int) -> bool:
    """检查 nonce_c5 是否重放；未重放则记录并返回 True"""
    cache: list = session.setdefault('replay_cache', [])
    if nonce_c5 in cache:
        return False
    cache.append(nonce_c5)
    if len(cache) > REPLAY_CACHE_DEPTH:
        cache.pop(0)
    return True


def _issue_query_token(account_id: str, client_id: str) -> str:
    token = uuid.uuid4().hex
    with _session_lock:
        _query_tokens[token] = {
            "account_id": account_id,
            "client_id": client_id,
            "expire_ms": now_ms() + QUERY_TOKEN_LIFETIME_MS,
        }
    return token


def _resolve_query_token(token: str) -> dict | None:
    if not token:
        return None
    with _session_lock:
        item = _query_tokens.get(token)
        if item is None:
            return None
        if item["expire_ms"] <= now_ms():
            del _query_tokens[token]
            return None
        item["expire_ms"] = now_ms() + QUERY_TOKEN_LIFETIME_MS
        return dict(item)


def _issue_admin_token(username: str) -> str:
    token = uuid.uuid4().hex
    with _session_lock:
        _admin_tokens[token] = {
            "username": username,
            "expire_ms": now_ms() + QUERY_TOKEN_LIFETIME_MS,
        }
    return token


def _resolve_admin_token(token: str) -> dict | None:
    if not token:
        return None
    with _session_lock:
        item = _admin_tokens.get(token)
        if item is None:
            return None
        if item["expire_ms"] <= now_ms():
            del _admin_tokens[token]
            return None
        item["expire_ms"] = now_ms() + QUERY_TOKEN_LIFETIME_MS
        return dict(item)


def _build_admin_service(config_path: str, db_path: str) -> AdminService:
    python_root = Path(config_path).resolve().parent
    return AdminService(
        root=python_root,
        config_path=config_path,
        db_path=db_path,
        applications_path=python_root / "admin_web" / "data" / "account_applications.json",
        log_path=python_root / "logs" / "admin_actions.jsonl",
    )


def _build_bank_api_rep(cfg: SysConfig, hdr: PacketHeader, payload: dict) -> bytes:
    body = tlv_encode(TLV_BANK_PAYLOAD, json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    rep_hdr = PacketHeader(
        message_type=MSG_BANK_API_REP,
        crypto_suite=cfg.default_suite,
        flags=0,
        sequence_no=hdr.sequence_no,
        session_id=0,
        timestamp_ms=now_ms(),
        nonce=gen_nonce64(),
        src_node_id=cfg.node_wire_id(NODE_ID_V),
        dst_node_id=hdr.src_node_id,
        total_length=KR_HEADER_LENGTH + len(body),
        integrity_tag=b'\x00' * 16,
    )
    return rep_hdr.pack() + body


def _handle_bank_api_req(cfg: SysConfig, request: bytes, db_path: str, cfg_path: str) -> bytes:
    db = _open_db(db_path)
    if len(request) < KR_HEADER_LENGTH:
        return build_error_rep(ERR_BAD_LENGTH)

    hdr = PacketHeader.unpack(request)
    if not hdr.validate_magic() or hdr.message_type != MSG_BANK_API_REQ:
        return build_error_rep(ERR_BAD_MAGIC)

    fields = tlv_decode(request[KR_HEADER_LENGTH:])
    raw_payload = tlv_find(fields, TLV_BANK_PAYLOAD)
    if raw_payload is None:
        return build_error_rep(ERR_BAD_LENGTH)

    try:
        payload = json.loads(raw_payload.decode("utf-8"))
    except Exception:
        return build_error_rep(ERR_BAD_LENGTH)

    action = str(payload.get("action") or "").strip()
    db_path = _get_db_path(cfg, cfg_path)
    if action == "login":
        username = str(payload.get("username") or "").strip()
        password = str(payload.get("password") or "")
        row = db.execute(
            "SELECT password_hash, client_id, default_to FROM users WHERE username=? LIMIT 1",
            (username,),
        ).fetchone()
        if row is None or not verify_secret_hash(password, row["password_hash"]):
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "账号或密码错误"})
        return _build_bank_api_rep(
            cfg,
            hdr,
            {
                "ok": True,
                "access_token": _issue_query_token(username, row["client_id"]),
                "account_id": username,
                "client_id": row["client_id"],
                "default_to": decrypt_text(row["default_to"] or "", cfg_path),
            },
        )

    if action == "public_list_account_ids":
        admin_service = _build_admin_service(cfg_path, db_path)
        return _build_bank_api_rep(cfg, hdr, {"ok": True, "account_ids": admin_service.list_account_ids()})

    if action == "submit_application":
        admin_service = _build_admin_service(cfg_path, db_path)
        try:
            application = admin_service.create_application(
                account_id=str(payload.get("account_id") or ""),
                password=str(payload.get("password") or ""),
                pay_password=str(payload.get("pay_password") or ""),
                default_to=str(payload.get("default_to") or ""),
                owner=str(payload.get("owner") or ""),
                initial_balance=str(payload.get("initial_balance") or "0"),
                operator=str(payload.get("operator") or f"申请用户:{str(payload.get('account_id') or '').strip()}"),
                public_key_pem=str(payload.get("public_key") or "") or None,
            )
        except Exception as exc:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": str(exc)})
        return _build_bank_api_rep(cfg, hdr, {"ok": True, "application": application})

    if action == "admin_login":
        admin_service = _build_admin_service(cfg_path, db_path)
        username = str(payload.get("username") or "").strip()
        password = str(payload.get("password") or "")
        if not admin_service.authenticate(username, password):
            admin_service.append_log("管理员登录", f"登录失败: {username}", status="failed", operator=username or admin_service.admin_username)
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "管理员账号或密码错误"})
        admin_service.append_log("管理员登录", f"{username} 登录后台", status="success", operator=username)
        return _build_bank_api_rep(cfg, hdr, {"ok": True, "admin_token": _issue_admin_token(username)})

    if action.startswith("admin_"):
        admin_session = _resolve_admin_token(str(payload.get("admin_token") or ""))
        if admin_session is None:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "管理员会话已失效，请重新登录"})

        admin_service = _build_admin_service(cfg_path, db_path)
        operator = str(payload.get("operator") or admin_session["username"])
        try:
            if action == "admin_list_users":
                data = admin_service.list_users()
            elif action == "admin_list_account_ids":
                data = admin_service.list_account_ids()
            elif action == "admin_create_user":
                data = admin_service.create_user(
                    account_id=str(payload.get("account_id") or ""),
                    password=str(payload.get("password") or ""),
                    pay_password=str(payload.get("pay_password") or ""),
                    default_to=str(payload.get("default_to") or ""),
                    initial_balance=float(payload.get("initial_balance") or 0),
                    owner=str(payload.get("owner") or "") or None,
                    operator=operator,
                )
            elif action == "admin_delete_user":
                data = admin_service.delete_user(str(payload.get("account_id") or ""), operator=operator)
            elif action == "admin_list_applications":
                data = admin_service.list_applications()
            elif action == "admin_create_application":
                data = admin_service.create_application(
                    account_id=str(payload.get("account_id") or ""),
                    password=str(payload.get("password") or ""),
                    pay_password=str(payload.get("pay_password") or ""),
                    default_to=str(payload.get("default_to") or ""),
                    owner=str(payload.get("owner") or ""),
                    initial_balance=str(payload.get("initial_balance") or "0"),
                    operator=operator,
                )
            elif action == "admin_approve_application":
                data = admin_service.approve_application(str(payload.get("app_id") or ""), operator=operator)
            elif action == "admin_reject_application":
                data = admin_service.reject_application(str(payload.get("app_id") or ""), operator=operator)
            elif action == "admin_list_transactions":
                data = admin_service.list_transactions(limit=int(payload.get("limit") or 60))
            elif action == "admin_list_risk_rows":
                data = admin_service.list_risk_rows()
            elif action == "admin_list_logs":
                data = admin_service.list_logs(limit=int(payload.get("limit") or 80))
            elif action == "admin_load_overview":
                data = admin_service.load_overview()
            elif action == "admin_counter_deposit":
                data = admin_service.counter_deposit(
                    account_id=str(payload.get("account_id") or ""),
                    amount=float(payload.get("amount") or 0),
                    remark=str(payload.get("remark") or ""),
                    operator=operator,
                )
            elif action == "admin_counter_withdraw":
                data = admin_service.counter_withdraw(
                    account_id=str(payload.get("account_id") or ""),
                    amount=float(payload.get("amount") or 0),
                    remark=str(payload.get("remark") or ""),
                    operator=operator,
                )
            elif action == "admin_append_log":
                admin_service.append_log(
                    str(payload.get("action_name") or "管理员操作"),
                    str(payload.get("detail") or ""),
                    status=str(payload.get("status") or "success"),
                    operator=operator,
                )
                data = None
            else:
                return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": f"不支持的管理员动作: {action}"})
        except Exception as exc:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": str(exc)})
        return _build_bank_api_rep(cfg, hdr, {"ok": True, "data": data})

    if action == "resolve_account":
        target_id = str(payload.get("account_id") or "").strip()
        if not target_id:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "account_id 不能为空"})
        row = db.execute(
            "SELECT account_id, owner FROM accounts WHERE account_id=? LIMIT 1",
            (target_id,),
        ).fetchone()
        if row is None:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "账户不存在"})
        owner_plain = decrypt_text(row["owner"] or "", cfg_path)
        return _build_bank_api_rep(cfg, hdr, {"ok": True, "account_id": row["account_id"], "owner": owner_plain})

    # ── Kerberos 两步登录：Step-1 密码预验证 ─────────────────────────────────
    if action == "resolve_client_id":
        username = str(payload.get("username") or "").strip()
        password = str(payload.get("password") or "")
        row = db.execute(
            "SELECT password_hash, client_id FROM users WHERE username=? LIMIT 1",
            (username,),
        ).fetchone()
        if row is None or not verify_secret_hash(password, row["password_hash"]):
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "账号或密码错误"})
        return _build_bank_api_rep(cfg, hdr, {"ok": True, "client_id": row["client_id"]})

    # ── Kerberos 两步登录：Step-2 凭 Ticket_v 签发 access_token ──────────────
    if action == "kerberos_login":
        ticket_v_b64 = str(payload.get("ticket_v") or "")
        auth_b64     = str(payload.get("authenticator") or "")
        if not ticket_v_b64 or not auth_b64:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "缺少 Kerberos 凭证"})
        try:
            ticket_v_cipher = base64.b64decode(ticket_v_b64)
            auth_cipher     = base64.b64decode(auth_b64)
        except Exception:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "Kerberos 数据格式错误"})
        try:
            kv           = load_des_key_file(cfg.resolve_path(cfg.kv_key))
            ticket_plain = des_cbc_decrypt(ticket_v_cipher, kv)
            ticket       = unpack_ticket_v(ticket_plain)
        except Exception:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "Ticket_v 解密失败"})
        ts_now = now_ms()
        if ts_now > ticket["ts_4"] + ticket["lifetime"] * 1000:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "Kerberos 票据已过期"})
        kcv       = ticket["kcv"]
        client_id = ticket["id_c"]
        try:
            auth_plain = des_cbc_decrypt(auth_cipher, kcv)
            ts_auth    = struct.unpack("!Q", auth_plain[16:24])[0]
            if abs(ts_now - ts_auth) > 5 * 60 * 1000:  # 5 分钟容忍窗口
                return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "Authenticator 时间戳超出有效范围"})
        except Exception:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "Authenticator 解密失败"})
        row = db.execute(
            "SELECT username, default_to FROM users WHERE client_id=? LIMIT 1",
            (client_id,),
        ).fetchone()
        if row is None:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "找不到对应账户"})
        account_id   = row["username"]
        access_token = _issue_query_token(account_id, client_id)
        return _build_bank_api_rep(cfg, hdr, {
            "ok":           True,
            "access_token": access_token,
            "account_id":   account_id,
            "client_id":    client_id,
            "default_to":   decrypt_text(row["default_to"] or "", cfg_path),
        })

    token = _resolve_query_token(str(payload.get("access_token") or ""))
    if token is None:
        return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "查询会话已失效，请重新登录"})

    if action == "balance":
        row = db.execute(
            "SELECT balance FROM accounts WHERE account_id=? LIMIT 1",
            (token["account_id"],),
        ).fetchone()
        balance = float(row["balance"]) if row is not None else None
        return _build_bank_api_rep(cfg, hdr, {"ok": True, "balance": balance})

    if action == "transactions":
        try:
            limit = max(1, min(int(payload.get("limit", 50)), 100))
        except (TypeError, ValueError):
            limit = 50
        rows = db.execute(
            "SELECT id, ts, type, amount, peer FROM transactions WHERE account_id=? ORDER BY id DESC LIMIT ?",
            (token["account_id"], limit),
        ).fetchall()
        items = []
        for row in rows:
            try:
                timestamp = int(datetime.strptime(row["ts"], "%Y-%m-%d %H:%M:%S").timestamp() * 1000)
            except ValueError:
                timestamp = 0
            items.append(
                {
                    "txn_id": str(row["id"]),
                    "type": "debit" if row["type"] in ("debit", "支出") else "credit",
                    "amount": abs(float(row["amount"])),
                    "counterparty": decrypt_text(row["peer"] or "", cfg_path),
                    "timestamp": timestamp,
                }
            )
        return _build_bank_api_rep(cfg, hdr, {"ok": True, "transactions": items})

    if action == "other_bank_deposit":
        try:
            amount = float(payload.get("amount") or 0)
        except (TypeError, ValueError):
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "金额格式错误"})
        if amount <= 0:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "充值金额必须大于 0"})
        bank_name = str(payload.get("bank_name") or "他行").strip()
        acct = token["account_id"]
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT balance FROM accounts WHERE account_id=?", (acct,)).fetchone()
            if row is None:
                db.execute("ROLLBACK")
                return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "账户不存在"})
            new_balance = float(row["balance"]) + amount
            db.execute("UPDATE accounts SET balance=? WHERE account_id=?", (new_balance, acct))
            from datetime import datetime as _dt
            ts_text = _dt.now().strftime("%Y-%m-%d %H:%M:%S")
            peer_enc = encrypt_text(f"{bank_name}转入", cfg_path)
            db.execute(
                "INSERT INTO transactions(ts, type, account_id, client_id, peer, amount, balance_after) VALUES(?,?,?,?,?,?,?)",
                (ts_text, "他行转入", acct, token.get("client_id", ""), peer_enc, amount, new_balance),
            )
            db.commit()
        except Exception as exc:
            try:
                db.execute("ROLLBACK")
            except Exception:
                pass
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": str(exc)})
        return _build_bank_api_rep(cfg, hdr, {"ok": True, "balance": new_balance})

    if action == "other_bank_withdraw":
        try:
            amount = float(payload.get("amount") or 0)
        except (TypeError, ValueError):
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "金额格式错误"})
        if amount <= 0:
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "提现金额必须大于 0"})
        bank_name = str(payload.get("bank_name") or "他行").strip()
        pay_password_raw = str(payload.get("pay_password") or "")
        acct = token["account_id"]
        try:
            db.execute("BEGIN IMMEDIATE")
            user_row = db.execute("SELECT pay_password_hash FROM users WHERE username=?", (acct,)).fetchone()
            if user_row is None:
                db.execute("ROLLBACK")
                return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "账户不存在"})
            if not verify_secret_hash(pay_password_raw, user_row["pay_password_hash"]):
                db.execute("ROLLBACK")
                return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": "转账密码错误"})
            row = db.execute("SELECT balance FROM accounts WHERE account_id=?", (acct,)).fetchone()
            if float(row["balance"]) < amount:
                db.execute("ROLLBACK")
                return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": f"余额不足，当前余额 {float(row['balance']):.2f}"})
            new_balance = float(row["balance"]) - amount
            db.execute("UPDATE accounts SET balance=? WHERE account_id=?", (new_balance, acct))
            from datetime import datetime as _dt
            ts_text = _dt.now().strftime("%Y-%m-%d %H:%M:%S")
            peer_enc = encrypt_text(f"{bank_name}提现", cfg_path)
            db.execute(
                "INSERT INTO transactions(ts, type, account_id, client_id, peer, amount, balance_after) VALUES(?,?,?,?,?,?,?)",
                (ts_text, "他行转出", acct, token.get("client_id", ""), peer_enc, -amount, new_balance),
            )
            db.commit()
        except Exception as exc:
            try:
                db.execute("ROLLBACK")
            except Exception:
                pass
            return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": str(exc)})
        return _build_bank_api_rep(cfg, hdr, {"ok": True, "balance": new_balance})

    return _build_bank_api_rep(cfg, hdr, {"ok": False, "error": f"不支持的查询动作: {action or 'unknown'}"})


def _do_transfer(db: sqlite3.Connection,
                 txn_id: str, client_id: str,
                 from_acc: str, to_acc: str,
                 amount_str: str, session_id: int,
                 pay_password: str, cfg_path: str) -> int:
    """
    原子转账，返回 0=成功 / 非0=失败。
    对应 C++ db_transfer_atomic
    """
    try:
        amount = float(amount_str)
    except ValueError:
        return 2  # 金额格式错误

    try:
        validate_payment_password(pay_password)
    except ValueError:
        return 7  # 转账密码格式错误/校验失败

    cur = db.cursor()
    try:
        db.execute("BEGIN IMMEDIATE")
        # 账户归属与转账密码校验
        user_row = cur.execute(
            "SELECT pay_password_hash FROM users WHERE username=? AND client_id=?",
            (from_acc, client_id),
        ).fetchone()
        if user_row is None:
            db.execute("ROLLBACK")
            return 6  # 账户与客户端不匹配
        if not verify_secret_hash(pay_password, user_row["pay_password_hash"]):
            db.execute("ROLLBACK")
            return 7  # 转账密码错误

        # 幂等检查
        row = cur.execute(
            "SELECT result FROM idempotency WHERE txn_id=?", (txn_id,)
        ).fetchone()
        if row is not None:
            db.execute("ROLLBACK")
            return 0 if row[0] == 0 else row[0]

        # 查询余额
        row_from = cur.execute(
            "SELECT balance FROM accounts WHERE account_id=?", (from_acc,)
        ).fetchone()
        row_to = cur.execute(
            "SELECT balance FROM accounts WHERE account_id=?", (to_acc,)
        ).fetchone()
        if row_from is None or row_to is None:
            db.execute("ROLLBACK")
            return 3  # 账号不存在
        from_balance = float(row_from['balance'])
        to_balance = float(row_to['balance'])
        if from_balance < amount:
            db.execute("ROLLBACK")
            return 4  # 余额不足

        # 更新余额
        cur.execute(
            "UPDATE accounts SET balance = balance - ? WHERE account_id=?",
            (amount, from_acc)
        )
        cur.execute(
            "UPDATE accounts SET balance = balance + ? WHERE account_id=?",
            (amount, to_acc)
        )
        # 写入流水，字段与 C++ 版 SQLite schema 保持一致
        ts_ms = int(time.time() * 1000)
        ts_text = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())
        cur.execute(
            "INSERT INTO transactions(ts, type, account_id, client_id, peer, amount, balance_after) "
            "VALUES(?,?,?,?,?,?,?)",
            (ts_text, '支出', from_acc, client_id, encrypt_text(to_acc, cfg_path), -amount, from_balance - amount)
        )
        cur.execute(
            "INSERT INTO transactions(ts, type, account_id, client_id, peer, amount, balance_after) "
            "VALUES(?,?,?,?,?,?,?)",
            (ts_text, '收入', to_acc, client_id, encrypt_text(from_acc, cfg_path), amount, to_balance + amount)
        )
        # 幂等记录
        cur.execute(
            "INSERT OR IGNORE INTO idempotency(txn_id, result, ts) VALUES(?,?,?)",
            (txn_id, 0, ts_ms)
        )
        db.execute("COMMIT")
        return 0
    except Exception as e:
        try:
            db.execute("ROLLBACK")
        except Exception:
            pass
        print(f"[V] 转账异常: {e}")
        return 5


def _handle_v_req(cfg: SysConfig, request: bytes, db_path: str, cfg_path: str) -> bytes:
    db = _open_db(db_path)
    if len(request) < KR_HEADER_LENGTH:
        return build_error_rep(ERR_BAD_LENGTH)

    hdr = PacketHeader.unpack(request)
    if not hdr.validate_magic() or hdr.message_type != MSG_V_REQ:
        return build_error_rep(ERR_BAD_MAGIC)

    body   = request[KR_HEADER_LENGTH:]
    fields = tlv_decode(body)

    ticket_v_cipher = tlv_find(fields, TLV_TICKET_V)
    auth_cipher     = tlv_find(fields, TLV_AUTHENTICATOR)
    biz_cipher      = tlv_find(fields, TLV_ENC_BIZ_BLOCK)

    if any(x is None for x in [ticket_v_cipher, auth_cipher, biz_cipher]):
        return build_error_rep(ERR_BAD_LENGTH)

    # 加载 Kv 并解密 Ticket_v
    try:
        kv = load_des_key_file(cfg.resolve_path(cfg.kv_key))
    except (FileNotFoundError, ValueError):
        return build_error_rep(ERR_HMAC_FAIL)

    try:
        ticket_plain = des_cbc_decrypt(ticket_v_cipher, kv)
        ticket       = unpack_ticket_v(ticket_plain)
    except Exception:
        return build_error_rep(ERR_TICKET_DECRYPT_FAIL)

    # 检查有效期
    ts_now = now_ms()
    if ts_now > ticket['ts_4'] + ticket['lifetime'] * 1000:
        return build_error_rep(ERR_TICKET_EXPIRED)

    kcv        = ticket['kcv']
    client_id  = ticket['id_c']
    session_id = ticket['session_id']

    # 在会话缓存中注册（或取已有）
    with _session_lock:
        if session_id not in _sessions:
            _sessions[session_id] = {
                'kcv': kcv,
                'client_id': client_id,
                'expire_ms': ticket['ts_4'] + ticket['lifetime'] * 1000,
                'replay_cache': [],
            }
        session = _sessions[session_id]

    # 解密 Authenticator（E_Kcv[id_c(16)|ts(8)|nonce(8)]）
    try:
        auth_plain = des_cbc_decrypt(auth_cipher, kcv)
    except Exception:
        return build_error_rep(ERR_TICKET_DECRYPT_FAIL)

    # 解密业务块（E_Kcv[TransferPlain(200B) | RSA_sig(...)]）
    try:
        biz_plain = des_cbc_decrypt(biz_cipher, kcv)
    except Exception:
        return build_error_rep(ERR_TICKET_DECRYPT_FAIL)

    if len(biz_plain) < TRANSFER_PLAIN_SIZE:
        return build_error_rep(ERR_BAD_LENGTH)

    transfer_plain_bytes = biz_plain[:TRANSFER_PLAIN_SIZE]
    rsa_sig              = biz_plain[TRANSFER_PLAIN_SIZE:]

    transfer = unpack_transfer_plain(transfer_plain_bytes)

    # 重放检测
    with _session_lock:
        if not _verify_replay(session, transfer['nonce_c5']):
            return build_error_rep(ERR_REPLAY_DETECTED)

    # 验证 RSA 签名（用客户端证书公钥）
    cert_path = os.path.join(
        cfg.resolve_path(cfg.cert_dir),
        f"{client_id}.pem"
    )
    if os.path.exists(cert_path) and rsa_sig:
        try:
            with open(cert_path, 'rb') as f:
                pub_pem = f.read()
            if not rsa_verify(pub_pem, transfer_plain_bytes, rsa_sig):
                return build_error_rep(ERR_SIGNATURE_INVALID)
        except Exception:
            return build_error_rep(ERR_SIGNATURE_INVALID)

    # 执行转账
    txn_result = _do_transfer(
        db,
        txn_id=transfer['txn_id'],
        client_id=client_id,
        from_acc=transfer['from_acc'],
        to_acc=transfer['to_acc'],
        amount_str=transfer['amount'],
        session_id=session_id,
        pay_password=transfer['pay_password'],
        cfg_path=cfg_path,
    )

    # 构建 V_REP：E_Kcv[ TS_5+1(8B) | result(4B) ]
    ts_5_plus1 = ts_now + 1
    rep_plain  = struct.pack('!QI', ts_5_plus1, txn_result)
    rep_cipher = des_cbc_encrypt(rep_plain, kcv)

    body_out  = tlv_encode(TLV_ENC_V_RESULT, rep_cipher)
    total_len = KR_HEADER_LENGTH + len(body_out)

    rep_hdr = PacketHeader(
        message_type=MSG_V_REP,
        crypto_suite=cfg.default_suite,
        flags=FLAGS_AUTH_KERBEROS,
        sequence_no=hdr.sequence_no,
        session_id=session_id,
        timestamp_ms=ts_5_plus1,
        nonce=gen_nonce64(),
        src_node_id=cfg.node_wire_id(NODE_ID_V),
        dst_node_id=cfg.node_wire_id(client_id),
        total_length=total_len,
        integrity_tag=b'\x00' * 16,
    )
    raw_hdr = rep_hdr.pack()
    tag = hmac_sha256_truncated(kcv, raw_hdr + body_out, INTEGRITY_TAG_LEN)
    rep_hdr.integrity_tag = tag
    return rep_hdr.pack() + body_out


def _client_thread(conn: socket.socket, addr, cfg: SysConfig, db_path: str, cfg_path: str):
    try:
        data = b''
        while True:
            chunk = conn.recv(8192)
            if not chunk:
                break
            data += chunk
            if len(data) >= KR_HEADER_LENGTH:
                hdr_tmp = PacketHeader.unpack(data)
                if len(data) >= hdr_tmp.total_length > 0:
                    break
        if data:
            hdr = PacketHeader.unpack(data)
            if hdr.message_type == MSG_BANK_API_REQ:
                conn.sendall(_handle_bank_api_req(cfg, data, db_path, cfg_path))
            else:
                conn.sendall(_handle_v_req(cfg, data, db_path, cfg_path))
    except Exception as e:
        print(f"[V] 客户端 {addr} 异常: {e}")
    finally:
        conn.close()


def run_v_server(config_path: str = "system.cfg"):
    cfg  = config_load(config_path)
    node = cfg.get_node(NODE_ID_V)
    if node is None:
        raise RuntimeError("配置文件中找不到 V 节点")

    db_path = _get_db_path(cfg, config_path)
    ensure_secure_storage(db_path=db_path, config_path=config_path)
    print(f"[V] 使用数据库: {db_path}")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", node.port))
    server.listen(16)
    print(f"[V] 监听 0.0.0.0:{node.port}  (客户端使用 {node.ip}:{node.port} 连接)")

    while True:
        conn, addr = server.accept()
        threading.Thread(target=_client_thread,
                         args=(conn, addr, cfg, db_path, config_path),
                         daemon=True).start()


if __name__ == "__main__":
    cfg_path = sys.argv[1] if len(sys.argv) > 1 else "system.cfg"
    run_v_server(cfg_path)
