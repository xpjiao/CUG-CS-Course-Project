from __future__ import annotations

import json
import os
import socket
import sys
from dataclasses import dataclass
from typing import Any, Optional

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from pathlib import Path

from common.config import config_load
from common.crypto import gen_nonce64
from common.protocol import (
    KR_HEADER_LENGTH,
    MSG_BANK_API_REQ,
    MSG_BANK_API_REP,
    MSG_ERR_REP,
    PacketHeader,
    TLV_BANK_PAYLOAD,
    now_ms,
    tlv_decode,
    tlv_encode,
    tlv_find,
)


@dataclass
class RemoteUserInfo:
    account_id: str
    client_id: str
    default_to: str
    access_token: str


class BankQueryService:
    def __init__(self, config_path: str, access_token: str | None = None):
        self._config_path = os.path.abspath(config_path)
        self._access_token = access_token or ""

    def login(self, username: str, password: str) -> Optional[RemoteUserInfo]:
        payload = self._request({"action": "login", "username": username, "password": password})
        if not payload.get("ok"):
            return None
        user_info = RemoteUserInfo(
            account_id=payload["account_id"],
            client_id=payload["client_id"],
            default_to=payload.get("default_to", ""),
            access_token=payload["access_token"],
        )
        # 登录成功后，把客户端提交申请时生成的临时私钥重命名为 {client_id}.pem
        self._rename_pending_key(user_info.account_id, user_info.client_id)
        return user_info

    def kerberos_login(
        self,
        username: str,
        password: str,
        trace_fn=None,
    ) -> Optional[RemoteUserInfo]:
        """
        Kerberos 两步登录：
          1. 密码预验证 → 获取 client_id
          2. AS 认证   → TGT
          3. TGS 换票  → Ticket_v + Kcv
          4. V 验证    → access_token
        trace_fn(str) 用于向调用方汇报进度（可选）。
        """
        import base64
        import struct as _struct
        from common.crypto import des_cbc_encrypt, load_kc_from_json
        from client.client_core import (
            _build_as_req, _parse_as_rep,
            _build_tgs_req, _parse_tgs_rep,
        )

        def _trace(msg: str) -> None:
            if trace_fn:
                trace_fn(msg)

        # ── 步骤 1：密码预验证 ─────────────────────────────────
        _trace("1/4  正在验证账号密码…")
        pre = self._request({
            "action": "resolve_client_id",
            "username": username,
            "password": password,
        })
        if not pre.get("ok"):
            return None
        client_id = str(pre["client_id"])

        cfg = config_load(self._config_path)

        # ── 步骤 2：加载 Kc，发送 AS_REQ ──────────────────────
        _trace("2/4  [AS] 正在认证，获取 TGT…")
        try:
            kc_map_path = cfg.resolve_path(cfg.kc_map)
            kc = load_kc_from_json(kc_map_path, client_id)
        except Exception as exc:
            raise ValueError(f"本机缺少 Kerberos 密钥（{client_id}）: {exc}")

        as_node = cfg.get_node("AS")
        if as_node is None:
            raise ValueError("找不到 AS 节点配置")
        pkt, _ = _build_as_req(cfg, client_id, 1)
        resp = self._send_recv(as_node.ip, as_node.port, pkt)
        kctgs, ticket_tgs, _ = _parse_as_rep(resp, kc)
        _trace("     [AS] 认证成功，已获 TGT")

        # ── 步骤 3：TGS 换取服务票据 ──────────────────────────
        _trace("3/4  [TGS] 请求服务票据 Ticket_v…")
        tgs_node = cfg.get_node("TGS")
        if tgs_node is None:
            raise ValueError("找不到 TGS 节点配置")
        pkt = _build_tgs_req(cfg, client_id, "V", kctgs, ticket_tgs, 2)
        resp = self._send_recv(tgs_node.ip, tgs_node.port, pkt)
        kcv, _session_id, ticket_v = _parse_tgs_rep(resp, kctgs)
        _trace("     [TGS] 已获得 Ticket_v")

        # ── 步骤 4：构建 Authenticator，换取 access_token ─────
        _trace("4/4  [V] 提交 Kerberos 凭证，请求访问令牌…")
        ts_5 = now_ms()
        nonce_auth = gen_nonce64()
        auth_plain = (
            client_id.encode().ljust(16, b'\x00')[:16]
            + _struct.pack('!Q', ts_5)
            + _struct.pack('!Q', nonce_auth)
        )
        auth_cipher = des_cbc_encrypt(auth_plain, kcv)

        payload5 = self._request({
            "action":        "kerberos_login",
            "ticket_v":      base64.b64encode(ticket_v).decode("ascii"),
            "authenticator": base64.b64encode(auth_cipher).decode("ascii"),
        })
        if not payload5.get("ok"):
            raise ValueError(payload5.get("error", "Kerberos 登录失败"))

        user_info = RemoteUserInfo(
            account_id=payload5["account_id"],
            client_id=payload5["client_id"],
            default_to=payload5.get("default_to", ""),
            access_token=payload5["access_token"],
        )
        self._access_token = user_info.access_token
        self._rename_pending_key(user_info.account_id, user_info.client_id)
        _trace("     [V] Kerberos 登录成功！")
        return user_info

    def _rename_pending_key(self, account_id: str, client_id: str) -> None:
        """将 pending_{account_id}.pem 重命名为 {client_id}.pem（如存在）。"""
        try:
            cfg = config_load(self._config_path)
            skc_dir = Path(cfg.resolve_path(cfg.skc_dir))
            pending = skc_dir / f"pending_{account_id}.pem"
            target  = skc_dir / f"{client_id}.pem"
            if pending.exists() and not target.exists():
                pending.rename(target)
        except Exception:
            pass  # 重命名失败不影响登录流程

    def list_public_account_ids(self) -> list[str]:
        payload = self._request({"action": "public_list_account_ids"})
        if not payload.get("ok"):
            raise ValueError(payload.get("error", "账户列表查询失败"))
        return [str(item) for item in (payload.get("account_ids") or [])]

    def submit_application(
        self,
        *,
        account_id: str,
        password: str,
        pay_password: str,
        default_to: str,
        owner: str,
        initial_balance: str,
        operator: str | None = None,
        public_key_pem: str | None = None,
    ) -> dict[str, Any]:
        payload = self._request(
            {
                "action": "submit_application",
                "account_id": account_id,
                "password": password,
                "pay_password": pay_password,
                "default_to": default_to,
                "owner": owner,
                "initial_balance": initial_balance,
                "operator": operator or f"申请用户:{account_id}",
                "public_key": public_key_pem or "",
            }
        )
        if not payload.get("ok"):
            raise ValueError(payload.get("error", "开户申请提交失败"))
        return dict(payload.get("application") or {})

    def resolve_account_owner(self, account_id: str) -> dict[str, Any]:
        payload = self._request({"action": "resolve_account", "account_id": account_id})
        if not payload.get("ok"):
            raise ValueError(payload.get("error", "账户查询失败"))
        return {"account_id": payload["account_id"], "owner": payload.get("owner", "")}

    def other_bank_deposit(self, amount: float, bank_name: str) -> float:
        payload = self._request(
            {
                "action": "other_bank_deposit",
                "access_token": self._access_token,
                "amount": amount,
                "bank_name": bank_name,
            }
        )
        if not payload.get("ok"):
            raise ValueError(payload.get("error", "他行充值失败"))
        return float(payload.get("balance", 0))

    def other_bank_withdraw(self, amount: float, bank_name: str, pay_password: str) -> float:
        payload = self._request(
            {
                "action": "other_bank_withdraw",
                "access_token": self._access_token,
                "amount": amount,
                "bank_name": bank_name,
                "pay_password": pay_password,
            }
        )
        if not payload.get("ok"):
            raise ValueError(payload.get("error", "他行提现失败"))
        return float(payload.get("balance", 0))

    def get_balance(self) -> float | None:
        payload = self._request({"action": "balance", "access_token": self._access_token})
        if not payload.get("ok"):
            raise ValueError(payload.get("error", "余额查询失败"))
        balance = payload.get("balance")
        return float(balance) if balance is not None else None

    def get_transactions(self, limit: int = 50) -> list[dict[str, Any]]:
        payload = self._request({"action": "transactions", "access_token": self._access_token, "limit": limit})
        if not payload.get("ok"):
            raise ValueError(payload.get("error", "流水查询失败"))
        transactions = payload.get("transactions") or []
        return [dict(item) for item in transactions]

    def _request(self, payload: dict[str, Any]) -> dict[str, Any]:
        cfg = config_load(self._config_path)
        v_node = cfg.get_node("V")
        if v_node is None:
            raise RuntimeError("配置文件中找不到 V 节点")

        body = tlv_encode(
            TLV_BANK_PAYLOAD,
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        )
        hdr = PacketHeader(
            message_type=MSG_BANK_API_REQ,
            sequence_no=1,
            session_id=0,
            timestamp_ms=now_ms(),
            nonce=gen_nonce64(),
            src_node_id=0,
            dst_node_id=cfg.node_wire_id("V"),
            total_length=KR_HEADER_LENGTH + len(body),
            integrity_tag=b"\x00" * 16,
        )
        packet = hdr.pack() + body
        response = self._send_recv(v_node.ip, v_node.port, packet)
        rep_hdr = PacketHeader.unpack(response)
        if rep_hdr.message_type == MSG_ERR_REP:
            raise ValueError(f"V 查询接口返回错误码 {response[40]:#x}")
        if rep_hdr.message_type != MSG_BANK_API_REP:
            raise ValueError(f"期望 MSG_BANK_API_REP，收到 {rep_hdr.message_type:#x}")

        fields = tlv_decode(response[KR_HEADER_LENGTH:])
        raw = tlv_find(fields, TLV_BANK_PAYLOAD)
        if raw is None:
            raise ValueError("查询响应缺少 TLV_BANK_PAYLOAD")
        return json.loads(raw.decode("utf-8"))

    @staticmethod
    def _send_recv(host: str, port: int, packet: bytes, timeout: float = 10.0) -> bytes:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        try:
            sock.sendall(packet)
            data = b""
            while True:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                data += chunk
                if len(data) >= KR_HEADER_LENGTH:
                    hdr = PacketHeader.unpack(data)
                    if hdr.total_length > 0 and len(data) >= hdr.total_length:
                        break
            return data
        finally:
            sock.close()