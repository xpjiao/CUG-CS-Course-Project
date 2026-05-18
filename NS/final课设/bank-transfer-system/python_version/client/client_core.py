"""
client/client_core.py — Kerberos+RSA 三阶段转账客户端核心
对应 C++ nodes/client_core.cpp

三阶段流程：
  Stage 1 (AS)：发送 AS_REQ → 收 AS_REP → 解密得 Kctgs + Ticket_tgs
  Stage 2 (TGS)：发送 TGS_REQ → 收 TGS_REP → 解密得 Kcv + Ticket_v + Session_ID
  Stage 3 (V)：  发送 V_REQ → 收 V_REP → 解密得转账结果

对外接口：
    run_transfer(config_path, client_id, from_account, to_account, amount, purpose,
                             pay_password, trace_fn=None) -> TransferResult
"""

from __future__ import annotations
import base64
import os
import socket
import struct
import time
import uuid
import sys
from dataclasses import dataclass, field
from typing import Callable, Optional

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from common.config import SysConfig, config_load, NodeEntry
from common.crypto import (
    des_cbc_encrypt, des_cbc_decrypt, gen_des_key, gen_nonce64,
    load_des_key_file, load_kc_from_json, rsa_sign,
    INTEGRITY_TAG_LEN, hmac_sha256_truncated,
)
from common.protocol import (
    PacketHeader, KR_HEADER_LENGTH, KR_SESSION_ID_INIT,
    MSG_AS_REQ, MSG_AS_REP, MSG_TGS_REQ, MSG_TGS_REP, MSG_V_REQ, MSG_V_REP, MSG_ERR_REP,
    FLAGS_AUTH_KERBEROS, FLAGS_AUTH_KRB_RSA,
    SUITE_RSA_DES_HMAC,
    TLV_ID, TLV_NONCE, TLV_TICKET_TGS, TLV_TICKET_V,
    TLV_AUTHENTICATOR, TLV_ENC_BIZ_BLOCK, TLV_ENC_V_RESULT,
    tlv_decode, tlv_find, tlv_encode, tlv_encode_many,
    pack_transfer_plain, now_ms,
)
from common.security import validate_payment_password

# 票据缓存有效期（毫秒）
TGT_LIFETIME_MS      = 5 * 60 * 1000   # 5 分钟
SVC_TICKET_LIFETIME_MS = 2 * 60 * 1000  # 2 分钟

STAGE_AS  = 1
STAGE_TGS = 2
STAGE_V   = 3

TraceFunc = Callable[[str], None]


@dataclass
class TgtCache:
    client_id:      str = ""
    kctgs:          bytes = b''
    ticket_tgs:     bytes = b''
    expire_ms:      int = 0


@dataclass
class SvcTicketCache:
    client_id:      str = ""
    service_id:     str = ""
    kcv:            bytes = b''
    ticket_v:       bytes = b''
    session_id:     int = 0
    expire_ms:      int = 0


@dataclass
class TransferResult:
    success:     bool  = False
    stage:       int   = 0   # 失败在哪个阶段
    error_code:  int   = 0
    txn_result:  int   = 0
    summary:     str   = ""
    detail:      str   = ""
    crypto_detail: dict = None  # 明文/密文/签名/Kcv 展示用

    def __post_init__(self):
        if self.crypto_detail is None:
            self.crypto_detail = {}


# 进程级缓存（与 C++ 全局变量对应）
_tgt_cache = TgtCache()
_svc_cache = SvcTicketCache()


def _trace(fn: Optional[TraceFunc], msg: str):
    if fn:
        fn(msg)


def _connect(node: NodeEntry, timeout: float = 10.0) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((node.ip, node.port))
    return sock


def _send_recv(node: NodeEntry, packet: bytes, timeout: float = 10.0) -> bytes:
    """发送数据包并接收响应"""
    sock = _connect(node, timeout)
    try:
        sock.sendall(packet)
        data = b''
        while True:
            chunk = sock.recv(8192)
            if not chunk:
                break
            data += chunk
            if len(data) >= KR_HEADER_LENGTH:
                hdr_tmp = PacketHeader.unpack(data)
                if hdr_tmp.total_length > 0 and len(data) >= hdr_tmp.total_length:
                    break
        return data
    finally:
        sock.close()


def _build_as_req(cfg: SysConfig, client_id: str, seq_no: int) -> bytes:
    nonce_c1 = gen_nonce64()
    # TLV body：TLV_ID(client_id 16B | tgs_id 16B) + TLV_NONCE(nonce_c1 8B)
    id_block = (
        client_id.encode().ljust(16, b'\x00')[:16]
        + "TGS".encode().ljust(16, b'\x00')[:16]
    )
    body = tlv_encode_many([
        (TLV_ID,    id_block),
        (TLV_NONCE, struct.pack('!Q', nonce_c1)),
    ])
    total_len = KR_HEADER_LENGTH + len(body)
    hdr = PacketHeader(
        message_type=MSG_AS_REQ,
        crypto_suite=SUITE_RSA_DES_HMAC,
        flags=FLAGS_AUTH_KERBEROS,
        sequence_no=seq_no,
        session_id=KR_SESSION_ID_INIT,
        timestamp_ms=now_ms(),
        nonce=nonce_c1,
        src_node_id=cfg.node_wire_id(client_id),
        dst_node_id=cfg.node_wire_id("AS"),
        total_length=total_len,
        integrity_tag=b'\x00' * 16,
    )
    return hdr.pack() + body, nonce_c1


def _parse_as_rep(data: bytes, kc: bytes) -> tuple:
    """解析 AS_REP，返回 (kctgs, ticket_tgs_cipher, ts_2)"""
    hdr = PacketHeader.unpack(data)
    if hdr.message_type != MSG_AS_REP:
        raise ValueError(f"期望 MSG_AS_REP，收到 {hdr.message_type:#x}")
    body   = data[KR_HEADER_LENGTH:]
    fields = tlv_decode(body)
    enc    = tlv_find(fields, TLV_TICKET_TGS)
    if enc is None:
        raise ValueError("AS_REP 缺少 TLV_TICKET_TGS")
    # 解密：kctgs(8B) | id_tgs(16B) | ts_2(8B) | lifetime(4B) | nonce_c1(8B) | len_ticket(4B) | ticket
    plain  = des_cbc_decrypt(enc, kc)
    kctgs  = plain[:8]
    ts_2   = struct.unpack('!Q', plain[24:32])[0]
    ticket_len = struct.unpack('!I', plain[44:48])[0]
    ticket = plain[48:48 + ticket_len]
    return kctgs, ticket, ts_2


def _build_tgs_req(cfg: SysConfig, client_id: str, service_id: str,
                   kctgs: bytes, ticket_tgs: bytes, seq_no: int) -> bytes:
    nonce_c3 = gen_nonce64()
    ts_auth  = now_ms()
    # Authenticator 明文：id_c(16B) | ts(8B) | nonce_c3(8B)
    auth_plain = (
        client_id.encode().ljust(16, b'\x00')[:16]
        + struct.pack('!Q', ts_auth)
        + struct.pack('!Q', nonce_c3)
    )
    auth_cipher = des_cbc_encrypt(auth_plain, kctgs)
    id_block = (
        service_id.encode().ljust(16, b'\x00')[:16]
        + client_id.encode().ljust(16, b'\x00')[:16]
    )
    body = tlv_encode_many([
        (TLV_ID,            id_block),
        (TLV_TICKET_TGS,    ticket_tgs),
        (TLV_AUTHENTICATOR, auth_cipher),
    ])
    total_len = KR_HEADER_LENGTH + len(body)
    hdr = PacketHeader(
        message_type=MSG_TGS_REQ,
        crypto_suite=SUITE_RSA_DES_HMAC,
        flags=FLAGS_AUTH_KERBEROS,
        sequence_no=seq_no,
        session_id=KR_SESSION_ID_INIT,
        timestamp_ms=ts_auth,
        nonce=nonce_c3,
        src_node_id=cfg.node_wire_id(client_id),
        dst_node_id=cfg.node_wire_id("TGS"),
        total_length=total_len,
        integrity_tag=b'\x00' * 16,
    )
    return hdr.pack() + body


def _parse_tgs_rep(data: bytes, kctgs: bytes) -> tuple:
    """解析 TGS_REP，返回 (kcv, session_id, ticket_v_cipher)"""
    hdr = PacketHeader.unpack(data)
    if hdr.message_type != MSG_TGS_REP:
        raise ValueError(f"期望 MSG_TGS_REP，收到 {hdr.message_type:#x}")
    body   = data[KR_HEADER_LENGTH:]
    fields = tlv_decode(body)
    enc    = tlv_find(fields, TLV_TICKET_V)
    if enc is None:
        raise ValueError("TGS_REP 缺少 TLV_TICKET_V")
    # 解密：kcv(8B) | session_id(4B) | ts_4(8B) | len_tv(4B) | ticket_v
    plain      = des_cbc_decrypt(enc, kctgs)
    kcv        = plain[:8]
    session_id = struct.unpack('!I', plain[8:12])[0]
    ticket_len = struct.unpack('!I', plain[20:24])[0]
    ticket_v   = plain[24:24 + ticket_len]
    return kcv, session_id, ticket_v


def _build_v_req(cfg: SysConfig, client_id: str, service_id: str,
                 kcv: bytes, session_id: int, ticket_v: bytes,
                 from_account: str, to_account: str,
                 amount: str, purpose: str, pay_password: str,
                 skc_path: str, seq_no: int) -> bytes:
    nonce_c5 = gen_nonce64()
    txn_id   = str(uuid.uuid4()).replace('-', '')[:32]
    ts_5     = now_ms()

    # 构建 Authenticator（E_Kcv[id_c(16)|ts(8)|nonce(8)]）
    auth_plain = (
        client_id.encode().ljust(16, b'\x00')[:16]
        + struct.pack('!Q', ts_5)
        + struct.pack('!Q', nonce_c5)
    )
    auth_cipher = des_cbc_encrypt(auth_plain, kcv)

    # 构建 TransferPlain 并签名
    tp_bytes = pack_transfer_plain(from_account, to_account, amount, purpose,
                                   txn_id, pay_password, nonce_c5)
    rsa_sig  = b''
    if os.path.exists(skc_path):
        try:
            with open(skc_path, 'rb') as f:
                sk_pem = f.read()
            rsa_sig = rsa_sign(sk_pem, tp_bytes)
        except Exception:
            pass

    biz_plain  = tp_bytes + rsa_sig
    biz_cipher = des_cbc_encrypt(biz_plain, kcv)

    body = tlv_encode_many([
        (TLV_TICKET_V,      ticket_v),
        (TLV_AUTHENTICATOR, auth_cipher),
        (TLV_ENC_BIZ_BLOCK, biz_cipher),
    ])
    total_len = KR_HEADER_LENGTH + len(body)
    hdr = PacketHeader(
        message_type=MSG_V_REQ,
        crypto_suite=SUITE_RSA_DES_HMAC,
        flags=FLAGS_AUTH_KRB_RSA,
        sequence_no=seq_no,
        session_id=session_id,
        timestamp_ms=ts_5,
        nonce=nonce_c5,
        src_node_id=cfg.node_wire_id(client_id),
        dst_node_id=cfg.node_wire_id(service_id),
        total_length=total_len,
        integrity_tag=b'\x00' * 16,
    )
    _crypto = {
        "tp_bytes":     tp_bytes,
        "biz_cipher":   biz_cipher,
        "auth_cipher":  auth_cipher,
        "rsa_sig":      rsa_sig,
        "nonce_c5":     nonce_c5,
        "txn_id":       txn_id,
        "ts_5":         ts_5,
        "from_account": from_account,
        "to_account":   to_account,
        "amount":       amount,
        "purpose":      purpose,
    }
    return hdr.pack() + body, _crypto


def _parse_v_rep(data: bytes, kcv: bytes) -> int:
    """解析 V_REP，返回 transfer_result（0=成功）"""
    hdr = PacketHeader.unpack(data)
    if hdr.message_type == MSG_ERR_REP:
        raise ValueError(f"V 返回错误响应，错误码 {data[40]:#x}")
    if hdr.message_type != MSG_V_REP:
        raise ValueError(f"期望 MSG_V_REP，收到 {hdr.message_type:#x}")
    body   = data[KR_HEADER_LENGTH:]
    fields = tlv_decode(body)
    enc    = tlv_find(fields, TLV_ENC_V_RESULT)
    if enc is None:
        raise ValueError("V_REP 缺少 TLV_ENC_V_RESULT")
    plain      = des_cbc_decrypt(enc, kcv)
    txn_result = struct.unpack('!I', plain[8:12])[0]
    return txn_result


def run_transfer(
    config_path: str,
    client_id: str,
    from_account: str,
    to_account: str,
    amount: str,
    purpose: str,
    pay_password: str,
    trace_fn: Optional[TraceFunc] = None,
) -> TransferResult:
    """
    执行完整三阶段 Kerberos+RSA 转账。
    对应 C++ client_run_transfer()。
    """
    result = TransferResult()
    try:
        validate_payment_password(pay_password)
    except ValueError as exc:
        result.summary = "转账参数错误"
        result.detail = str(exc)
        return result

    cfg_abs = os.path.abspath(config_path)
    cfg = config_load(cfg_abs)
    seq_no = 1

    # 加载 Kc（客户端长期密钥）
    try:
        kc_map_path = cfg.resolve_path(cfg.kc_map)
        kc = load_kc_from_json(kc_map_path, client_id)
    except Exception as e:
        result.summary = "Kc 密钥加载失败"
        result.detail  = str(e)
        return result

    # ---- Stage 1: AS ----
    result.stage = STAGE_AS
    _trace(trace_fn, "[AS] 构建 AS_REQ...")

    # 检查 TGT 缓存
    global _tgt_cache, _svc_cache
    use_tgt_cache = (
        _tgt_cache.client_id == client_id and
        _tgt_cache.expire_ms > now_ms() and
        len(_tgt_cache.ticket_tgs) > 0
    )
    if use_tgt_cache:
        kctgs     = _tgt_cache.kctgs
        ticket_tgs = _tgt_cache.ticket_tgs
        _trace(trace_fn, "[AS] 使用票据缓存，跳过 AS 阶段")
    else:
        as_node = cfg.get_node("AS")
        if as_node is None:
            result.summary = "找不到 AS 节点配置"
            return result
        try:
            pkt, nonce_c1 = _build_as_req(cfg, client_id, seq_no)
            seq_no += 1
            _trace(trace_fn, f"[AS] 发送请求 → {as_node.ip}:{as_node.port}")
            resp = _send_recv(as_node, pkt)
            _trace(trace_fn, f"[AS] 收到响应 {len(resp)} B")

            # 检查是否是错误响应
            resp_hdr = PacketHeader.unpack(resp)
            if resp_hdr.message_type == MSG_ERR_REP:
                ec = resp[40] if len(resp) > 40 else 0
                result.error_code = ec
                result.summary = "AS 认证失败"
                result.detail  = f"AS 返回错误码 0x{ec:02X}"
                return result

            kctgs, ticket_tgs, ts_2 = _parse_as_rep(resp, kc)
            _trace(trace_fn, f"[AS] 解密成功，Kctgs={kctgs.hex()}")

            # 存入缓存
            _tgt_cache = TgtCache(
                client_id=client_id,
                kctgs=kctgs,
                ticket_tgs=ticket_tgs,
                expire_ms=now_ms() + TGT_LIFETIME_MS,
            )
        except Exception as e:
            result.summary = "AS 阶段失败"
            result.detail  = str(e)
            return result

    # ---- Stage 2: TGS ----
    result.stage = STAGE_TGS
    SERVICE_ID = "V"
    use_svc_cache = (
        _svc_cache.client_id == client_id and
        _svc_cache.service_id == SERVICE_ID and
        _svc_cache.expire_ms > now_ms() and
        len(_svc_cache.ticket_v) > 0
    )
    if use_svc_cache:
        kcv        = _svc_cache.kcv
        ticket_v   = _svc_cache.ticket_v
        session_id = _svc_cache.session_id
        _trace(trace_fn, "[TGS] 使用服务票据缓存，跳过 TGS 阶段")
    else:
        tgs_node = cfg.get_node("TGS")
        if tgs_node is None:
            result.summary = "找不到 TGS 节点配置"
            return result
        try:
            pkt = _build_tgs_req(cfg, client_id, SERVICE_ID, kctgs, ticket_tgs, seq_no)
            seq_no += 1
            _trace(trace_fn, f"[TGS] 发送请求 → {tgs_node.ip}:{tgs_node.port}")
            resp = _send_recv(tgs_node, pkt)
            _trace(trace_fn, f"[TGS] 收到响应 {len(resp)} B")

            resp_hdr = PacketHeader.unpack(resp)
            if resp_hdr.message_type == MSG_ERR_REP:
                ec = resp[40] if len(resp) > 40 else 0
                result.error_code = ec
                result.summary = "TGS 票据获取失败"
                result.detail  = f"TGS 返回错误码 0x{ec:02X}"
                return result

            kcv, session_id, ticket_v = _parse_tgs_rep(resp, kctgs)
            _trace(trace_fn, f"[TGS] 解密成功，Kcv={kcv.hex()}, Session={session_id:#010x}")

            _svc_cache = SvcTicketCache(
                client_id=client_id,
                service_id=SERVICE_ID,
                kcv=kcv,
                ticket_v=ticket_v,
                session_id=session_id,
                expire_ms=now_ms() + SVC_TICKET_LIFETIME_MS,
            )
        except Exception as e:
            result.summary = "TGS 阶段失败"
            result.detail  = str(e)
            return result

    # ---- Stage 3: V ----
    result.stage = STAGE_V
    v_node = cfg.get_node(SERVICE_ID)
    if v_node is None:
        result.summary = "找不到 V 节点配置"
        return result

    # 私钥路径
    skc_path = os.path.join(cfg.resolve_path(cfg.skc_dir), f"{client_id}.pem")

    try:
        pkt, _crypto = _build_v_req(cfg, client_id, SERVICE_ID,
                           kcv, session_id, ticket_v,
                           from_account, to_account, amount, purpose, pay_password,
                           skc_path, seq_no)
        _crypto["kcv"] = kcv
        _trace(trace_fn, f"[V] 发送转账请求 → {v_node.ip}:{v_node.port}")
        _trace(trace_fn, f"[V] 明文: {from_account} → {to_account}  金额: {amount}")
        _trace(trace_fn, f"[V] E_Kcv[Authenticator] = {base64.b64encode(_crypto['auth_cipher']).decode()}")
        _trace(trace_fn, f"[V] E_Kcv[TransferData]  = {base64.b64encode(_crypto['biz_cipher']).decode()}")
        resp = _send_recv(v_node, pkt)
        _trace(trace_fn, f"[V] 收到响应 {len(resp)} B")
        try:
            _resp_fields = tlv_decode(resp[KR_HEADER_LENGTH:])
            _enc_res = tlv_find(_resp_fields, TLV_ENC_V_RESULT)
            if _enc_res:
                _trace(trace_fn, f"[V] E_Kcv[返回结果]     = {base64.b64encode(_enc_res).decode()}")
        except Exception:
            pass

        txn_result = _parse_v_rep(resp, kcv)
        if txn_result == 0:
            result.success  = True
            result.summary  = "转账成功"
            result.detail   = f"{from_account} → {to_account} 金额 {amount} 处理完成"
            result.crypto_detail = _crypto
            _trace(trace_fn, "[V] ✓ 转账成功")
        else:
            result.txn_result = txn_result
            msgs = {1: "余额不足", 2: "金额格式错误", 3: "账号不存在",
                4: "余额不足", 5: "数据库错误", 6: "账户与客户端不匹配",
                7: "转账密码错误"}
            result.summary = msgs.get(txn_result, f"转账失败(code={txn_result})")
            result.detail  = result.summary
            _trace(trace_fn, f"[V] ✗ 转账失败: {result.summary}")
    except Exception as e:
        result.summary = "V 阶段失败"
        result.detail  = str(e)
        _trace(trace_fn, f"[V] 异常: {e}")

    return result
