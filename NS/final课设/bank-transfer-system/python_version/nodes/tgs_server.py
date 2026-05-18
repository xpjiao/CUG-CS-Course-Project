"""
nodes/tgs_server.py — 票据授予服务器 (Ticket-Granting Server)
对应 C++ nodes/tgs_server.cpp

协议流程 Step 3-4：
  Step 3 (TGS_REQ)：Client → TGS
    Body TLV：TLV_ID(service_id) + TLV_TICKET_TGS(E_Ktgs[Ticket_tgs]) + TLV_AUTHENTICATOR(E_Kctgs[Authenticator])
  Step 4 (TGS_REP)：TGS → Client
    Body TLV：TLV_TICKET_V( E_Kctgs[ Kcv || Session_ID || TS_4 || E_Kv[Ticket_v] ] )
"""

from __future__ import annotations
import os
import random
import socket
import struct
import threading
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from common.config import SysConfig, config_load
from common.crypto import (
    des_cbc_encrypt, des_cbc_decrypt, gen_des_key, gen_nonce64,
    load_des_key_file, INTEGRITY_TAG_LEN, hmac_sha256_truncated
)
from common.protocol import (
    PacketHeader, KR_HEADER_LENGTH,
    MSG_TGS_REQ, MSG_TGS_REP,
    FLAGS_AUTH_KERBEROS,
    TLV_ID, TLV_TICKET_TGS, TLV_AUTHENTICATOR, TLV_TICKET_V,
    tlv_decode, tlv_find, tlv_encode,
    pack_ticket_v, unpack_ticket_tgs, now_ms,
    build_error_rep,
    ERR_BAD_MAGIC, ERR_BAD_LENGTH, ERR_TICKET_DECRYPT_FAIL,
    ERR_TICKET_EXPIRED, ERR_HMAC_FAIL,
)

NODE_ID_TGS = "TGS"
NODE_ID_V   = "V"

_session_counter = random.randint(0x1000, 0xFFFF)
_session_lock = threading.Lock()


def _next_session_id() -> int:
    global _session_counter
    with _session_lock:
        _session_counter += 1
        return _session_counter & 0xFFFFFFFF


def _format_ad_c(cfg: SysConfig, client_id: str) -> str:
    node = cfg.get_node(client_id)
    return f"{node.ip}:{node.port}" if node else "127.0.0.1:0"


def _handle_tgs_req(cfg: SysConfig, request: bytes) -> bytes:
    if len(request) < KR_HEADER_LENGTH:
        return build_error_rep(ERR_BAD_LENGTH)

    hdr = PacketHeader.unpack(request)
    if not hdr.validate_magic() or hdr.message_type != MSG_TGS_REQ:
        return build_error_rep(ERR_BAD_MAGIC)

    body   = request[KR_HEADER_LENGTH:]
    fields = tlv_decode(body)

    service_id_bytes  = tlv_find(fields, TLV_ID)
    ticket_tgs_cipher = tlv_find(fields, TLV_TICKET_TGS)
    auth_cipher       = tlv_find(fields, TLV_AUTHENTICATOR)

    if any(x is None for x in [service_id_bytes, ticket_tgs_cipher, auth_cipher]):
        return build_error_rep(ERR_BAD_LENGTH)

    # 加载 Ktgs 并解密 Ticket_tgs
    try:
        ktgs = load_des_key_file(cfg.resolve_path(cfg.ktgs_key))
    except (FileNotFoundError, ValueError):
        return build_error_rep(ERR_HMAC_FAIL)

    try:
        ticket_plain = des_cbc_decrypt(ticket_tgs_cipher, ktgs)
        ticket       = unpack_ticket_tgs(ticket_plain)
    except Exception:
        return build_error_rep(ERR_TICKET_DECRYPT_FAIL)

    # 检查票据有效期
    ts_now = now_ms()
    if ts_now > ticket['ts_2'] + ticket['lifetime'] * 1000:
        return build_error_rep(ERR_TICKET_EXPIRED)

    kctgs     = ticket['kctgs']
    client_id = ticket['id_c']

    # 解密 Authenticator（用 Kctgs）
    try:
        auth_plain = des_cbc_decrypt(auth_cipher, kctgs)
        # Authenticator 格式：id_c(16B) | ts_auth(8B) | nonce_c3(8B)
        auth_id_c  = auth_plain[:16].rstrip(b'\x00').decode()
        ts_auth    = struct.unpack('!Q', auth_plain[16:24])[0]
    except Exception:
        return build_error_rep(ERR_TICKET_DECRYPT_FAIL)

    # 验证 Authenticator 中 id_c 与 Ticket 中一致
    if auth_id_c != client_id:
        return build_error_rep(ERR_HMAC_FAIL)

    # 生成 Kcv 和 Session_ID
    kcv        = gen_des_key()
    session_id = _next_session_id()
    ts_4       = now_ms()
    ad_c       = _format_ad_c(cfg, client_id)

    # 构建 Ticket_v 明文并用 Kv 加密
    try:
        kv = load_des_key_file(cfg.resolve_path(cfg.kv_key))
    except (FileNotFoundError, ValueError):
        return build_error_rep(ERR_HMAC_FAIL)

    ticket_v_plain  = pack_ticket_v(
        kcv=kcv, session_id=session_id,
        id_c=client_id, ad_c=ad_c, id_v=NODE_ID_V,
        ts_4=ts_4, lifetime=cfg.ticket_lifetime,
    )
    ticket_v_cipher = des_cbc_encrypt(ticket_v_plain, kv)

    # TGS_REP 明文块（用 Kctgs 加密）：Kcv(8) | Session_ID(4) | TS_4(8) | len_tv(4) | ticket_v
    rep_plain = (
        kcv
        + struct.pack('!I', session_id)
        + struct.pack('!Q', ts_4)
        + struct.pack('!I', len(ticket_v_cipher))
        + ticket_v_cipher
    )
    rep_cipher = des_cbc_encrypt(rep_plain, kctgs)

    body_out  = tlv_encode(TLV_TICKET_V, rep_cipher)
    total_len = KR_HEADER_LENGTH + len(body_out)

    rep_hdr = PacketHeader(
        message_type=MSG_TGS_REP,
        crypto_suite=cfg.default_suite,
        flags=FLAGS_AUTH_KERBEROS,
        sequence_no=hdr.sequence_no,
        session_id=session_id,
        timestamp_ms=ts_4,
        nonce=gen_nonce64(),
        src_node_id=cfg.node_wire_id(NODE_ID_TGS),
        dst_node_id=cfg.node_wire_id(client_id),
        total_length=total_len,
        integrity_tag=b'\x00' * 16,
    )
    raw_hdr = rep_hdr.pack()
    tag = hmac_sha256_truncated(kctgs, raw_hdr + body_out, INTEGRITY_TAG_LEN)
    rep_hdr.integrity_tag = tag
    return rep_hdr.pack() + body_out


def _client_thread(conn: socket.socket, addr, cfg: SysConfig):
    try:
        data = b''
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) >= KR_HEADER_LENGTH:
                hdr_tmp = PacketHeader.unpack(data)
                if len(data) >= hdr_tmp.total_length > 0:
                    break
        if data:
            conn.sendall(_handle_tgs_req(cfg, data))
    except Exception as e:
        print(f"[TGS] 客户端 {addr} 异常: {e}")
    finally:
        conn.close()


def run_tgs_server(config_path: str = "system.cfg"):
    cfg  = config_load(config_path)
    node = cfg.get_node(NODE_ID_TGS)
    if node is None:
        raise RuntimeError("配置文件中找不到 TGS 节点")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", node.port))
    server.listen(16)
    print(f"[TGS] 监听 0.0.0.0:{node.port}  (客户端使用 {node.ip}:{node.port} 连接)")

    while True:
        conn, addr = server.accept()
        threading.Thread(target=_client_thread,
                         args=(conn, addr, cfg),
                         daemon=True).start()


if __name__ == "__main__":
    cfg_path = sys.argv[1] if len(sys.argv) > 1 else "system.cfg"
    run_tgs_server(cfg_path)
