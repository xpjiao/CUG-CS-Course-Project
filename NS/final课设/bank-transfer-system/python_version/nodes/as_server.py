"""
nodes/as_server.py — 认证服务器 (Authentication Server)
对应 C++ nodes/as_server.cpp

协议流程 Step 1-2：
  Step 1 (AS_REQ)：Client → AS
    Body TLV：
      TLV_ID(client_id) + TLV_ID(tgs_id) + TLV_NONCE(nonce_c1)
  Step 2 (AS_REP)：AS → Client
    Body TLV：
      TLV_TICKET_TGS( E_Kc[ Kctgs || ID_tgs || TS_2 || Lifetime || Nonce_C1 || E_Ktgs[Ticket_tgs] ] )
"""

from __future__ import annotations
import os
import socket
import struct
import threading
import time
import sys

# 将项目根目录加入 sys.path（从 python_version/ 启动时需要）
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from common.config import SysConfig, config_load
from common.crypto import (
    des_cbc_encrypt, gen_des_key, gen_nonce64, load_des_key_file, load_kc_from_json,
    INTEGRITY_TAG_LEN, hmac_sha256_truncated
)
from common.protocol import (
    PacketHeader, KR_HEADER_LENGTH, KR_SESSION_ID_INIT,
    MSG_AS_REQ, MSG_AS_REP,
    FLAGS_AUTH_KERBEROS, SUITE_RSA_DES_HMAC,
    TLV_ID, TLV_NONCE, TLV_TICKET_TGS,
    tlv_decode, tlv_find, tlv_encode, tlv_encode_many,
    pack_ticket_tgs, now_ms,
    build_error_rep,
    ERR_BAD_MAGIC, ERR_BAD_LENGTH, ERR_HMAC_FAIL,
)

NODE_ID_AS  = "AS"
NODE_ID_TGS = "TGS"


def _format_ad_c(cfg: SysConfig, client_id: str) -> str:
    node = cfg.get_node(client_id)
    if node is None:
        return "127.0.0.1:0"
    return f"{node.ip}:{node.port}"


def _handle_as_req(cfg: SysConfig, request: bytes, kc_map_path: str) -> bytes:
    """处理一个 AS_REQ，返回 AS_REP 或错误响应字节"""
    if len(request) < KR_HEADER_LENGTH:
        return build_error_rep(ERR_BAD_LENGTH)

    hdr = PacketHeader.unpack(request)
    if not hdr.validate_magic():
        return build_error_rep(ERR_BAD_MAGIC)
    if hdr.message_type != MSG_AS_REQ:
        return build_error_rep(ERR_BAD_MAGIC)

    body = request[KR_HEADER_LENGTH:]
    fields = tlv_decode(body)

    client_id_bytes = tlv_find(fields, TLV_ID)
    nonce_bytes     = tlv_find(fields, TLV_NONCE)
    if client_id_bytes is None or nonce_bytes is None:
        return build_error_rep(ERR_BAD_LENGTH)

    # 解析 TLV_ID 字段：前 16B = client_id，后 16B = tgs_id
    client_id = client_id_bytes[:16].rstrip(b'\x00').decode()
    nonce_c1  = struct.unpack('!Q', nonce_bytes[:8])[0]

    # 加载 Kc（客户端长期密钥）
    try:
        kc = load_kc_from_json(kc_map_path, client_id)
    except (KeyError, FileNotFoundError):
        return build_error_rep(ERR_HMAC_FAIL)

    # 加载 Ktgs
    try:
        ktgs = load_des_key_file(cfg.resolve_path(cfg.ktgs_key))
    except (FileNotFoundError, ValueError):
        return build_error_rep(ERR_HMAC_FAIL)

    # 生成 Kctgs 和 TS_2
    kctgs = gen_des_key()
    ts_2  = now_ms()
    ad_c  = _format_ad_c(cfg, client_id)

    # 构建 Ticket_tgs 明文并用 Ktgs 加密
    ticket_plain = pack_ticket_tgs(
        kctgs=kctgs,
        id_c=client_id,
        ad_c=ad_c,
        id_tgs=NODE_ID_TGS,
        ts_2=ts_2,
        lifetime=cfg.ticket_lifetime,
    )
    ticket_cipher = des_cbc_encrypt(ticket_plain, ktgs)

    # 构建 AS_REP 明文块：Kctgs||ID_tgs(16B)||TS_2(8B)||Lifetime(4B)||Nonce_c1(8B)||len(ticket)(4B)||ticket
    enc_plain = (
        kctgs
        + NODE_ID_TGS.encode().ljust(16, b'\x00')[:16]
        + struct.pack('!Q', ts_2)
        + struct.pack('!I', cfg.ticket_lifetime)
        + struct.pack('!Q', nonce_c1)
        + struct.pack('!I', len(ticket_cipher))
        + ticket_cipher
    )
    enc_cipher = des_cbc_encrypt(enc_plain, kc)

    body_out = tlv_encode(TLV_TICKET_TGS, enc_cipher)
    total_len = KR_HEADER_LENGTH + len(body_out)

    # 构建报头并计算 HMAC
    rep_hdr = PacketHeader(
        message_type=MSG_AS_REP,
        crypto_suite=cfg.default_suite,
        flags=FLAGS_AUTH_KERBEROS,
        sequence_no=hdr.sequence_no,
        session_id=KR_SESSION_ID_INIT,
        timestamp_ms=ts_2,
        nonce=gen_nonce64(),
        src_node_id=cfg.node_wire_id(NODE_ID_AS),
        dst_node_id=cfg.node_wire_id(client_id),
        total_length=total_len,
        integrity_tag=b'\x00' * 16,
    )
    raw_hdr = rep_hdr.pack()
    tag = hmac_sha256_truncated(kc, raw_hdr + body_out, INTEGRITY_TAG_LEN)
    rep_hdr.integrity_tag = tag

    return rep_hdr.pack() + body_out


def _client_thread(conn: socket.socket, addr, cfg: SysConfig, kc_map_path: str):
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
            response = _handle_as_req(cfg, data, kc_map_path)
            conn.sendall(response)
    except Exception as e:
        print(f"[AS] 客户端 {addr} 异常: {e}")
    finally:
        conn.close()


def run_as_server(config_path: str = "system.cfg"):
    cfg = config_load(config_path)
    node = cfg.get_node(NODE_ID_AS)
    if node is None:
        raise RuntimeError("配置文件中找不到 AS 节点")

    kc_map_path = cfg.resolve_path(cfg.kc_map)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", node.port))
    server.listen(16)
    print(f"[AS] 监听 0.0.0.0:{node.port}  (客户端使用 {node.ip}:{node.port} 连接)")

    while True:
        conn, addr = server.accept()
        t = threading.Thread(target=_client_thread,
                             args=(conn, addr, cfg, kc_map_path),
                             daemon=True)
        t.start()


if __name__ == "__main__":
    cfg_path = sys.argv[1] if len(sys.argv) > 1 else "system.cfg"
    run_as_server(cfg_path)
