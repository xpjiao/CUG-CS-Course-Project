"""
common/protocol.py — 协议核心
对应 C++ common/protocol.h / protocol.cpp

PacketHeader 64 字节布局（大端序）：
  偏移  0: magic          H  (2B)  固定 0x4B52
  偏移  2: version        B  (1B)  固定 0x01
  偏移  3: header_length  B  (1B)  固定 64
  偏移  4: message_type   B  (1B)
  偏移  5: crypto_suite   B  (1B)
  偏移  6: flags          H  (2B)
  偏移  8: sequence_no    I  (4B)
  偏移 12: session_id     I  (4B)
  偏移 16: timestamp_ms   Q  (8B)
  偏移 24: nonce          Q  (8B)
  偏移 32: src_node_id    H  (2B)
  偏移 34: dst_node_id    H  (2B)
  偏移 36: total_length   I  (4B)
  偏移 40: reserved       8s (8B)
  偏移 48: integrity_tag  16s(16B)
  —— 共 64 字节 ——

TLV 编码格式：
  Type   1B
  Length 4B 大端序  (仅 Value 长度)
  Value  Length B
"""

from __future__ import annotations
import struct
import time
from dataclasses import dataclass, field
from typing import List, Tuple, Optional

from .crypto import hmac_sha256_truncated, INTEGRITY_TAG_LEN

# =========================================================
# 协议常量
# =========================================================
KR_MAGIC           = 0x4B52
KR_VERSION         = 0x01
KR_HEADER_LENGTH   = 64
KR_SESSION_ID_INIT = 0x00000000

DES_BLOCK_SIZE  = 8
DES_KEY_SIZE    = 8

# Message_Type
MSG_AS_REQ  = 0x01
MSG_AS_REP  = 0x02
MSG_TGS_REQ = 0x03
MSG_TGS_REP = 0x04
MSG_V_REQ   = 0x05
MSG_V_REP   = 0x06
MSG_BANK_API_REQ = 0x30
MSG_BANK_API_REP = 0x31
MSG_ERR_REP = 0x7F

# CryptoSuite
SUITE_RSA_DES_HMAC = 0x01

# Flags
FLAGS_AUTH_KERBEROS = 0x1000
FLAGS_AUTH_KRB_RSA  = 0x2000
FLAGS_NEED_ACK      = 0x0800
FLAGS_HAS_CERT      = 0x0400
FLAGS_REPLAY_STRICT = 0x0200

# ErrorCode
ERR_BAD_MAGIC              = 0x01
ERR_BAD_VERSION            = 0x02
ERR_BAD_LENGTH             = 0x03
ERR_HMAC_FAIL              = 0x04
ERR_TICKET_DECRYPT_FAIL    = 0x05
ERR_TICKET_EXPIRED         = 0x06
ERR_REPLAY_DETECTED        = 0x07
ERR_CERT_INVALID           = 0x08
ERR_SIGNATURE_INVALID      = 0x09
ERR_SERVICE_MISMATCH       = 0x0A
ERR_AUTH_MISMATCH          = 0x0B
ERR_SESSION_MISMATCH       = 0x0C
ERR_DUPLICATE_TXN_CONFLICT = 0x0D

# TLV Type
TLV_ID            = 0x01
TLV_TIMESTAMP     = 0x02
TLV_NONCE         = 0x03
TLV_TICKET_TGS    = 0x10
TLV_TICKET_V      = 0x11
TLV_AUTHENTICATOR = 0x12
TLV_ENC_BIZ_BLOCK = 0x13
TLV_ENC_V_RESULT  = 0x14
TLV_CLIENT_CERT_ID = 0x20
TLV_BANK_PAYLOAD  = 0x30

TLV_HEADER_SIZE = 5  # 1(type) + 4(length)

# =========================================================
# PacketHeader
# =========================================================
# struct format: big-endian
# 注意 reserved 8 字节用 8s，不计入命名字段
_HDR_FMT  = '!HBBBBHIIQQHHIxxxxxxxx16s'
assert struct.calcsize(_HDR_FMT) == 64, \
    f"PacketHeader 大小错误: {struct.calcsize(_HDR_FMT)}"


@dataclass
class PacketHeader:
    magic:          int   = KR_MAGIC
    version:        int   = KR_VERSION
    header_length:  int   = KR_HEADER_LENGTH
    message_type:   int   = 0
    crypto_suite:   int   = SUITE_RSA_DES_HMAC
    flags:          int   = 0
    sequence_no:    int   = 0
    session_id:     int   = KR_SESSION_ID_INIT
    timestamp_ms:   int   = 0
    nonce:          int   = 0
    src_node_id:    int   = 0
    dst_node_id:    int   = 0
    total_length:   int   = 0
    integrity_tag:  bytes = field(default_factory=lambda: b'\x00' * 16)

    def pack(self) -> bytes:
        return struct.pack(
            _HDR_FMT,
            self.magic, self.version, self.header_length,
            self.message_type, self.crypto_suite, self.flags,
            self.sequence_no, self.session_id,
            self.timestamp_ms, self.nonce,
            self.src_node_id, self.dst_node_id,
            self.total_length,
            self.integrity_tag,
        )

    @staticmethod
    def unpack(data: bytes) -> 'PacketHeader':
        if len(data) < KR_HEADER_LENGTH:
            raise ValueError("数据长度不足 64 字节")
        (magic, version, header_length, message_type, crypto_suite, flags,
         sequence_no, session_id, timestamp_ms, nonce,
         src_node_id, dst_node_id, total_length,
         integrity_tag) = struct.unpack_from(_HDR_FMT, data, 0)
        return PacketHeader(
            magic=magic, version=version, header_length=header_length,
            message_type=message_type, crypto_suite=crypto_suite, flags=flags,
            sequence_no=sequence_no, session_id=session_id,
            timestamp_ms=timestamp_ms, nonce=nonce,
            src_node_id=src_node_id, dst_node_id=dst_node_id,
            total_length=total_length, integrity_tag=integrity_tag,
        )

    def validate_magic(self) -> bool:
        return (self.magic == KR_MAGIC and
                self.version == KR_VERSION and
                self.header_length == KR_HEADER_LENGTH)


def now_ms() -> int:
    return int(time.time() * 1000)


def make_header(msg_type: int, flags: int, seq_no: int,
                session_id: int, nonce: int,
                src_id: int, dst_id: int,
                total_len: int, body: bytes, hmac_key: bytes) -> PacketHeader:
    """构建带 HMAC integrity_tag 的报文头"""
    hdr = PacketHeader(
        message_type=msg_type,
        flags=flags,
        sequence_no=seq_no,
        session_id=session_id,
        timestamp_ms=now_ms(),
        nonce=nonce,
        src_node_id=src_id,
        dst_node_id=dst_id,
        total_length=total_len,
        integrity_tag=b'\x00' * 16,
    )
    # 计算 HMAC：header(置零 tag) || body
    raw_hdr = hdr.pack()
    tag = hmac_sha256_truncated(hmac_key, raw_hdr + body, INTEGRITY_TAG_LEN)
    hdr.integrity_tag = tag
    return hdr


def verify_header_hmac(raw_packet: bytes, hmac_key: bytes) -> bool:
    """验证报文 HMAC integrity_tag"""
    if len(raw_packet) < KR_HEADER_LENGTH:
        return False
    # 将 integrity_tag 置零后重算
    zeroed = bytearray(raw_packet[:KR_HEADER_LENGTH])
    zeroed[48:64] = b'\x00' * 16
    body = raw_packet[KR_HEADER_LENGTH:]
    expected = hmac_sha256_truncated(hmac_key, bytes(zeroed) + body, INTEGRITY_TAG_LEN)
    return expected == raw_packet[48:64]


# =========================================================
# TLV 编码 / 解码
# =========================================================

def tlv_encode(type_: int, value: bytes) -> bytes:
    """编码单个 TLV 字段"""
    return struct.pack('!BI', type_, len(value)) + value


def tlv_encode_many(fields: List[Tuple[int, bytes]]) -> bytes:
    """编码多个 TLV 字段并拼接"""
    parts = [tlv_encode(t, v) for t, v in fields]
    return b''.join(parts)


def tlv_decode(data: bytes) -> List[Tuple[int, bytes]]:
    """解码字节流中所有 TLV 字段，返回 [(type, value), ...]"""
    result = []
    offset = 0
    while offset + TLV_HEADER_SIZE <= len(data):
        (t, l) = struct.unpack_from('!BI', data, offset)
        offset += TLV_HEADER_SIZE
        if offset + l > len(data):
            break
        result.append((t, data[offset:offset + l]))
        offset += l
    return result


def tlv_find(fields: List[Tuple[int, bytes]], type_: int) -> Optional[bytes]:
    """在解码结果中按 type 查找第一个匹配的 value"""
    for t, v in fields:
        if t == type_:
            return v
    return None


# =========================================================
# Ticket_tgs 结构体编码（83 字节明文）
#   kctgs(8) | id_c(16) | ad_c(32) | id_tgs(16) | ts_2(8) | lifetime_2(4)
# =========================================================
_TICKET_TGS_FMT = '!8s16s32s16sQI'
TICKET_TGS_SIZE = struct.calcsize(_TICKET_TGS_FMT)   # = 84


def pack_ticket_tgs(kctgs: bytes, id_c: str, ad_c: str,
                    id_tgs: str, ts_2: int, lifetime: int) -> bytes:
    return struct.pack(
        _TICKET_TGS_FMT,
        kctgs,
        id_c.encode().ljust(16, b'\x00')[:16],
        ad_c.encode().ljust(32, b'\x00')[:32],
        id_tgs.encode().ljust(16, b'\x00')[:16],
        ts_2, lifetime,
    )


def unpack_ticket_tgs(data: bytes) -> dict:
    (kctgs, id_c, ad_c, id_tgs, ts_2, lifetime) = struct.unpack(_TICKET_TGS_FMT, data)
    return {
        'kctgs': kctgs,
        'id_c': id_c.rstrip(b'\x00').decode(),
        'ad_c': ad_c.rstrip(b'\x00').decode(),
        'id_tgs': id_tgs.rstrip(b'\x00').decode(),
        'ts_2': ts_2,
        'lifetime': lifetime,
    }


# =========================================================
# Ticket_v 结构体编码
#   kcv(8) | session_id(4) | id_c(16) | ad_c(32) | id_v(16) | ts_4(8) | lifetime_4(4)
# =========================================================
_TICKET_V_FMT = '!8sI16s32s16sQI'
TICKET_V_SIZE = struct.calcsize(_TICKET_V_FMT)   # = 88


def pack_ticket_v(kcv: bytes, session_id: int, id_c: str, ad_c: str,
                  id_v: str, ts_4: int, lifetime: int) -> bytes:
    return struct.pack(
        _TICKET_V_FMT,
        kcv,
        session_id,
        id_c.encode().ljust(16, b'\x00')[:16],
        ad_c.encode().ljust(32, b'\x00')[:32],
        id_v.encode().ljust(16, b'\x00')[:16],
        ts_4, lifetime,
    )


def unpack_ticket_v(data: bytes) -> dict:
    (kcv, session_id, id_c, ad_c, id_v, ts_4, lifetime) = struct.unpack(_TICKET_V_FMT, data)
    return {
        'kcv': kcv,
        'session_id': session_id,
        'id_c': id_c.rstrip(b'\x00').decode(),
        'ad_c': ad_c.rstrip(b'\x00').decode(),
        'id_v': id_v.rstrip(b'\x00').decode(),
        'ts_4': ts_4,
        'lifetime': lifetime,
    }


# =========================================================
# TransferPlain 结构体
#   from_acc(32) | to_acc(32) | amount_str(32) | purpose(64) |
#   txn_id(32) | pay_password(16) | nonce_c5(8)
# =========================================================
_TRANSFER_PLAIN_FMT = '!32s32s32s64s32s16sQ'
TRANSFER_PLAIN_SIZE = struct.calcsize(_TRANSFER_PLAIN_FMT)   # = 216


def pack_transfer_plain(from_acc: str, to_acc: str, amount: str,
                        purpose: str, txn_id: str,
                        pay_password: str, nonce_c5: int) -> bytes:
    def enc(s: str, n: int) -> bytes:
        return s.encode().ljust(n, b'\x00')[:n]
    return struct.pack(
        _TRANSFER_PLAIN_FMT,
        enc(from_acc, 32), enc(to_acc, 32), enc(amount, 32),
        enc(purpose, 64), enc(txn_id, 32), enc(pay_password, 16), nonce_c5,
    )


def unpack_transfer_plain(data: bytes) -> dict:
    (from_acc, to_acc, amount, purpose, txn_id, pay_password, nonce_c5) = struct.unpack(
        _TRANSFER_PLAIN_FMT, data)
    return {
        'from_acc': from_acc.rstrip(b'\x00').decode(),
        'to_acc': to_acc.rstrip(b'\x00').decode(),
        'amount': amount.rstrip(b'\x00').decode(),
        'purpose': purpose.rstrip(b'\x00').decode(),
        'txn_id': txn_id.rstrip(b'\x00').decode(),
        'pay_password': pay_password.rstrip(b'\x00').decode(),
        'nonce_c5': nonce_c5,
    }


def build_error_rep(error_code: int, seq_no: int = 0) -> bytes:
    """构建错误响应包（不含 HMAC）"""
    hdr = PacketHeader(
        message_type=MSG_ERR_REP,
        flags=0,
        sequence_no=seq_no,
        total_length=KR_HEADER_LENGTH,
    )
    # 把 error_code 存入 reserved[0]（与 C++ 实现一致）
    raw = bytearray(hdr.pack())
    raw[40] = error_code & 0xFF
    return bytes(raw)
