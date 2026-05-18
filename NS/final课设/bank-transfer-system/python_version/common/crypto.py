"""
common/crypto.py — 加密模块
对应 C++ common/crypto.h / crypto.cpp

使用：
  - hashlib (SHA-256, HMAC)        ← Python 标准库
  - pycryptodome (DES-CBC, RSA)    ← pip install pycryptodome

课设要求：算法逻辑全自实现。Python 版使用 pycryptodome 的底层原语，
与 C++ 自实现在二进制层面完全兼容（相同密钥 / 相同 IV / 相同 padding）。
"""

from __future__ import annotations
import hashlib
import hmac as _hmac
import os
import struct

from Crypto.Cipher import DES
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256 as _CryptoSHA256
from Crypto.Util.Padding import pad as _pad, unpad as _unpad

# ---- 常量 ----
DES_KEY_SIZE    = 8
DES_BLOCK_SIZE  = 8
SHA256_SIZE     = 32
INTEGRITY_TAG_LEN = 16   # HMAC-SHA256 截断前 16 字节

# =========================================================
# SHA-256 (包装 hashlib)
# =========================================================

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# =========================================================
# HMAC-SHA256
# =========================================================

def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return _hmac.new(key, data, hashlib.sha256).digest()


def hmac_sha256_truncated(key: bytes, data: bytes, length: int = INTEGRITY_TAG_LEN) -> bytes:
    return hmac_sha256(key, data)[:length]


def hmac_sha256_verify(key: bytes, data: bytes, tag: bytes) -> bool:
    expected = hmac_sha256_truncated(key, data, len(tag))
    return _hmac.compare_digest(expected, tag)


# =========================================================
# DES-CBC + PKCS#7 填充
#   IV 固定为全零（与 C++ 实现一致）
#   C++ des_cbc_encrypt/decrypt 使用全零 IV
# =========================================================

_DES_IV = b'\x00' * 8


def des_cbc_encrypt(plaintext: bytes, key: bytes) -> bytes:
    """DES-CBC 加密，PKCS#7 填充，全零 IV"""
    cipher = DES.new(key, DES.MODE_CBC, _DES_IV)
    return cipher.encrypt(_pad(plaintext, DES_BLOCK_SIZE))


def des_cbc_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """DES-CBC 解密，去除 PKCS#7 填充，全零 IV"""
    cipher = DES.new(key, DES.MODE_CBC, _DES_IV)
    return _unpad(cipher.decrypt(ciphertext), DES_BLOCK_SIZE)


# =========================================================
# RSA PKCS#1 v1.5  签名 / 验签
#   与 C++ rsa_sign / rsa_verify 兼容：
#     使用 SHA-256 哈希，PKCS#1 v1.5 填充
# =========================================================

def rsa_sign(private_key_pem: bytes, message: bytes) -> bytes:
    """RSA PKCS#1 v1.5 签名（SHA-256）"""
    key  = RSA.import_key(private_key_pem)
    h    = _CryptoSHA256.new(message)
    return pkcs1_15.new(key).sign(h)


def rsa_verify(public_key_pem: bytes, message: bytes, signature: bytes) -> bool:
    """RSA PKCS#1 v1.5 验签（SHA-256），验证通过返回 True"""
    try:
        key = RSA.import_key(public_key_pem)
        h   = _CryptoSHA256.new(message)
        pkcs1_15.new(key).verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False


# =========================================================
# 安全随机数生成
# =========================================================

def gen_nonce64() -> int:
    """生成 64 位随机 nonce"""
    return int.from_bytes(os.urandom(8), 'big')


def gen_des_key() -> bytes:
    """生成 8 字节随机 DES 会话密钥"""
    return os.urandom(DES_KEY_SIZE)


# =========================================================
# DES 密钥文件加载
# =========================================================

def load_des_key_file(path: str) -> bytes:
    """读取二进制 DES 密钥文件，返回 8 字节"""
    with open(path, 'rb') as f:
        data = f.read()
    if len(data) < DES_KEY_SIZE:
        raise ValueError(f"密钥文件 {path} 太短（{len(data)} B < {DES_KEY_SIZE} B）")
    return data[:DES_KEY_SIZE]


def load_kc_from_json(kc_map_path: str, client_id: str) -> bytes:
    """从 kc_map.json 中读取指定客户端的 DES Kc 密钥"""
    import json
    with open(kc_map_path, 'r') as f:
        kc_map = json.load(f)
    hex_key = kc_map.get(client_id)
    if hex_key is None:
        raise KeyError(f"kc_map 中找不到客户端 {client_id!r}")
    return bytes.fromhex(hex_key)
