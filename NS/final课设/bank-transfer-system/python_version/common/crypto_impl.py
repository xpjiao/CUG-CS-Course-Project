"""
common/crypto_impl.py — DES-CBC 与 RSA PKCS#1 v1.5 自实现
================================================================
本文件实现与 crypto.py 等价的加密原语，但不依赖 pycryptodome 的算法逻辑：
  - DES-CBC：完整自实现
      · 置换表（IP / IP⁻¹ / E / P / PC-1 / PC-2）
      · 8 个 S 盒（6 位 → 4 位）
      · 密钥扩展（16 个 48 位子密钥）
      · Feistel 轮函数
      · CBC 链接模式 + PKCS#7 填充
  - RSA PKCS#1 v1.5：签名 / 验签数学运算自实现
      · 密钥 n / e / d 提取仍借助 pycryptodome
      · 模幂运算用 Python 内置 pow(m, exp, mod)
      · PKCS#1 v1.5 Type 1 填充格式完整自实现

注意：此文件仅供课设答辩展示，项目运行时请调用 crypto.py。
"""

from __future__ import annotations
import hashlib

# ================================================================
# 第一部分：DES-CBC 自实现
# 参考：NIST FIPS PUB 46-3
# ================================================================

# ---- 置换表（均为 1-indexed，表示"取输入第 n 位放到当前输出位"）----

# 初始置换 IP（64 位 → 64 位）
_IP = [
    58, 50, 42, 34, 26, 18, 10,  2,
    60, 52, 44, 36, 28, 20, 12,  4,
    62, 54, 46, 38, 30, 22, 14,  6,
    64, 56, 48, 40, 32, 24, 16,  8,
    57, 49, 41, 33, 25, 17,  9,  1,
    59, 51, 43, 35, 27, 19, 11,  3,
    61, 53, 45, 37, 29, 21, 13,  5,
    63, 55, 47, 39, 31, 23, 15,  7,
]

# 逆初始置换 IP⁻¹（IP 的逆变换）
_IP_INV = [
    40,  8, 48, 16, 56, 24, 64, 32,
    39,  7, 47, 15, 55, 23, 63, 31,
    38,  6, 46, 14, 54, 22, 62, 30,
    37,  5, 45, 13, 53, 21, 61, 29,
    36,  4, 44, 12, 52, 20, 60, 28,
    35,  3, 43, 11, 51, 19, 59, 27,
    34,  2, 42, 10, 50, 18, 58, 26,
    33,  1, 41,  9, 49, 17, 57, 25,
]

# E 扩展置换（32 位 → 48 位，用于 Feistel 轮函数）
_E = [
    32,  1,  2,  3,  4,  5,
     4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32,  1,
]

# P 置换（S 盒输出后使用，32 位 → 32 位）
_P = [
    16,  7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9,
    19, 13, 30,  6, 22, 11,  4, 25,
]

# PC-1：密钥置换压缩（64 位去奇偶校验位 → 56 位）
_PC1 = [
    57, 49, 41, 33, 25, 17,  9,
     1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27,
    19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
     7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29,
    21, 13,  5, 28, 20, 12,  4,
]

# PC-2：子密钥压缩置换（56 位 → 48 位）
_PC2 = [
    14, 17, 11, 24,  1,  5,
     3, 28, 15,  6, 21, 10,
    23, 19, 12,  4, 26,  8,
    16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

# 16 轮循环左移位数
_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# 8 个 S 盒（每个 4 行 × 16 列，6 位输入 → 4 位输出）
# 行由输入的 bit5 和 bit0 组成，列由 bit4..bit1 组成
_S = [
    # S1
    [[14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7],
     [ 0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8],
     [ 4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0],
     [15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13]],
    # S2
    [[15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10],
     [ 3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5],
     [ 0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15],
     [13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9]],
    # S3
    [[10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8],
     [13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1],
     [13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7],
     [ 1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12]],
    # S4
    [[ 7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15],
     [13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9],
     [10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4],
     [ 3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14]],
    # S5
    [[ 2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9],
     [14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6],
     [ 4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14],
     [11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3]],
    # S6
    [[12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11],
     [10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8],
     [ 9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6],
     [ 4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13]],
    # S7
    [[ 4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1],
     [13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6],
     [ 1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2],
     [ 6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12]],
    # S8
    [[13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7],
     [ 1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2],
     [ 7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8],
     [ 2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11]],
]


# ---- 内部工具函数 ----

def _permute(block: int, table: list, in_bits: int) -> int:
    """按置换表对整数 block 进行位重排。
    table 中每个值 p（1-indexed）表示：输出的第 i 位 = 输入的第 p 位。"""
    result = 0
    out_bits = len(table)
    for out_i, in_pos in enumerate(table):
        bit = (block >> (in_bits - in_pos)) & 1
        result |= bit << (out_bits - 1 - out_i)
    return result


def _left_rotate_28(val: int, n: int) -> int:
    """28 位循环左移 n 位"""
    return ((val << n) | (val >> (28 - n))) & 0xFFFFFFF


def _des_key_schedule(key: bytes) -> list:
    """密钥扩展：从 8 字节主密钥生成 16 个 48 位子密钥。
    步骤：
      1. PC-1 置换去掉 8 个奇偶校验位，得到 56 位
      2. 分成左半 C(28位) 和右半 D(28位)
      3. 每轮对 C、D 分别循环左移 SHIFTS[i] 位
      4. PC-2 压缩 C||D(56位) → 子密钥 K(48位)
    """
    key_int = int.from_bytes(key, 'big')
    kp = _permute(key_int, _PC1, 64)              # 应用 PC-1，得 56 位
    c = (kp >> 28) & 0xFFFFFFF                     # 高 28 位
    d = kp & 0xFFFFFFF                             # 低 28 位
    subkeys = []
    for shift in _SHIFTS:
        c = _left_rotate_28(c, shift)              # C 循环左移
        d = _left_rotate_28(d, shift)              # D 循环左移
        cd = (c << 28) | d                         # 合并为 56 位
        subkeys.append(_permute(cd, _PC2, 56))     # PC-2 压缩到 48 位
    return subkeys


def _des_f(r: int, subkey: int) -> int:
    """Feistel 轮函数 f(R, K)。
    步骤：
      1. E 扩展：32 位 R → 48 位
      2. 与 48 位子密钥 XOR
      3. 分成 8 组 6 位，各过一个 S 盒（6→4 位）
      4. P 置换：32 位 → 32 位
    """
    er = _permute(r, _E, 32)                       # E 扩展：32 → 48 位
    xored = er ^ subkey                            # 与子密钥 XOR
    sout = 0
    for i in range(8):                             # 逐 S 盒处理
        group = (xored >> (42 - 6 * i)) & 0x3F    # 取第 i 组 6 位
        row = ((group >> 4) & 2) | (group & 1)    # 行索引：bit5 || bit0
        col = (group >> 1) & 0xF                   # 列索引：bit4..bit1
        sout = (sout << 4) | _S[i][row][col]       # 拼接 4 位输出
    return _permute(sout, _P, 32)                  # P 置换


def _des_encrypt_block(block: bytes, subkeys: list) -> bytes:
    """DES 加密单个 8 字节数据块。
    步骤：IP → 16轮Feistel → 末轮交换(R||L) → IP⁻¹
    """
    m = int.from_bytes(block, 'big')
    ip = _permute(m, _IP, 64)                      # 初始置换 IP
    l = (ip >> 32) & 0xFFFFFFFF                    # 左半 32 位
    r = ip & 0xFFFFFFFF                            # 右半 32 位
    for k in subkeys:                              # 16 轮 Feistel
        l, r = r, l ^ _des_f(r, k)
    # Feistel 末轮后交换：R16 在高位，L16 在低位
    combined = (r << 32) | l
    result = _permute(combined, _IP_INV, 64)       # 逆初始置换 IP⁻¹
    return result.to_bytes(8, 'big')


def _des_decrypt_block(block: bytes, subkeys: list) -> bytes:
    """DES 解密单个 8 字节数据块。
    原理：解密与加密结构相同，只需将 16 个子密钥逆序使用。
    """
    return _des_encrypt_block(block, list(reversed(subkeys)))


def _pkcs7_pad(data: bytes, block_size: int = 8) -> bytes:
    """PKCS#7 填充：不足 block_size 的用填充字节数补齐"""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def _pkcs7_unpad(data: bytes) -> bytes:
    """去除 PKCS#7 填充"""
    pad_len = data[-1]
    if pad_len == 0 or pad_len > 8:
        raise ValueError("无效的 PKCS#7 填充值")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("PKCS#7 填充校验失败")
    return data[:-pad_len]


_DES_IV = b'\x00' * 8   # 与 crypto.py 完全一致：全零 IV


# ---- 对外接口 ----

def des_cbc_encrypt_impl(plaintext: bytes, key: bytes) -> bytes:
    """【自实现】DES-CBC 加密，PKCS#7 填充，全零 IV。
    CBC 加密公式：C[i] = DES_Encrypt(P[i] XOR C[i-1])，C[0] = IV
    """
    subkeys = _des_key_schedule(key)
    padded = _pkcs7_pad(plaintext)
    ciphertext, prev = b'', _DES_IV
    for i in range(0, len(padded), 8):
        xored = bytes(a ^ b for a, b in zip(padded[i:i + 8], prev))  # CBC XOR
        enc = _des_encrypt_block(xored, subkeys)
        ciphertext += enc
        prev = enc
    return ciphertext


def des_cbc_decrypt_impl(ciphertext: bytes, key: bytes) -> bytes:
    """【自实现】DES-CBC 解密，去除 PKCS#7 填充，全零 IV。
    CBC 解密公式：P[i] = DES_Decrypt(C[i]) XOR C[i-1]，C[-1] = IV
    """
    subkeys = _des_key_schedule(key)
    plaintext, prev = b'', _DES_IV
    for i in range(0, len(ciphertext), 8):
        block = ciphertext[i:i + 8]
        dec = _des_decrypt_block(block, subkeys)
        plaintext += bytes(a ^ b for a, b in zip(dec, prev))  # CBC XOR
        prev = block
    return _pkcs7_unpad(plaintext)


# ================================================================
# 第二部分：RSA PKCS#1 v1.5 签名 / 验签 自实现
# 密钥 n / e / d 大整数的提取仍借助 pycryptodome（ASN.1 解析）
# 签名核心：模幂运算和填充格式完全自实现
# ================================================================

# PKCS#1 v1.5 DigestInfo 前缀（SHA-256 算法标识符）
# 来源：RFC 3447 附录 B.1，固定字节串
_SHA256_DI_PREFIX = bytes([
    0x30, 0x31,                              # SEQUENCE { length=49
    0x30, 0x0d,                              # SEQUENCE { length=13
    0x06, 0x09,                              # OID length=9
    0x60, 0x86, 0x48, 0x01, 0x65,
    0x03, 0x04, 0x02, 0x01,                  # id-sha256 OID
    0x05, 0x00,                              # NULL }
    0x04, 0x20,                              # OCTET STRING length=32
])                                           # 后接 32 字节 SHA-256 摘要


def _pkcs1v15_encode(msg_hash: bytes, k: int) -> int:
    """PKCS#1 v1.5 Type 1 签名填充，返回填充后的整数 m。
    格式：EM = 0x00 || 0x01 || PS(全0xFF) || 0x00 || DigestInfo
    其中 PS 长度 = k - 3 - len(DigestInfo)，要求 PS >= 8 字节。
    """
    t = _SHA256_DI_PREFIX + msg_hash         # DigestInfo = 前缀 + 哈希，共 51 字节
    ps_len = k - len(t) - 3
    if ps_len < 8:
        raise ValueError(f"RSA 密钥太短（{k*8} 位），无法完成 PKCS#1 v1.5 填充")
    em = b'\x00\x01' + b'\xff' * ps_len + b'\x00' + t
    return int.from_bytes(em, 'big')


def _pkcs1v15_verify_decode(m_int: int, k: int, msg_hash: bytes) -> bool:
    """验证 PKCS#1 v1.5 填充并比对 SHA-256 摘要。
    检查：0x00 0x01 PS(全0xFF) 0x00 DigestInfo
    """
    em = m_int.to_bytes(k, 'big')
    if em[0] != 0x00 or em[1] != 0x01:
        return False
    # 逐字节扫描 PS（必须全为 0xFF），找到 0x00 分隔符
    sep = -1
    for i in range(2, len(em)):
        if em[i] == 0xFF:
            continue
        if em[i] == 0x00:
            sep = i
            break
        return False                         # PS 中出现非 0xFF 非 0x00 字节
    if sep < 0 or (sep - 2) < 8:            # PS 至少 8 字节
        return False
    return em[sep + 1:] == _SHA256_DI_PREFIX + msg_hash


def rsa_sign_impl(private_key_pem: bytes, message: bytes) -> bytes:
    """【自实现】RSA PKCS#1 v1.5 签名（SHA-256）。
    核心运算：s = m^d mod n（Python 内置 pow 支持大整数模幂，效率有保证）
    """
    from Crypto.PublicKey import RSA
    key = RSA.import_key(private_key_pem)
    n, d = int(key.n), int(key.d)
    k = (n.bit_length() + 7) // 8
    msg_hash = hashlib.sha256(message).digest()        # Step 1: SHA-256 哈希
    m = _pkcs1v15_encode(msg_hash, k)                  # Step 2: PKCS#1 v1.5 填充
    s = pow(m, d, n)                                   # Step 3: RSA 私钥运算 s = m^d mod n
    return s.to_bytes(k, 'big')


def rsa_verify_impl(public_key_pem: bytes, message: bytes, signature: bytes) -> bool:
    """【自实现】RSA PKCS#1 v1.5 验签（SHA-256）。
    核心运算：m = s^e mod n，然后验证填充格式与哈希值
    """
    from Crypto.PublicKey import RSA
    key = RSA.import_key(public_key_pem)
    n, e = int(key.n), int(key.e)
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(signature, 'big')
    if s >= n:
        return False
    m = pow(s, e, n)                                   # RSA 公钥运算：m = s^e mod n
    msg_hash = hashlib.sha256(message).digest()
    return _pkcs1v15_verify_decode(m, k, msg_hash)


# ================================================================
# 自测：验证自实现与 pycryptodome 结果二进制一致
# 运行方式：在 python_version 目录下执行
#   python -m common.crypto_impl
# ================================================================

if __name__ == '__main__':
    import os

    print("=" * 55)
    print("  DES-CBC 自实现 × pycryptodome 兼容性自测")
    print("=" * 55)

    test_key = bytes.fromhex("0123456789abcdef")
    test_plain = b"Kerberos Bank DES Test!"

    # --- 加解密轮回测试 ---
    enc = des_cbc_encrypt_impl(test_plain, test_key)
    dec = des_cbc_decrypt_impl(enc, test_key)
    print(f"明文:         {test_plain}")
    print(f"加密(hex):    {enc.hex()}")
    print(f"解密:         {dec}")
    assert dec == test_plain, "❌ DES 自实现加解密不一致！"
    print("✓ 自实现加解密轮回一致")

    # --- 与 pycryptodome 对比 ---
    try:
        from Crypto.Cipher import DES as _DES
        from Crypto.Util.Padding import pad as _pad
        cipher = _DES.new(test_key, _DES.MODE_CBC, b'\x00' * 8)
        enc_lib = cipher.encrypt(_pad(test_plain, 8))
        print(f"\n自实现密文:      {enc.hex()}")
        print(f"pycryptodome密文: {enc_lib.hex()}")
        assert enc == enc_lib, "❌ 与 pycryptodome 结果不一致！"
        print("✓ 与 pycryptodome 二进制完全一致")
    except ImportError:
        print("（pycryptodome 未安装，跳过兼容性对比）")

    print()
    print("=" * 55)
    print("  RSA PKCS#1 v1.5 自实现 × pycryptodome 兼容性自测")
    print("=" * 55)

    try:
        from Crypto.PublicKey import RSA as _RSA
        from Crypto.Signature import pkcs1_15 as _pkcs1_15
        from Crypto.Hash import SHA256 as _SHA256

        rsa_key = _RSA.generate(2048)
        priv_pem = rsa_key.export_key()
        pub_pem  = rsa_key.publickey().export_key()
        msg = b"Transfer 1000 CNY from Alice to Bob"

        # 自实现签名，pycryptodome 验证
        sig_impl = rsa_sign_impl(priv_pem, msg)
        h = _SHA256.new(msg)
        try:
            _pkcs1_15.new(rsa_key.publickey()).verify(h, sig_impl)
            print("✓ 自实现签名可被 pycryptodome 验证通过")
        except Exception as ex:
            print(f"❌ pycryptodome 验证失败：{ex}")

        # pycryptodome 签名，自实现验证
        sig_lib = _pkcs1_15.new(rsa_key).sign(_SHA256.new(msg))
        ok = rsa_verify_impl(pub_pem, msg, sig_lib)
        print(f"✓ pycryptodome 签名可被自实现验证：{ok}")

        assert ok, "❌ 自实现验签失败！"
        print("✓ RSA PKCS#1 v1.5 互操作测试全部通过")

    except ImportError:
        print("（pycryptodome 未安装，跳过 RSA 兼容性测试）")

    print()
    print("全部测试通过！")
