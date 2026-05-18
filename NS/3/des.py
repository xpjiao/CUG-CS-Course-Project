"""
DES (Data Encryption Standard) 完整实现
包含加密/解密函数的时间戳记录
"""

import time

# ============================================================
# 一、所有置换表定义
# ============================================================

# 初始置换 IP
IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17,  9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

# 逆初始置换 IP⁻¹
IP_INV = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41,  9, 49, 17, 57, 25,
]

# PC-1：从64位密钥中选出56位（去掉奇偶校验位）
PC1 = [
    57, 49, 41, 33, 25, 17,  9,
     1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27,
    19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
     7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29,
    21, 13,  5, 28, 20, 12,  4,
]

# PC-2：从56位中选出48位子密钥
PC2 = [
    14, 17, 11, 24,  1,  5,
     3, 28, 15,  6, 21, 10,
    23, 19, 12,  4, 26,  8,
    16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

# E 扩展置换：32位 → 48位
E = [
    32,  1,  2,  3,  4,  5,
     4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32,  1,
]

# P 置换：32位重排（F函数最后一步）
P = [
    16,  7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9,
    19, 13, 30,  6, 22, 11,  4, 25,
]

# 8个S盒，每个: 4行×16列，输入6位，输出4位
S_BOXES = [
    # S1
    [
        [14, 4, 13, 1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7],
        [ 0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8],
        [ 4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0],
        [15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13],
    ],
    # S2
    [
        [15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10],
        [ 3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5],
        [ 0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15],
        [13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9],
    ],
    # S3
    [
        [10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8],
        [13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1],
        [13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7],
        [ 1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12],
    ],
    # S4
    [
        [ 7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15],
        [13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9],
        [10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4],
        [ 3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14],
    ],
    # S5
    [
        [ 2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9],
        [14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6],
        [ 4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14],
        [11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3],
    ],
    # S6
    [
        [12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11],
        [10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8],
        [ 9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6],
        [ 4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13],
    ],
    # S7
    [
        [ 4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1],
        [13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6],
        [ 1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2],
        [ 6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12],
    ],
    # S8
    [
        [13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7],
        [ 1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2],
        [ 7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8],
        [ 2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11],
    ],
]

# 每轮左移位数
SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# ============================================================
# 二、辅助函数
# ============================================================

def permute(block: list, table: list) -> list:
    """按置换表对比特列表重排（表中值从1开始计数）"""
    return [block[i - 1] for i in table]

def xor(a: list, b: list) -> list:
    """逐位异或"""
    return [x ^ y for x, y in zip(a, b)]

def int_to_bits(n: int, length: int) -> list:
    """整数转固定长度比特列表（高位在前）"""
    return [(n >> (length - 1 - i)) & 1 for i in range(length)]

def bits_to_int(bits: list) -> int:
    """比特列表转整数"""
    result = 0
    for b in bits:
        result = (result << 1) | b
    return result

def bytes_to_bits(data: bytes) -> list:
    """字节串转比特列表"""
    bits = []
    for byte in data:
        bits.extend(int_to_bits(byte, 8))
    return bits

def bits_to_bytes(bits: list) -> bytes:
    """比特列表转字节串（长度须为8的倍数）"""
    result = []
    for i in range(0, len(bits), 8):
        result.append(bits_to_int(bits[i:i+8]))
    return bytes(result)

# ============================================================
# 三、密钥调度：生成16个48位子密钥
# ============================================================

def generate_subkeys(key_64bit: list) -> list:
    """
    输入：64位密钥比特列表
    输出：16个48位子密钥（比特列表）
    """
    # PC-1 置换：64 → 56位
    key_56 = permute(key_64bit, PC1)

    C = key_56[:28]
    D = key_56[28:]

    subkeys = []
    for i in range(16):
        shift = SHIFT_SCHEDULE[i]
        # 循环左移
        C = C[shift:] + C[:shift]
        D = D[shift:] + D[:shift]
        # PC-2 置换：56 → 48位
        CD = C + D
        Ki = permute(CD, PC2)
        subkeys.append(Ki)

    return subkeys

# ============================================================
# 四、F 函数（轮函数）
# ============================================================

def f_function(R: list, K: list) -> list:
    """
    R: 32位比特列表
    K: 48位子密钥
    返回: 32位比特列表
    """
    # 1. E 扩展置换：32 → 48位
    R_expanded = permute(R, E)

    # 2. 与子密钥异或
    xored = xor(R_expanded, K)

    # 3. S 盒替换：8组各6位 → 各4位 → 合并32位
    s_output = []
    for i in range(8):
        block_6 = xored[i*6 : i*6+6]
        # 行：首尾两位
        row = bits_to_int([block_6[0], block_6[5]])
        # 列：中间四位
        col = bits_to_int(block_6[1:5])
        val = S_BOXES[i][row][col]
        s_output.extend(int_to_bits(val, 4))

    # 4. P 置换：32 → 32位重排
    return permute(s_output, P)

# ============================================================
# 五、DES 单块加密/解密核心
# ============================================================

def des_block(plaintext_64: list, subkeys: list) -> list:
    """
    Feistel 结构核心（加密/解密共用，解密时subkeys逆序传入）
    plaintext_64: 64位比特列表
    subkeys: 16个48位子密钥列表
    返回: 64位密文比特列表
    """
    # 初始置换 IP
    block = permute(plaintext_64, IP)

    L = block[:32]
    R = block[32:]

    # 16轮 Feistel
    for i in range(16):
        new_R = xor(L, f_function(R, subkeys[i]))
        L = R
        R = new_R

    # 注意：最后一轮后交换 L/R，合并为 R||L
    combined = R + L

    # 逆初始置换 IP⁻¹
    return permute(combined, IP_INV)

# ============================================================
# 六、加密函数（含时间戳）
# ============================================================

def encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    DES 加密（ECB 模式，支持多块，PKCS#5 填充）
    plaintext: 明文字节串
    key      : 8字节（64位）密钥
    返回     : 密文字节串
    """
    # ── 时间戳：加密开始 ──
    t_start = time.perf_counter()
    print(f"[加密] 开始时间戳: {t_start:.6f} s")

    # 生成子密钥
    key_bits = bytes_to_bits(key)
    subkeys  = generate_subkeys(key_bits)

    # PKCS#5 填充（将明文补齐为8字节的倍数）
    pad_len = 8 - (len(plaintext) % 8)
    plaintext_padded = plaintext + bytes([pad_len] * pad_len)

    ciphertext = b""
    for i in range(0, len(plaintext_padded), 8):
        block_bits  = bytes_to_bits(plaintext_padded[i:i+8])
        cipher_bits = des_block(block_bits, subkeys)
        ciphertext += bits_to_bytes(cipher_bits)

    # ── 时间戳：加密结束 ──
    t_end = time.perf_counter()
    elapsed = t_end - t_start
    print(f"[加密] 结束时间戳: {t_end:.6f} s")
    print(f"[加密] 总耗时    : {elapsed*1000:.4f} ms\n")

    return ciphertext

# ============================================================
# 七、解密函数（含时间戳）
# ============================================================

def decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """
    DES 解密（ECB 模式，自动去除 PKCS#5 填充）
    ciphertext: 密文字节串
    key       : 8字节（64位）密钥
    返回      : 明文字节串
    """
    # ── 时间戳：解密开始 ──
    t_start = time.perf_counter()
    print(f"[解密] 开始时间戳: {t_start:.6f} s")

    # 生成子密钥（解密时逆序）
    key_bits = bytes_to_bits(key)
    subkeys  = generate_subkeys(key_bits)
    subkeys_rev = list(reversed(subkeys))

    plaintext = b""
    for i in range(0, len(ciphertext), 8):
        block_bits  = bytes_to_bits(ciphertext[i:i+8])
        plain_bits  = des_block(block_bits, subkeys_rev)
        plaintext  += bits_to_bytes(plain_bits)

    # 去除 PKCS#5 填充
    pad_len   = plaintext[-1]
    plaintext = plaintext[:-pad_len]

    # ── 时间戳：解密结束 ──
    t_end = time.perf_counter()
    elapsed = t_end - t_start
    print(f"[解密] 结束时间戳: {t_end:.6f} s")
    print(f"[解密] 总耗时    : {elapsed*1000:.4f} ms\n")

    return plaintext

# ============================================================
# 八、测试主程序
# ============================================================

def run_tests():
    print("=" * 60)
    print("         DES 算法实现测试")
    print("=" * 60)

    # ---------- 测试1：标准已知答案验证 ----------
    print("\n【测试 1】标准向量验证")
    print("-" * 40)
    # NIST 标准测试向量
    # 明文（十六进制）: 0123456789ABCDEF
    # 密钥（十六进制）: 133457799BBCDFF1
    # 期望密文        : 85E813540F0AB405
    pt_hex  = "0123456789ABCDEF"
    key_hex = "133457799BBCDFF1"
    ct_expected_hex = "85E813540F0AB405"

    pt_bytes  = bytes.fromhex(pt_hex)
    key_bytes = bytes.fromhex(key_hex)

    print(f"  明文  (hex): {pt_hex}")
    print(f"  密钥  (hex): {key_hex}")
    print(f"  期望密文    : {ct_expected_hex}\n")

    ct = encrypt(pt_bytes, key_bytes)
    ct_hex = ct.hex().upper()
    # 去掉填充后只取第一块
    print(f"  实际密文  (hex): {ct_hex[:16]}")
    print(f"  验证结果      : {'✓ 通过' if ct_hex[:16] == ct_expected_hex else '✗ 失败'}")

    print()
    recovered = decrypt(ct, key_bytes)
    print(f"  解密还原(hex): {recovered.hex().upper()}")
    print(f"  还原验证     : {'✓ 通过' if recovered == pt_bytes else '✗ 失败'}")

    # ---------- 测试2：任意字符串加解密 ----------
    print("\n【测试 2】任意字符串加解密")
    print("-" * 40)
    message = "Hello, DES!"
    key     = b"SecureKY"   # 8字节密钥

    print(f"  原始明文 : {message}")
    print(f"  密钥     : {key.decode()}\n")

    ct2 = encrypt(message.encode(), key)
    print(f"  密文 (hex): {ct2.hex().upper()}")
    print()

    pt2 = decrypt(ct2, key)
    print(f"  解密结果 : {pt2.decode()}")
    print(f"  还原验证 : {'✓ 通过' if pt2.decode() == message else '✗ 失败'}")

    # ---------- 测试3：长文本性能测试 ----------
    print("\n【测试 3】较长文本加解密")
    print("-" * 40)
    long_msg = ("The DES algorithm was developed by IBM and adopted as a "
                "federal standard in 1977. It uses a 56-bit key to encrypt "
                "64-bit blocks of data through 16 rounds of Feistel operations.")
    key3 = b"DESkey01"

    print(f"  明文长度 : {len(long_msg)} 字节  ({len(long_msg)//8 + 1} 个8字节块)\n")

    ct3 = encrypt(long_msg.encode(), key3)
    print(f"  密文 (hex): {ct3.hex().upper()}\n")

    pt3 = decrypt(ct3, key3)
    print(f"  解密还原 : {pt3.decode()}")
    print(f"  还原验证 : {'✓ 通过' if pt3.decode() == long_msg else '✗ 失败'}")

    print("\n" + "=" * 60)
    print("             所有测试完成")
    print("=" * 60)

if __name__ == "__main__":
    run_tests()
