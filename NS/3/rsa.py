"""
RSA (Rivest-Shamir-Adleman) 完整实现
含时间戳记录，并与 DES 算法进行性能对比

算法流程:
  密钥生成: 选大素数 p,q -> n=p*q, φ(n)=(p-1)(q-1)
            选 e 与 φ(n) 互素 -> d = e^(-1) mod φ(n)
  加  密:   C = M^e mod n  （用公钥）
  解  密:   M = C^d mod n  （用私钥）
  签  名:   σ = Hash(M)^d mod n  （用私钥）
  验  签:   σ^e mod n == Hash(M) （用公钥）
"""

import time
import random
import hashlib

# ============================================================
# 一、数学基础工具
# ============================================================

def gcd(a: int, b: int) -> int:
    """
    欧几里得算法求最大公约数
    循环实现，避免大数递归栈溢出
    """
    while b:
        a, b = b, a % b
    return a


def square_and_multiply(base: int, exp: int, mod: int) -> int:
    """
    平方-乘（快速模幂）算法：从零实现 base^exp mod mod
    时间复杂度 O(log exp)，每步只做一次模乘

    原理：将指数 exp 按二进制展开
      exp = b_k * 2^k + ... + b_1 * 2 + b_0
    则 base^exp = base^(b_k*2^k) * ... * base^(b_1*2) * base^b_0
    从高位到低位扫描：
      result = 1
      for each bit from high to low:
          result = result^2 mod n       （平方）
          if bit == 1: result = result * base mod n  （乘）
    """
    if mod == 1:
        return 0
    result = 1
    base = base % mod
    while exp > 0:
        if exp & 1:                       # 当前最低位为 1
            result = result * base % mod  # 乘
        base = base * base % mod          # 平方
        exp >>= 1                         # 右移一位，处理下一位
    return result


def miller_rabin(n: int, k: int = 20) -> bool:
    """
    Miller-Rabin 素性概率测试
    k: 测试轮数，k=20 时误判概率 < 4^(-20) ≈ 10^(-12)
    """
    if n < 2:
        return False
    if n in (2, 3, 5, 7):
        return True
    if n % 2 == 0:
        return False

    # 将 n-1 分解为 2^r * d，d 为奇数
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(k):
        a = random.randrange(2, n - 2)
        x = square_and_multiply(a, d, n)  # 底层模幂：a^d mod n

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = square_and_multiply(x, 2, n)  # 底层模幂：x^2 mod n
            if x == n - 1:
                break
        else:
            return False   # 合数

    return True   # 高概率为素数


def generate_prime(bits: int) -> int:
    """生成指定位数的随机大素数"""
    while True:
        p = random.getrandbits(bits)
        p |= (1 << (bits - 1))   # 保证最高位为 1，确保位数
        p |= 1                    # 保证为奇数
        if miller_rabin(p):
            return p


def extended_gcd(a: int, b: int):
    """
    扩展欧几里得算法
    返回 (gcd, x, y) 满足 a*x + b*y = gcd(a, b)
    """
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extended_gcd(b % a, a)
    return gcd, y1 - (b // a) * x1, x1


def mod_inverse(e: int, phi: int) -> int:
    """计算 e 模 phi 的乘法逆元 d，满足 e*d ≡ 1 (mod phi)"""
    gcd, x, _ = extended_gcd(e % phi, phi)
    if gcd != 1:
        raise ValueError(f"gcd({e}, {phi}) = {gcd} ≠ 1，不存在逆元")
    return x % phi


# ============================================================
# 二、RSA 密钥生成
# ============================================================

def generate_keypair(bits: int = 1024):
    """
    生成 RSA 密钥对
    bits    : 模数 n 的位数（每个素数约 bits/2 位）
    返回    : (public_key, private_key) = ((e, n), (d, n))
    """
    half = bits // 2

    # 生成两个不同的大素数 p, q
    print(f"  正在生成 {half} 位素数 p...", end=" ", flush=True)
    p = generate_prime(half)
    print("完成")

    print(f"  正在生成 {half} 位素数 q...", end=" ", flush=True)
    q = generate_prime(half)
    while q == p:
        q = generate_prime(half)
    print("完成")

    n     = p * q
    phi_n = (p - 1) * (q - 1)

    # 公钥指数 e：常用 65537（费马数 F4），兼顾安全与效率
    e = 65537
    if gcd(e, phi_n) != 1:          # 底层 gcd，无需 math 库
        e = 3
        while gcd(e, phi_n) != 1:
            e += 2

    # 私钥指数 d = e^(-1) mod φ(n)
    d = mod_inverse(e, phi_n)

    return (e, n), (d, n)


# ============================================================
# 三、RSA 加密（含时间戳）
# ============================================================

def rsa_encrypt(message: bytes, public_key: tuple) -> int:
    """
    RSA 加密（教学实现，不含填充）
    message   : 明文字节串，长度须 < 模数字节长度
    public_key: (e, n)
    返回      : 密文整数
    """
    # ── 时间戳：加密开始 ──
    t_start = time.perf_counter()
    print(f"  [RSA 加密] 开始时间戳: {t_start:.6f} s")

    e, n = public_key
    m = int.from_bytes(message, byteorder='big')
    if m >= n:
        raise ValueError("明文整数值超过模数 n，请使用更大密钥或分块")

    # C = M^e mod n  （平方-乘算法，底层实现）
    ciphertext = square_and_multiply(m, e, n)

    # ── 时间戳：加密结束 ──
    t_end = time.perf_counter()
    print(f"  [RSA 加密] 结束时间戳: {t_end:.6f} s")
    print(f"  [RSA 加密] 总耗时    : {(t_end - t_start) * 1000:.4f} ms")

    return ciphertext


# ============================================================
# 四、RSA 解密（含时间戳）
# ============================================================

def rsa_decrypt(ciphertext: int, private_key: tuple, msg_len: int) -> bytes:
    """
    RSA 解密
    ciphertext : 密文整数
    private_key: (d, n)
    msg_len    : 原始明文字节长度（还原时补零用）
    返回       : 明文字节串
    """
    # ── 时间戳：解密开始 ──
    t_start = time.perf_counter()
    print(f"  [RSA 解密] 开始时间戳: {t_start:.6f} s")

    d, n = private_key
    # M = C^d mod n  （平方-乘算法，底层实现）
    m = square_and_multiply(ciphertext, d, n)
    plaintext = m.to_bytes(msg_len, byteorder='big')

    # ── 时间戳：解密结束 ──
    t_end = time.perf_counter()
    print(f"  [RSA 解密] 结束时间戳: {t_end:.6f} s")
    print(f"  [RSA 解密] 总耗时    : {(t_end - t_start) * 1000:.4f} ms")

    return plaintext


# ============================================================
# 五、RSA 数字签名与验签（含时间戳）
# ============================================================

def rsa_sign(message: bytes, private_key: tuple) -> int:
    """Hash-then-Sign：SHA-256 摘要后用私钥签名"""
    t_start = time.perf_counter()
    print(f"  [RSA 签名] 开始时间戳: {t_start:.6f} s")

    d, n = private_key
    h = int.from_bytes(hashlib.sha256(message).digest(), 'big') % n
    sigma = square_and_multiply(h, d, n)  # 底层模幂：h^d mod n

    t_end = time.perf_counter()
    print(f"  [RSA 签名] 结束时间戳: {t_end:.6f} s")
    print(f"  [RSA 签名] 总耗时    : {(t_end - t_start) * 1000:.4f} ms")
    return sigma


def rsa_verify(message: bytes, sigma: int, public_key: tuple) -> bool:
    """用公钥验证签名"""
    t_start = time.perf_counter()
    print(f"  [RSA 验签] 开始时间戳: {t_start:.6f} s")

    e, n = public_key
    h_expected = int.from_bytes(hashlib.sha256(message).digest(), 'big') % n
    h_recovered = square_and_multiply(sigma, e, n)  # 底层模幂：σ^e mod n
    result = (h_expected == h_recovered)

    t_end = time.perf_counter()
    print(f"  [RSA 验签] 结束时间戳: {t_end:.6f} s")
    print(f"  [RSA 验签] 总耗时    : {(t_end - t_start) * 1000:.4f} ms")
    return result


# ============================================================
# 六、测试主程序
# ============================================================

def run_tests():
    print("=" * 65)
    print("              RSA 算法实现测试")
    print("=" * 65)

    # ────────────────────────────────────────────────────────
    # 测试 1：512 位密钥 基本加解密
    # ────────────────────────────────────────────────────────
    print("\n【测试 1】512 位 RSA 基本加解密")
    print("-" * 50)

    t_kg = time.perf_counter()
    pub512, priv512 = generate_keypair(512)
    t_kg_end = time.perf_counter()
    print(f"  密钥生成耗时 : {(t_kg_end - t_kg) * 1000:.2f} ms")
    print(f"  公钥 e       : {pub512[0]}")
    print(f"  模数 n (hex) : {hex(pub512[1])[:32]}...")
    print()

    message1 = b"Hello, RSA!"
    print(f"  原始明文 : {message1.decode()}")
    print(f"  明文(hex): {message1.hex().upper()}\n")

    ct1 = rsa_encrypt(message1, pub512)
    print(f"\n  密文(整数, 前30位): {str(ct1)[:30]}...\n")

    pt1 = rsa_decrypt(ct1, priv512, len(message1))
    print(f"\n  解密结果 : {pt1.decode()}")
    print(f"  还原验证 : {'✓ 通过' if pt1 == message1 else '✗ 失败'}")

    # ────────────────────────────────────────────────────────
    # 测试 2：数字签名与验签
    # ────────────────────────────────────────────────────────
    print("\n【测试 2】数字签名与验签")
    print("-" * 50)

    msg2 = b"RSA signature test message."
    print(f"  原始消息 : {msg2.decode()}\n")

    sig2 = rsa_sign(msg2, priv512)
    print(f"\n  签名(整数, 前30位): {str(sig2)[:30]}...\n")

    ok = rsa_verify(msg2, sig2, pub512)
    print(f"\n  验签结果   : {'✓ 签名有效' if ok else '✗ 签名无效'}")

    tampered = b"RSA signature TAMPERED message."
    ok2 = rsa_verify(tampered, sig2, pub512)
    print(f"  篡改后验签 : {'✗ 异常通过' if ok2 else '✓ 正确拒绝（完整性保护有效）'}")

    # ────────────────────────────────────────────────────────
    # 测试 3：不同密钥长度性能对比
    # ────────────────────────────────────────────────────────
    print("\n【测试 3】不同密钥长度性能对比")
    print("-" * 50)

    bench_msg = b"Benchmark"
    perf_data = []

    for bits in [512, 1024, 2048]:
        print(f"\n  ── {bits} 位密钥 ──")
        t_kg0 = time.perf_counter()
        pub_b, priv_b = generate_keypair(bits)
        t_kg1 = time.perf_counter()
        kg_ms = (t_kg1 - t_kg0) * 1000
        print(f"  密钥生成耗时: {kg_ms:.2f} ms")

        ct_b = rsa_encrypt(bench_msg, pub_b)
        enc_ms_val = None

        # 重新计时（去掉 print 干扰）
        t_e0 = time.perf_counter()
        ct_b = square_and_multiply(int.from_bytes(bench_msg, 'big'), pub_b[0], pub_b[1])
        t_e1 = time.perf_counter()

        t_d0 = time.perf_counter()
        _ = square_and_multiply(ct_b, priv_b[0], priv_b[1])
        t_d1 = time.perf_counter()

        enc_ms = (t_e1 - t_e0) * 1000
        dec_ms = (t_d1 - t_d0) * 1000
        perf_data.append((bits, kg_ms, enc_ms, dec_ms))

    # ────────────────────────────────────────────────────────
    # RSA vs DES 性能汇总对比
    # ────────────────────────────────────────────────────────
    print("\n\n" + "=" * 65)
    print("         RSA vs DES 性能对比汇总")
    print("=" * 65)

    # DES 实测数据（来自 des.py 运行结果）
    des_data = [
        ("DES", "对称", "8 B  (1块)", 0.4386, 0.3778),
        ("DES", "对称", "16 B (2块)", 0.3873, 0.3818),
        ("DES", "对称", "176 B(23块)", 4.2483, 5.0313),
    ]

    print(f"\n  {'算法':<8} {'类型':<8} {'密钥/数据规模':<20} {'加密耗时':>12} {'解密耗时':>12}")
    print("  " + "-" * 62)
    for algo, atype, scale, enc, dec in des_data:
        print(f"  {algo:<8} {atype:<8} {scale:<20} {enc:>10.4f} ms {dec:>10.4f} ms")

    print("  " + "-" * 62)
    for bits, kg_ms, enc_ms, dec_ms in perf_data:
        scale = f"{bits} 位密钥"
        print(f"  {'RSA':<8} {'非对称':<8} {scale:<20} {enc_ms:>10.4f} ms {dec_ms:>10.4f} ms")

    print("\n  说明：")
    print("  · DES  数据来自 des.py 实测（纯 Python 位操作，含密钥调度）")
    print("  · RSA  加密使用 e=65537（公钥运算快）；解密使用 d（私钥运算慢）")
    print("  · RSA  解密比加密慢约 3-30 倍（d 的位数远大于 e=65537）")
    print("  · 生产环境 RSA 用硬件加速后可达 μs 级；DES 已被 AES 取代")

    print("\n" + "=" * 65)
    print("               所有测试完成")
    print("=" * 65)


if __name__ == "__main__":
    run_tests()
