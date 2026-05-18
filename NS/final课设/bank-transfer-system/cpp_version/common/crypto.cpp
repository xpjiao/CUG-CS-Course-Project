// Author: Xipeng Jiao (Student ID: *234)
// School of Computer Science, China University of Geosciences (Wuhan)
// Project: Distributed Kerberos+RSA Bank Transfer System
//
// common/crypto.cpp  —  加密模块实现
//   模块一: SHA-256（RFC 6234 自实现）
//   模块二: HMAC-SHA256
//   模块三: DES-CBC + PKCS#7 填充
//   模块四: RSA PKCS#1 v1.5（大数自实现）
//   模块五: 安全随机数（BCryptGenRandom）

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>       /* BCryptGenRandom */
#include <string.h>
#include <assert.h>

#include "../common/crypto.h"

#pragma comment(lib, "bcrypt.lib")

/* =========================================================
 * 模块一: SHA-256
 *   基于 FIPS PUB 180-4 / RFC 6234
 *   自实现，不依赖任何第三方库
 * ========================================================= */

/* SHA-256 初始哈希值 H0..H7 */
static const uint32_t SHA256_H0[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

/* SHA-256 轮常量 K[0..63] */
static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

/* 位旋转宏 */
#define ROTR32(x, n)  (((x) >> (n)) | ((x) << (32u - (n))))

/* SHA-256 六个逻辑函数 */
#define CH(x,y,z)   (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z)  (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x)      (ROTR32(x,2)  ^ ROTR32(x,13) ^ ROTR32(x,22))
#define EP1(x)      (ROTR32(x,6)  ^ ROTR32(x,11) ^ ROTR32(x,25))
#define SIG0(x)     (ROTR32(x,7)  ^ ROTR32(x,18) ^ ((x) >> 3))
#define SIG1(x)     (ROTR32(x,17) ^ ROTR32(x,19) ^ ((x) >> 10))

/* 读取大端序 32 位整数 */
static uint32_t be32_load(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] <<  8) |  (uint32_t)p[3];
}

/* 写入大端序 32 位整数 */
static void be32_store(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >>  8);
    p[3] = (uint8_t)(v);
}

/* 写入大端序 64 位整数 */
static void be64_store(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >>  8); p[7] = (uint8_t)(v);
}

/* 对一个 64 字节块执行 SHA-256 压缩函数 */
static void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t t1, t2;
    int i;

    /* 消息调度：前 16 个字直接加载，后 48 个字按公式扩展 */
    for (i = 0; i < 16; i++) {
        w[i] = be32_load(block + i * 4);
    }
    for (i = 16; i < 64; i++) {
        w[i] = SIG1(w[i-2]) + w[i-7] + SIG0(w[i-15]) + w[i-16];
    }

    /* 初始化工作变量 */
    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    /* 64 轮压缩 */
    for (i = 0; i < 64; i++) {
        t1 = h + EP1(e) + CH(e,f,g)  + SHA256_K[i] + w[i];
        t2 =     EP0(a) + MAJ(a,b,c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    /* 累加压缩结果 */
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/* sha256_init */
void sha256_init(SHA256_CTX *ctx) {
    assert(ctx != NULL);
    ctx->state[0] = SHA256_H0[0]; ctx->state[1] = SHA256_H0[1];
    ctx->state[2] = SHA256_H0[2]; ctx->state[3] = SHA256_H0[3];
    ctx->state[4] = SHA256_H0[4]; ctx->state[5] = SHA256_H0[5];
    ctx->state[6] = SHA256_H0[6]; ctx->state[7] = SHA256_H0[7];
    ctx->bit_count = 0;
    ctx->buf_len   = 0;
}

/* sha256_update */
void sha256_update(SHA256_CTX *ctx, const uint8_t *data, size_t len) {
    size_t i;
    assert(ctx != NULL);
    assert(data != NULL || len == 0);

    ctx->bit_count += (uint64_t)len * 8u;

    for (i = 0; i < len; i++) {
        ctx->buffer[ctx->buf_len++] = data[i];
        if (ctx->buf_len == 64u) {
            sha256_compress(ctx->state, ctx->buffer);
            ctx->buf_len = 0;
        }
    }
}

/* sha256_final */
void sha256_final(SHA256_CTX *ctx, uint8_t digest[SHA256_DIGEST_SIZE]) {
    uint32_t i;
    assert(ctx != NULL);
    assert(digest != NULL);

    /* 追加 0x80 填充位 */
    ctx->buffer[ctx->buf_len++] = 0x80u;

    /* 若剩余空间不足 8 字节（存放长度），先补满当前块再处理 */
    if (ctx->buf_len > 56u) {
        while (ctx->buf_len < 64u) ctx->buffer[ctx->buf_len++] = 0x00u;
        sha256_compress(ctx->state, ctx->buffer);
        ctx->buf_len = 0;
    }

    /* 补零到第 56 字节 */
    while (ctx->buf_len < 56u) ctx->buffer[ctx->buf_len++] = 0x00u;

    /* 追加消息位长度（大端序 64 位） */
    be64_store(ctx->buffer + 56, ctx->bit_count);
    sha256_compress(ctx->state, ctx->buffer);

    /* 输出摘要（大端序） */
    for (i = 0; i < 8u; i++) {
        be32_store(digest + i * 4, ctx->state[i]);
    }

    /* 安全清零敏感中间状态 */
    SecureZeroMemory(ctx, sizeof(SHA256_CTX));
}

/* sha256 一步式接口 */
void sha256(const uint8_t *data, size_t len, uint8_t digest[SHA256_DIGEST_SIZE]) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, digest);
}

/* =========================================================
 * 模块二: HMAC-SHA256
 *   基于 RFC 2104：HMAC(K, m) = H((K⊕opad) || H((K⊕ipad) || m))
 *   ipad = 0x36 重复 64 次，opad = 0x5C 重复 64 次
 * ========================================================= */

#define HMAC_BLOCK_SIZE  64u   /* SHA-256 块大小 */

/* hmac_sha256_init */
void hmac_sha256_init(HMAC_SHA256_CTX *ctx,
                      const uint8_t *key, size_t key_len) {
    uint8_t k_pad[HMAC_BLOCK_SIZE];
    uint8_t k_ipad[HMAC_BLOCK_SIZE];
    uint8_t k_opad[HMAC_BLOCK_SIZE];
    uint32_t i;

    assert(ctx != NULL);
    assert(key != NULL || key_len == 0);

    /* 若密钥超过块大小，先对密钥做 SHA-256 */
    memset(k_pad, 0, sizeof(k_pad));
    if (key_len > HMAC_BLOCK_SIZE) {
        sha256(key, key_len, k_pad);   /* 哈希结果 32 字节，其余补 0 */
    } else {
        memcpy(k_pad, key, key_len);
    }

    /* 生成 ipad / opad */
    for (i = 0; i < HMAC_BLOCK_SIZE; i++) {
        k_ipad[i] = k_pad[i] ^ 0x36u;
        k_opad[i] = k_pad[i] ^ 0x5Cu;
    }

    /* 初始化内层 SHA-256：H(K⊕ipad || ...) */
    sha256_init(&ctx->inner);
    sha256_update(&ctx->inner, k_ipad, HMAC_BLOCK_SIZE);

    /* 初始化外层 SHA-256：H(K⊕opad || ...) */
    sha256_init(&ctx->outer);
    sha256_update(&ctx->outer, k_opad, HMAC_BLOCK_SIZE);

    /* 安全清零临时密钥材料 */
    SecureZeroMemory(k_pad,  sizeof(k_pad));
    SecureZeroMemory(k_ipad, sizeof(k_ipad));
    SecureZeroMemory(k_opad, sizeof(k_opad));
}

/* hmac_sha256_update */
void hmac_sha256_update(HMAC_SHA256_CTX *ctx,
                        const uint8_t *data, size_t len) {
    assert(ctx != NULL);
    assert(data != NULL || len == 0);
    sha256_update(&ctx->inner, data, len);
}

/* hmac_sha256_final */
void hmac_sha256_final(HMAC_SHA256_CTX *ctx,
                       uint8_t mac[SHA256_DIGEST_SIZE]) {
    uint8_t inner_digest[SHA256_DIGEST_SIZE];

    assert(ctx != NULL);
    assert(mac != NULL);

    /* 完成内层：inner_digest = H(K⊕ipad || message) */
    sha256_final(&ctx->inner, inner_digest);

    /* 外层：H(K⊕opad || inner_digest) */
    sha256_update(&ctx->outer, inner_digest, SHA256_DIGEST_SIZE);
    sha256_final(&ctx->outer, mac);

    SecureZeroMemory(inner_digest, sizeof(inner_digest));
}

/* hmac_sha256 一步式接口 */
int hmac_sha256(const uint8_t *key,  size_t key_len,
                const uint8_t *data, size_t data_len,
                uint8_t mac[SHA256_DIGEST_SIZE]) {
    HMAC_SHA256_CTX ctx;

    if (key == NULL && key_len > 0)  return -1;
    if (data == NULL && data_len > 0) return -1;
    if (mac == NULL) return -1;

    hmac_sha256_init(&ctx, key, key_len);
    hmac_sha256_update(&ctx, data, data_len);
    hmac_sha256_final(&ctx, mac);
    return 0;
}

/* hmac_sha256_iov：多段数据 HMAC，避免拼接拷贝 */
int hmac_sha256_iov(const uint8_t   *key,      size_t key_len,
                    const uint8_t  **segments, const size_t *lengths,
                    int              seg_count,
                    uint8_t          mac[SHA256_DIGEST_SIZE]) {
    HMAC_SHA256_CTX ctx;
    int i;

    if (key == NULL && key_len > 0) return -1;
    if (segments == NULL || lengths == NULL) return -1;
    if (mac == NULL) return -1;

    hmac_sha256_init(&ctx, key, key_len);
    for (i = 0; i < seg_count; i++) {
        if (segments[i] != NULL && lengths[i] > 0) {
            hmac_sha256_update(&ctx, segments[i], lengths[i]);
        }
    }
    hmac_sha256_final(&ctx, mac);
    return 0;
}

/* =========================================================
 * 模块三: DES-CBC + PKCS#7 填充（标准单密钥 DES，自实现）
 *   线上格式: IV(8B) || Ciphertext
 *   填充: PKCS#7，块大小 8 字节
 * ========================================================= */

/* DES IP / FP 置换表（1-based，存储时减 1 变 0-based） */
static const uint8_t DES_IP[64] = {
    57,49,41,33,25,17, 9, 1, 59,51,43,35,27,19,11, 3,
    61,53,45,37,29,21,13, 5, 63,55,47,39,31,23,15, 7,
    56,48,40,32,24,16, 8, 0, 58,50,42,34,26,18,10, 2,
    60,52,44,36,28,20,12, 4, 62,54,46,38,30,22,14, 6
};
static const uint8_t DES_FP[64] = {
    39, 7,47,15,55,23,63,31, 38, 6,46,14,54,22,62,30,
    37, 5,45,13,53,21,61,29, 36, 4,44,12,52,20,60,28,
    35, 3,43,11,51,19,59,27, 34, 2,42,10,50,18,58,26,
    33, 1,41, 9,49,17,57,25, 32, 0,40, 8,48,16,56,24
};

/* PC-1：64→56 位密钥置换 */
static const uint8_t DES_PC1[56] = {
    56,48,40,32,24,16, 8, 0,57,49,41,33,25,17,
     9, 1,58,50,42,34,26,18,10, 2,59,51,43,35,
    62,54,46,38,30,22,14, 6,61,53,45,37,29,21,
    13, 5,60,52,44,36,28,20,12, 4,27,19,11, 3
};

/* PC-2：56→48 位子密钥置换 */
static const uint8_t DES_PC2[48] = {
    13,16,10,23, 0, 4, 2,27,14, 5,20, 9,
    22,18,11, 3,25, 7,15, 6,26,19,12, 1,
    40,51,30,36,46,54,29,39,50,44,32,47,
    43,48,38,55,33,52,45,41,49,35,28,31
};

/* 每轮左移位数 */
static const uint8_t DES_SHIFTS[16] = {
    1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1
};

/* E 扩展置换：32→48 位 */
static const uint8_t DES_E[48] = {
    31, 0, 1, 2, 3, 4,  3, 4, 5, 6, 7, 8,
     7, 8, 9,10,11,12, 11,12,13,14,15,16,
    15,16,17,18,19,20, 19,20,21,22,23,24,
    23,24,25,26,27,28, 27,28,29,30,31, 0
};

/* P 置换：32 位 */
static const uint8_t DES_P[32] = {
    15, 6,19,20,28,11,27,16, 0,14,22,25, 4,17,30, 9,
     1, 7,23,13,31,26, 2, 8,18,12,29, 5,21,10, 3,24
};

/* S 盒：8 个，每个 4×16 */
static const uint8_t DES_S[8][64] = {
    /* S1 */
    {14, 4,13, 1, 2,15,11, 8, 3,10, 6,12, 5, 9, 0, 7,
      0,15, 7, 4,14, 2,13, 1,10, 6,12,11, 9, 5, 3, 8,
      4, 1,14, 8,13, 6, 2,11,15,12, 9, 7, 3,10, 5, 0,
     15,12, 8, 2, 4, 9, 1, 7, 5,11, 3,14,10, 0, 6,13},
    /* S2 */
    {15, 1, 8,14, 6,11, 3, 4, 9, 7, 2,13,12, 0, 5,10,
      3,13, 4, 7,15, 2, 8,14,12, 0, 1,10, 6, 9,11, 5,
      0,14, 7,11,10, 4,13, 1, 5, 8,12, 6, 9, 3, 2,15,
     13, 8,10, 1, 3,15, 4, 2,11, 6, 7,12, 0, 5,14, 9},
    /* S3 */
    {10, 0, 9,14, 6, 3,15, 5, 1,13,12, 7,11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6,10, 2, 8, 5,14,12,11,15, 1,
     13, 6, 4, 9, 8,15, 3, 0,11, 1, 2,12, 5,10,14, 7,
      1,10,13, 0, 6, 9, 8, 7, 4,15,14, 3,11, 5, 2,12},
    /* S4 */
    { 7,13,14, 3, 0, 6, 9,10, 1, 2, 8, 5,11,12, 4,15,
     13, 8,11, 5, 6,15, 0, 3, 4, 7, 2,12, 1,10,14, 9,
     10, 6, 9, 0,12,11, 7,13,15, 1, 3,14, 5, 2, 8, 4,
      3,15, 0, 6,10, 1,13, 8, 9, 4, 5,11,12, 7, 2,14},
    /* S5 */
    { 2,12, 4, 1, 7,10,11, 6, 8, 5, 3,15,13, 0,14, 9,
     14,11, 2,12, 4, 7,13, 1, 5, 0,15,10, 3, 9, 8, 6,
      4, 2, 1,11,10,13, 7, 8,15, 9,12, 5, 6, 3, 0,14,
     11, 8,12, 7, 1,14, 2,13, 6,15, 0, 9,10, 4, 5, 3},
    /* S6 */
    {12, 1,10,15, 9, 2, 6, 8, 0,13, 3, 4,14, 7, 5,11,
     10,15, 4, 2, 7,12, 9, 5, 6, 1,13,14, 0,11, 3, 8,
      9,14,15, 5, 2, 8,12, 3, 7, 0, 4,10, 1,13,11, 6,
      4, 3, 2,12, 9, 5,15,10,11,14, 1, 7, 6, 0, 8,13},
    /* S7 */
    { 4,11, 2,14,15, 0, 8,13, 3,12, 9, 7, 5,10, 6, 1,
     13, 0,11, 7, 4, 9, 1,10,14, 3, 5,12, 2,15, 8, 6,
      1, 4,11,13,12, 3, 7,14,10,15, 6, 8, 0, 5, 9, 2,
      6,11,13, 8, 1, 4,10, 7, 9, 5, 0,15,14, 2, 3,12},
    /* S8 */
    {13, 2, 8, 4, 6,15,11, 1,10, 9, 3,14, 5, 0,12, 7,
      1,15,13, 8,10, 3, 7, 4,12, 5, 6,11, 0,14, 9, 2,
      7,11, 4, 1, 9,12,14, 2, 0, 6,10,13,15, 3, 5, 8,
      2, 1,14, 7, 4,10, 8,13,15,12, 9, 0, 3, 5, 6,11}
};

/* 64 位整数位提取（MSB=bit63） */
#define DES_BIT(val, n)  (((val) >> (63 - (n))) & 1ULL)
/* 32 位整数位提取（MSB=bit31） */
#define DES_BIT32(val, n) (((val) >> (31 - (n))) & 1u)

/* 生成 16 个子密钥（每个 48 bit，存在低 48 bit） */
static void des_key_schedule(const uint8_t key[8], uint64_t subkeys[16]) {
    uint64_t raw = 0;
    uint64_t cd  = 0;
    uint32_t c, d;
    int i, j;

    /* 加载 64 位原始密钥（大端序） */
    for (i = 0; i < 8; i++)
        raw |= ((uint64_t)key[i] << (56 - i * 8));

    /* PC-1 置换：64→56 位 */
    for (i = 0; i < 56; i++) {
        cd = (cd << 1) | DES_BIT(raw, DES_PC1[i]);
    }

    c = (uint32_t)(cd >> 28) & 0x0FFFFFFFu;
    d = (uint32_t)(cd)       & 0x0FFFFFFFu;

    for (i = 0; i < 16; i++) {
        /* 循环左移 */
        uint8_t sh = DES_SHIFTS[i];
        c = ((c << sh) | (c >> (28 - sh))) & 0x0FFFFFFFu;
        d = ((d << sh) | (d >> (28 - sh))) & 0x0FFFFFFFu;

        /* 合并 CD，PC-2 置换得到 48 bit 子密钥 */
        uint64_t cd56 = ((uint64_t)c << 28) | d;
        subkeys[i] = 0;
        for (j = 0; j < 48; j++) {
            subkeys[i] = (subkeys[i] << 1) | ((cd56 >> (55 - DES_PC2[j])) & 1ULL);
        }
    }
}

/* DES F 函数：R(32bit) XOR key(48bit) → S盒 → P → 32bit */
static uint32_t des_f(uint32_t r, uint64_t subkey) {
    uint64_t er = 0;
    uint64_t xored;
    uint32_t result = 0;
    int i;

    /* E 扩展：32→48 */
    for (i = 0; i < 48; i++) {
        er = (er << 1) | DES_BIT32(r, DES_E[i]);
    }

    xored = er ^ subkey;

    /* S 盒替换：48→32 */
    for (i = 0; i < 8; i++) {
        uint8_t chunk = (uint8_t)((xored >> (42 - i * 6)) & 0x3F);
        uint8_t row   = ((chunk & 0x20) >> 4) | (chunk & 0x01);
        uint8_t col   = (chunk >> 1) & 0x0F;
        uint8_t sval  = DES_S[i][row * 16 + col];
        result        = (result << 4) | sval;
    }

    /* P 置换 */
    uint32_t pout = 0;
    for (i = 0; i < 32; i++) {
        pout = (pout << 1) | DES_BIT32(result, DES_P[i]);
    }
    return pout;
}

/* DES 单块加密/解密（encrypt=1 加密，encrypt=0 解密） */
static void des_block(const uint8_t in[8], uint8_t out[8],
                      const uint64_t subkeys[16], int encrypt) {
    uint64_t block = 0;
    uint64_t perm  = 0;
    uint32_t l, r, tmp;
    int i;

    /* 加载 64 bit */
    for (i = 0; i < 8; i++)
        block |= ((uint64_t)in[i] << (56 - i * 8));

    /* IP 置换 */
    for (i = 0; i < 64; i++)
        perm = (perm << 1) | DES_BIT(block, DES_IP[i]);

    l = (uint32_t)(perm >> 32);
    r = (uint32_t)(perm);

    /* 16 轮 Feistel */
    for (i = 0; i < 16; i++) {
        int ki = encrypt ? i : (15 - i);
        tmp = r;
        r   = l ^ des_f(r, subkeys[ki]);
        l   = tmp;
    }

    /* 交换 L/R 后做 FP 置换 */
    perm = ((uint64_t)r << 32) | l;
    block = 0;
    for (i = 0; i < 64; i++)
        block = (block << 1) | DES_BIT(perm, DES_FP[i]);

    /* 输出 */
    for (i = 0; i < 8; i++)
        out[i] = (uint8_t)(block >> (56 - i * 8));
}

/* des_cbc_encrypt */
int des_cbc_encrypt(const uint8_t *plaintext, size_t pt_len,
                    const uint8_t  key[DES_KEY_LEN],
                    uint8_t       *out_buf,    size_t  out_buf_size,
                    size_t        *out_len) {
    uint64_t subkeys[16];
    size_t   pad_len, ct_len, i, offset;
    uint8_t  iv[8], block[8], prev[8];

    if (!plaintext || !key || !out_buf || !out_len) return -1;

    /* PKCS#7 填充长度：1..8 字节 */
    pad_len = DES_BLOCK_LEN - (pt_len % DES_BLOCK_LEN);
    ct_len  = pt_len + pad_len;  /* 填充后明文长度（8 的倍数） */

    /* 检查输出缓冲区是否够用：IV(8) + 密文 */
    if (out_buf_size < 8 + ct_len) return -1;

    /* 生成随机 IV */
    if (crypto_random_bytes(iv, 8) != 0) return -1;
    memcpy(out_buf, iv, 8);
    memcpy(prev, iv, 8);

    des_key_schedule(key, subkeys);

    /* 逐块加密 */
    offset = 0;
    for (i = 0; i < ct_len; i += DES_BLOCK_LEN) {
        size_t j;
        /* 拷贝明文（最后一块做 PKCS#7 填充） */
        if (i + DES_BLOCK_LEN <= pt_len) {
            memcpy(block, plaintext + i, DES_BLOCK_LEN);
        } else {
            size_t left = pt_len - i;
            memcpy(block, plaintext + i, left);
            memset(block + left, (int)pad_len, pad_len);
        }
        /* CBC：先 XOR 前一密文块（或 IV） */
        for (j = 0; j < DES_BLOCK_LEN; j++) block[j] ^= prev[j];
        des_block(block, out_buf + 8 + offset, subkeys, 1);
        memcpy(prev, out_buf + 8 + offset, DES_BLOCK_LEN);
        offset += DES_BLOCK_LEN;
    }

    *out_len = 8 + ct_len;
    SecureZeroMemory(subkeys, sizeof(subkeys));
    return 0;
}

/* des_cbc_decrypt */
int des_cbc_decrypt(const uint8_t *ciphertext, size_t ct_len,
                    const uint8_t  key[DES_KEY_LEN],
                    uint8_t       *out_buf,     size_t  out_buf_size,
                    size_t        *out_len) {
    uint64_t subkeys[16];
    uint8_t  prev[8], block[8], plain[8];
    size_t   i, j, data_len;
    uint8_t  pad;

    if (!ciphertext || !key || !out_buf || !out_len) return -1;
    /* 最少：8(IV) + 8(一块密文) */
    if (ct_len < 16 || (ct_len - 8) % DES_BLOCK_LEN != 0) return -1;

    data_len = ct_len - 8;   /* 密文净长 */
    if (out_buf_size < data_len) return -1;

    memcpy(prev, ciphertext, 8);   /* IV */
    des_key_schedule(key, subkeys);

    for (i = 0; i < data_len; i += DES_BLOCK_LEN) {
        memcpy(block, ciphertext + 8 + i, DES_BLOCK_LEN);
        des_block(block, plain, subkeys, 0);
        for (j = 0; j < DES_BLOCK_LEN; j++) plain[j] ^= prev[j];
        memcpy(prev, ciphertext + 8 + i, DES_BLOCK_LEN);
        memcpy(out_buf + i, plain, DES_BLOCK_LEN);
    }

    /* 检查并去除 PKCS#7 填充 */
    pad = out_buf[data_len - 1];
    if (pad == 0 || pad > DES_BLOCK_LEN) {
        SecureZeroMemory(subkeys, sizeof(subkeys));
        return -1;
    }
    for (j = 0; j < pad; j++) {
        if (out_buf[data_len - 1 - j] != pad) {
            SecureZeroMemory(subkeys, sizeof(subkeys));
            return -1;
        }
    }

    *out_len = data_len - pad;
    SecureZeroMemory(subkeys, sizeof(subkeys));
    return 0;
}

/* =========================================================
 * 模块四: RSA PKCS#1 v1.5 签名 / 验签（自实现大数运算）
 *   签名：RSA-2048，私钥 CRT 格式，签名长度固定 256 字节
 *   摘要算法：SHA-256（从上文模块一调用）
 *   填充格式：0x00 0x01 [0xFF...] 0x00 [DigestInfo] [hash]
 *
 *   大数表示：小端 limb，每 limb 32 位，共 64 limb = 2048 bit
 * ========================================================= */

#define RSA_LIMBS  64          /* 2048 / 32 */
#define RSA_BYTES  256         /* 2048 / 8  */

typedef uint32_t bn_t[RSA_LIMBS];   /* 小端：limb[0] 最低 32 bit */

/* bn 清零 */
static void bn_zero(bn_t a) { memset(a, 0, sizeof(bn_t)); }

/* bn 从大端字节串导入 */
static void bn_from_be(bn_t a, const uint8_t *bytes, size_t len) {
    size_t i;
    bn_zero(a);
    for (i = 0; i < len && i < RSA_BYTES; i++) {
        size_t byte_pos = len - 1 - i;  /* 大端：最后一字节 → limb[0] 最低 */
        a[i / 4] |= ((uint32_t)bytes[byte_pos]) << ((i % 4) * 8);
    }
}

/* bn 导出到大端字节串（固定 RSA_BYTES 字节） */
static void bn_to_be(const bn_t a, uint8_t *bytes) {
    int i;
    for (i = RSA_BYTES - 1; i >= 0; i--) {
        size_t bit_pos = (size_t)(RSA_BYTES - 1 - i);
        bytes[i] = (uint8_t)((a[bit_pos / 4] >> ((bit_pos % 4) * 8)) & 0xFF);
    }
}

/* bn 比较：a < b 返回 -1，a == b 返回 0，a > b 返回 1 */
static int bn_cmp(const bn_t a, const bn_t b) {
    int i;
    for (i = RSA_LIMBS - 1; i >= 0; i--) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return  1;
    }
    return 0;
}

/* bn 减法（假设 a >= b）：c = a - b */
static void bn_sub(bn_t c, const bn_t a, const bn_t b) {
    uint64_t borrow = 0, tmp;
    int i;
    for (i = 0; i < RSA_LIMBS; i++) {
        tmp     = (uint64_t)a[i] - b[i] - borrow;
        c[i]    = (uint32_t)tmp;
        borrow  = (tmp >> 63) & 1;   /* 借位 */
    }
}

/* bn 左移 1 位 */
static void bn_shl1(bn_t a) {
    int i;
    uint32_t carry = 0, nc;
    for (i = 0; i < RSA_LIMBS; i++) {
        nc    = a[i] >> 31;
        a[i]  = (a[i] << 1) | carry;
        carry = nc;
    }
}

/* 模乘：c = a * b mod m（Montgomery 太复杂，这里用二进制移位法，适合教学用途） */
static void bn_mulmod(bn_t c, const bn_t a, const bn_t b, const bn_t m) {
    bn_t result, base, bb;
    int i, bit;

    bn_zero(result);
    memcpy(base, a, sizeof(bn_t));
    memcpy(bb,   b, sizeof(bn_t));

    /* 若 base >= m，先减 */
    if (bn_cmp(base, m) >= 0) bn_sub(base, base, m);

    for (i = 0; i < RSA_LIMBS; i++) {
        uint32_t limb = bb[i];
        for (bit = 0; bit < 32; bit++) {
            if (limb & 1u) {
                /* result = result + base mod m */
                /* 先加 */
                uint64_t carry2 = 0;
                int k;
                bn_t tmp2;
                for (k = 0; k < RSA_LIMBS; k++) {
                    uint64_t s = (uint64_t)result[k] + base[k] + carry2;
                    tmp2[k]  = (uint32_t)s;
                    carry2   = s >> 32;
                }
                /* 若进位或 >= m，减 m */
                if (carry2 || bn_cmp(tmp2, m) >= 0)
                    bn_sub(result, tmp2, m);
                else
                    memcpy(result, tmp2, sizeof(bn_t));
            }
            /* base = base * 2 mod m */
            {
                uint32_t top = base[RSA_LIMBS - 1] >> 31;
                bn_shl1(base);
                if (top || bn_cmp(base, m) >= 0)
                    bn_sub(base, base, m);
            }
            limb >>= 1;
        }
    }
    memcpy(c, result, sizeof(bn_t));
}

/* 模幂：c = base^exp mod m */
static void bn_powmod(bn_t c, const bn_t base, const bn_t exp, const bn_t m) {
    bn_t result, b;
    int i, bit;

    bn_zero(result);
    result[0] = 1;   /* result = 1 */
    memcpy(b, base, sizeof(bn_t));

    for (i = 0; i < RSA_LIMBS; i++) {
        uint32_t limb = exp[i];
        for (bit = 0; bit < 32; bit++) {
            if (limb & 1u) bn_mulmod(result, result, b, m);
            bn_mulmod(b, b, b, m);
            limb >>= 1;
        }
    }
    memcpy(c, result, sizeof(bn_t));
}

/*
 * SHA-256 DigestInfo DER 前缀（20 字节）
 * 来源：RFC 3447 附录 A.2.4
 * 0x30 0x31 0x30 0x0d 0x06 0x09 0x60 0x86 0x48 0x01
 * 0x65 0x03 0x04 0x02 0x01 0x05 0x00 0x04 0x20
 */
static const uint8_t SHA256_DIGESTINFO_PREFIX[19] = {
    0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,
    0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20
};

/* 构建 PKCS#1 v1.5 签名块 T（EM）：
 * 0x00 0x01 [0xFF * (RSA_BYTES-3-tlen)] 0x00 [T]
 */
static void pkcs1_v15_em(uint8_t em[RSA_BYTES],
                          const uint8_t *T, size_t tlen) {
    size_t ps_len = RSA_BYTES - 3 - tlen;
    size_t i = 0;
    em[i++] = 0x00;
    em[i++] = 0x01;
    memset(em + i, 0xFF, ps_len); i += ps_len;
    em[i++] = 0x00;
    memcpy(em + i, T, tlen);
}

/* rsa_sign_raw: 内部原语，用裸字节私钥 (d, n) 对 data 签名
 *   key_d: 私钥指数 d（RSA_BYTES 字节大端）
 *   key_n: 模数 n（RSA_BYTES 字节大端）
 *   sig:   输出签名缓冲，至少 RSA_SIG_MAX_LEN 字节
 *   sig_len: 输入时 >= RSA_BYTES，输出时固定 RSA_BYTES
 */
static int rsa_sign_raw(const uint8_t *data,    size_t data_len,
                        const uint8_t *key_d,   size_t key_d_len,
                        const uint8_t *key_n,   size_t key_n_len,
                        uint8_t       *sig,     size_t *sig_len) {
    uint8_t  hash[SHA256_DIGEST_SIZE];
    uint8_t  T[19 + SHA256_DIGEST_SIZE];
    uint8_t  em[RSA_BYTES];
    bn_t     bn_em, bn_d, bn_n, bn_sig;

    if (!data || !key_d || !key_n || !sig || !sig_len) return -1;
    if (key_d_len > RSA_BYTES || key_n_len > RSA_BYTES) return -1;
    if (*sig_len < RSA_BYTES) return -1;

    /* 1. Hash */
    sha256(data, data_len, hash);

    /* 2. 构建 DigestInfo = prefix || hash */
    memcpy(T, SHA256_DIGESTINFO_PREFIX, 19);
    memcpy(T + 19, hash, SHA256_DIGEST_SIZE);

    /* 3. PKCS#1 v1.5 EM 编码 */
    pkcs1_v15_em(em, T, sizeof(T));

    /* 4. s = em^d mod n */
    bn_from_be(bn_em, em, RSA_BYTES);
    bn_from_be(bn_d,  key_d, key_d_len);
    bn_from_be(bn_n,  key_n, key_n_len);
    bn_powmod(bn_sig, bn_em, bn_d, bn_n);

    /* 5. 输出 */
    bn_to_be(bn_sig, sig);
    *sig_len = RSA_BYTES;

    SecureZeroMemory(bn_d, sizeof(bn_t));
    SecureZeroMemory(em,   sizeof(em));
    return 0;
}

/* rsa_verify_raw: 内部原语，用裸字节公钥 (e, n) 验签
 *   key_e: 公钥指数 e（通常 3 或 65537）
 *   返回 0 验签成功，-1 失败
 */
static int rsa_verify_raw(const uint8_t *data,    size_t data_len,
                          const uint8_t *sig,     size_t sig_len,
                          const uint8_t *key_e,   size_t key_e_len,
                          const uint8_t *key_n,   size_t key_n_len) {
    uint8_t  hash[SHA256_DIGEST_SIZE];
    uint8_t  T[19 + SHA256_DIGEST_SIZE];
    uint8_t  em_expected[RSA_BYTES];
    uint8_t  em_recovered[RSA_BYTES];
    bn_t     bn_sig, bn_e, bn_n, bn_em;
    uint32_t diff = 0;
    size_t   i;

    if (!data || !sig || !key_e || !key_n) return -1;
    if (sig_len != RSA_BYTES) return -1;
    if (key_e_len > RSA_BYTES || key_n_len > RSA_BYTES) return -1;

    /* 1. 恢复 EM：em = sig^e mod n */
    bn_from_be(bn_sig, sig,   sig_len);
    bn_from_be(bn_e,   key_e, key_e_len);
    bn_from_be(bn_n,   key_n, key_n_len);
    bn_powmod(bn_em, bn_sig, bn_e, bn_n);
    bn_to_be(bn_em, em_recovered);

    /* 2. 重建期望的 EM */
    sha256(data, data_len, hash);
    memcpy(T, SHA256_DIGESTINFO_PREFIX, 19);
    memcpy(T + 19, hash, SHA256_DIGEST_SIZE);
    pkcs1_v15_em(em_expected, T, sizeof(T));

    /* 3. 常数时间比较 */
    for (i = 0; i < RSA_BYTES; i++)
        diff |= em_recovered[i] ^ em_expected[i];

    return (diff == 0) ? 0 : -1;
}

/* =========================================================
 * 模块五: 随机数与密钥生成（调用 Windows CryptGenRandom）
 * ========================================================= */
#include <wincrypt.h>
#pragma comment(lib, "advapi32.lib")

int crypto_random_bytes(uint8_t *buf, size_t len) {
    HCRYPTPROV hProv = 0;
    BOOL ok;
    if (!buf || len == 0) return -1;
    if (!CryptAcquireContextW(&hProv, NULL, NULL,
                              PROV_RSA_FULL,
                              CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
        return -1;
    ok = CryptGenRandom(hProv, (DWORD)len, buf);
    CryptReleaseContext(hProv, 0);
    return ok ? 0 : -1;
}

int crypto_gen_des_key(uint8_t key[DES_KEY_LEN]) {
    return crypto_random_bytes(key, DES_KEY_LEN);
}

int crypto_gen_nonce64(uint64_t *nonce) {
    return crypto_random_bytes((uint8_t *)nonce, 8);
}

/* =========================================================
 * 模块六: PEM 解析 + RSA 公开 API 包装
 *   支持的 PEM 标签:
 *     公钥: "PUBLIC KEY"      → X.509 SubjectPublicKeyInfo (SPKI)
 *           "RSA PUBLIC KEY"  → PKCS#1 RSAPublicKey
 *     私钥: "RSA PRIVATE KEY" → PKCS#1 RSAPrivateKey
 *
 *   DER/ASN.1 最大缓冲 (2048 字节, 足够 2048-bit RSA 私钥)
 * ========================================================= */

#include <stdio.h>   /* sprintf / snprintf */

#define PEM_DER_MAX  2048u

/* ----- Base64 字符 → 6-bit 值 ----- */
/* 返回 -2=填充'='，-1=非法字符，0-63=合法值 */
static int b64_to_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    if (c == '=') return -2;
    return -1;
}

/*
 * pem_to_der: 从 PEM 字符串中提取名为 label 的块，Base64 解码为 DER
 * 返回 0 成功，-1 失败
 */
static int pem_to_der(const char *pem,
                      const char *label,
                      uint8_t    *der,
                      size_t     *der_len,
                      size_t      der_max)
{
    char begin_buf[96], end_buf[96];
    const char *p, *body_end;
    size_t out = 0;
    int group, bits;

    if (!pem || !label || !der || !der_len) return -1;

    strcpy(begin_buf, "-----BEGIN ");
    strcat(begin_buf, label);
    strcat(begin_buf, "-----");
    strcpy(end_buf, "-----END ");
    strcat(end_buf, label);
    strcat(end_buf, "-----");

    p = strstr(pem, begin_buf);
    if (!p) return -1;
    p += strlen(begin_buf);
    while (*p == '\r' || *p == '\n') p++;

    body_end = strstr(p, end_buf);
    if (!body_end) return -1;

    /* Base64 解码：每 4 个 6-bit 值 → 3 字节 */
    group = 0;
    bits  = 0;
    while (p < body_end) {
        int v = b64_to_val((unsigned char)*p++);
        if (v == -1) continue;   /* 换行/空格，跳过 */
        if (v == -2) break;      /* '=' 填充，结束 */
        group = (group << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out >= der_max) return -1;
            der[out++] = (uint8_t)((group >> bits) & 0xFF);
        }
    }

    *der_len = out;
    return 0;
}

/* ----- DER 解析工具函数 ----- */

/*
 * der_read_len: 读取 BER/DER 长度字段
 * *off 指向长度字节起始，调用后更新为 Value 起始
 * 返回 Value 长度，(size_t)-1 表示出错
 */
static size_t der_read_len(const uint8_t *buf, size_t buf_len, size_t *off)
{
    uint8_t first;
    int     n, i;
    size_t  len;

    if (*off >= buf_len) return (size_t)-1;
    first = buf[(*off)++];
    if (first < 0x80) return (size_t)first;    /* 短格式 */

    n = (int)(first & 0x7Fu);
    if (n == 0 || n > 4 || *off + (size_t)n > buf_len) return (size_t)-1;
    len = 0;
    for (i = 0; i < n; i++) len = (len << 8) | buf[(*off)++];
    return len;
}

/*
 * der_enter_seq: 检查并进入 SEQUENCE（tag 0x30）
 * *off 指向 SEQUENCE tag，调用后更新为 SEQUENCE 内容起始
 * *seq_len 设为内容字节数
 */
static int der_enter_seq(const uint8_t *buf, size_t buf_len,
                         size_t *off, size_t *seq_len)
{
    if (*off >= buf_len || buf[*off] != 0x30) return -1;
    (*off)++;
    *seq_len = der_read_len(buf, buf_len, off);
    return (*seq_len == (size_t)-1) ? -1 : 0;
}

/*
 * der_skip_tlv: 跳过一个任意 TLV
 * *off 指向 tag 字节，调用后更新为下一个 TLV 起始
 */
static int der_skip_tlv(const uint8_t *buf, size_t buf_len, size_t *off)
{
    size_t len;
    if (*off >= buf_len) return -1;
    (*off)++;                              /* skip tag */
    len = der_read_len(buf, buf_len, off);
    if (len == (size_t)-1 || *off + len > buf_len) return -1;
    *off += len;
    return 0;
}

/*
 * der_read_int: 从 INTEGER (tag 0x02) 中提取大端字节到 out
 *   跳过前导 0x00（DER 正整数符号位字节），确保 out_len <= out_max
 *   *off 指向 INTEGER tag，调用后更新为下一个 TLV 起始
 */
static int der_read_int(const uint8_t *buf, size_t buf_len, size_t *off,
                        uint8_t *out, size_t out_max, size_t *out_len)
{
    size_t val_start, int_len, skip;

    if (*off >= buf_len || buf[*off] != 0x02) return -1;
    (*off)++;

    int_len = der_read_len(buf, buf_len, off);
    if (int_len == (size_t)-1 || *off + int_len > buf_len) return -1;

    val_start = *off;
    /* 跳过前导 0x00（保留至少 1 字节） */
    skip = 0;
    while (skip < int_len - 1 && buf[val_start + skip] == 0x00) skip++;

    int_len   -= skip;
    val_start += skip;

    if (int_len > out_max) return -1;
    memcpy(out, buf + val_start, int_len);
    *out_len = int_len;
    *off     = val_start + int_len;  /* == 原 off + skip + int_len_剩余 */
    return 0;
}

/* ----- 公钥 PEM → (n, e) ----- */

/*
 * 支持两种格式:
 *   a) "BEGIN PUBLIC KEY"     → X.509 SubjectPublicKeyInfo
 *   b) "BEGIN RSA PUBLIC KEY" → PKCS#1 RSAPublicKey
 *
 * n_out: 缓冲 RSA_BYTES 字节，n_len: 实际长度
 * e_out: 缓冲 4 字节，e_len: 实际长度
 */
static int pem_extract_pubkey_ne(const char *pem,
                                 uint8_t n_out[RSA_BYTES], size_t *n_len,
                                 uint8_t e_out[4],         size_t *e_len)
{
    uint8_t der[PEM_DER_MAX];
    size_t  der_len = 0;
    size_t  off = 0, seq_len;

    /* 优先尝试 SPKI (BEGIN PUBLIC KEY) */
    if (pem_to_der(pem, "PUBLIC KEY", der, &der_len, sizeof(der)) == 0) {
        /*
         * SEQUENCE {                            -- 外层 SEQ
         *   SEQUENCE { OID ... NULL }           -- 算法标识
         *   BIT STRING {                        -- 载荷
         *     0x00                              -- unused_bits
         *     SEQUENCE { INTEGER n INTEGER e }  -- RSAPublicKey
         *   }
         * }
         */
        if (der_enter_seq(der, der_len, &off, &seq_len) != 0) return -1;
        /* 跳过算法标识 SEQUENCE */
        if (der_skip_tlv(der, der_len, &off) != 0) return -1;
        /* BIT STRING: tag=0x03 */
        if (off >= der_len || der[off] != 0x03) return -1;
        off++;
        {
            size_t bs_len = der_read_len(der, der_len, &off);
            if (bs_len == (size_t)-1 || off >= der_len) return -1;
            off++;  /* 跳过 unused_bits = 0x00 */
        }
        /* 进入内层 RSAPublicKey SEQUENCE */
        if (der_enter_seq(der, der_len, &off, &seq_len) != 0) return -1;

    } else if (pem_to_der(pem, "RSA PUBLIC KEY", der, &der_len, sizeof(der)) == 0) {
        /* PKCS#1 RSAPublicKey: SEQUENCE { INTEGER n INTEGER e } */
        if (der_enter_seq(der, der_len, &off, &seq_len) != 0) return -1;

    } else {
        return -1;  /* 不支持的格式 */
    }

    if (der_read_int(der, der_len, &off, n_out, RSA_BYTES, n_len) != 0) return -1;
    if (der_read_int(der, der_len, &off, e_out, 4,         e_len) != 0) return -1;
    return 0;
}

/* ----- 私钥 PEM → (n, d) ----- */

/*
 * 支持格式: "BEGIN RSA PRIVATE KEY" → PKCS#1 RSAPrivateKey
 * 结构: SEQUENCE { version n e d p q dp dq qInv }
 * 只提取 n 和 d（签名只需要 d, n）
 */
static int pem_extract_privkey_nd(const char *pem,
                                  uint8_t n_out[RSA_BYTES], size_t *n_len,
                                  uint8_t d_out[RSA_BYTES], size_t *d_len)
{
    uint8_t der[PEM_DER_MAX];
    size_t  der_len = 0;
    size_t  off = 0, seq_len;
    uint8_t dummy[4];
    size_t  dummy_len;

    if (pem_to_der(pem, "RSA PRIVATE KEY", der, &der_len, sizeof(der)) != 0) return -1;
    if (der_enter_seq(der, der_len, &off, &seq_len) != 0) return -1;

    /* version (INTEGER 0) */
    if (der_read_int(der, der_len, &off, dummy, sizeof(dummy), &dummy_len) != 0) return -1;
    /* n */
    if (der_read_int(der, der_len, &off, n_out, RSA_BYTES, n_len) != 0) return -1;
    /* e (skip) */
    if (der_skip_tlv(der, der_len, &off) != 0) return -1;
    /* d */
    if (der_read_int(der, der_len, &off, d_out, RSA_BYTES, d_len) != 0) return -1;
    return 0;
}

/* ----- 公开 API ----- */

/*
 * rsa_sign_sha256: 用 PEM 私钥对消息签名 (PKCS#1 v1.5 + SHA-256)
 *   pem_key:      "-----BEGIN RSA PRIVATE KEY-----..." (PKCS#1)
 *   sig_buf_size: 缓冲区大小，须 >= RSA_BYTES (256)
 *   sig_len:      输出实际签名长度（固定 RSA_BYTES）
 *   返回 0 成功，-1 失败
 */
int rsa_sign_sha256(const uint8_t *msg,      size_t msg_len,
                    const char    *pem_key,
                    uint8_t       *sig_buf,  size_t sig_buf_size,
                    size_t        *sig_len)
{
    uint8_t n[RSA_BYTES], d[RSA_BYTES];
    size_t  n_len, d_len, tmp_len;
    int     ret;

    if (!msg || !pem_key || !sig_buf || !sig_len) return -1;
    if (sig_buf_size < RSA_BYTES) return -1;

    if (pem_extract_privkey_nd(pem_key, n, &n_len, d, &d_len) != 0) return -1;

    tmp_len = sig_buf_size;   /* rsa_sign_raw 要求 *sig_len >= RSA_BYTES */
    ret = rsa_sign_raw(msg, msg_len, d, d_len, n, n_len, sig_buf, &tmp_len);
    *sig_len = tmp_len;

    SecureZeroMemory(d, sizeof(d));
    SecureZeroMemory(n, sizeof(n));
    return ret;
}

/*
 * rsa_verify_sha256: 用 PEM 公钥验证签名 (PKCS#1 v1.5 + SHA-256)
 *   pem_pubkey: "-----BEGIN PUBLIC KEY-----..." (SPKI)
 *               或 "-----BEGIN RSA PUBLIC KEY-----..." (PKCS#1)
 *   返回 0 验签通过，-1 失败
 */
int rsa_verify_sha256(const uint8_t *msg,      size_t msg_len,
                      const char    *pem_pubkey,
                      const uint8_t *sig,      size_t sig_len)
{
    uint8_t n[RSA_BYTES], e[4];
    size_t  n_len, e_len;

    if (!msg || !pem_pubkey || !sig) return -1;
    if (pem_extract_pubkey_ne(pem_pubkey, n, &n_len, e, &e_len) != 0) return -1;
    return rsa_verify_raw(msg, msg_len, sig, sig_len, e, e_len, n, n_len);
}
