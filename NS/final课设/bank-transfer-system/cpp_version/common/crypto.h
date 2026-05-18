// Author: Xipeng Jiao (Student ID: *234)
// School of Computer Science, China University of Geosciences (Wuhan)
// Project: Distributed Kerberos+RSA Bank Transfer System
//
// common/crypto.h  —  加密模块公共接口
//   全部算法自实现（课设要求，不调用 OpenSSL 高层 API）：
//     - SHA-256（基础哈希，HMAC 依赖它）
//     - HMAC-SHA256（单段 / 多段 iov 接口）
//     - DES-CBC + PKCS#7 填充（加密 / 解密）
//     - RSA PKCS#1 v1.5（签名 / 验签，密钥 1024/2048 bit）
//     - 安全随机数生成（使用 BCrypt 或 CryptGenRandom）
//     - DES 会话密钥生成工具函数
//
//  头文件不依赖任何第三方库；实现见 crypto.cpp

#ifndef KERBEROS_BANK_CRYPTO_H
#define KERBEROS_BANK_CRYPTO_H

#include <stdint.h>
#include <stddef.h>   /* size_t */

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================
 * SHA-256
 * ========================================================= */

#define SHA256_DIGEST_SIZE  32u   /* 字节 */

typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t  buffer[64];
    uint32_t buf_len;
} SHA256_CTX;

void sha256_init  (SHA256_CTX *ctx);
void sha256_update(SHA256_CTX *ctx, const uint8_t *data, size_t len);
void sha256_final (SHA256_CTX *ctx, uint8_t digest[SHA256_DIGEST_SIZE]);

/* 一步式接口 */
void sha256(const uint8_t *data, size_t len, uint8_t digest[SHA256_DIGEST_SIZE]);

/* =========================================================
 * HMAC-SHA256
 * ========================================================= */

typedef struct {
    SHA256_CTX inner;
    SHA256_CTX outer;
} HMAC_SHA256_CTX;

void hmac_sha256_init  (HMAC_SHA256_CTX *ctx,
                        const uint8_t *key, size_t key_len);
void hmac_sha256_update(HMAC_SHA256_CTX *ctx,
                        const uint8_t *data, size_t len);
void hmac_sha256_final (HMAC_SHA256_CTX *ctx,
                        uint8_t mac[SHA256_DIGEST_SIZE]);

/* 一步式接口 */
int hmac_sha256(const uint8_t *key,  size_t key_len,
                const uint8_t *data, size_t data_len,
                uint8_t mac[SHA256_DIGEST_SIZE]);

/* 多段 iov 接口（供 packet_compute_integrity_tag 使用，避免拼接内存拷贝）
 *   segments[i] / lengths[i] — 第 i 段数据指针与长度
 *   seg_count               — 段数
 *   返回值：0=成功，-1=参数非法                               */
int hmac_sha256_iov(const uint8_t   *key,      size_t key_len,
                    const uint8_t  **segments, const size_t *lengths,
                    int              seg_count,
                    uint8_t          mac[SHA256_DIGEST_SIZE]);

/* =========================================================
 * DES-CBC（标准单密钥 DES，64-bit 块，8 字节密钥）
 *   填充方式：PKCS#7
 *   IV：8 字节，紧跟密文前存储（线上格式：IV || Ciphertext）
 *
 *   des_cbc_encrypt：
 *     plaintext   — 明文；无需预填充，函数内部处理
 *     pt_len      — 明文字节数
 *     key         — 8 字节 DES 密钥
 *     out_buf     — 输出缓冲区（调用者分配；需容纳 IV + 填充后密文）
 *                   所需大小 = 8 + ((pt_len/8)+1)*8
 *     out_buf_size— 缓冲区容量
 *     out_len     — 实际写入字节数（IV 8B + 密文）
 *     返回值：0=成功，-1=缓冲区不足或参数非法
 *
 *   des_cbc_decrypt：
 *     ciphertext  — IV || Ciphertext（out_buf 格式相同）
 *     ct_len      — 密文总长度（含 IV 8B）
 *     key         — 8 字节 DES 密钥
 *     out_buf     — 解密后明文（PKCS#7 填充已去除）
 *     out_buf_size— 缓冲区容量
 *     out_len     — 明文字节数
 *     返回值：0=成功，-1=填充非法或参数错误
 * ========================================================= */

#define DES_KEY_LEN    8u
#define DES_BLOCK_LEN  8u

/* 加密结果所需缓冲区大小宏（含 8 字节 IV） */
#define DES_CBC_ENC_BUF_SIZE(pt_len)  (DES_BLOCK_LEN + (((pt_len) / DES_BLOCK_LEN) + 1) * DES_BLOCK_LEN)

int des_cbc_encrypt(const uint8_t *plaintext,  size_t pt_len,
                    const uint8_t  key[DES_KEY_LEN],
                    uint8_t       *out_buf,     size_t  out_buf_size,
                    size_t        *out_len);

int des_cbc_decrypt(const uint8_t *ciphertext, size_t ct_len,
                    const uint8_t  key[DES_KEY_LEN],
                    uint8_t       *out_buf,     size_t  out_buf_size,
                    size_t        *out_len);

/* =========================================================
 * RSA PKCS#1 v1.5（自实现，支持 1024 / 2048 bit 密钥）
 *
 *   密钥格式：PEM 文件（PKCS#8 私钥 / X.509 公钥）
 *
 *   rsa_sign_sha256：用 SK 对 message 的 SHA-256 哈希做签名
 *     msg        — 原始消息（函数内部自动计算 SHA-256）
 *     msg_len    — 消息长度
 *     pem_key    — PEM 格式私钥（NULL 结尾字符串）
 *     sig_buf    — 签名输出缓冲区（调用者分配，建议 512 字节）
 *     sig_buf_size — 缓冲区容量
 *     sig_len    — 实际签名长度
 *     返回值：0=成功，-1=失败
 *
 *   rsa_verify_sha256：用 PK 验证签名
 *     返回值：0=验签通过，-1=验签失败
 * ========================================================= */

#define RSA_SIG_MAX_LEN  512u   /* 支持最大 4096 bit RSA */

int rsa_sign_sha256(const uint8_t  *msg,      size_t msg_len,
                    const char     *pem_key,
                    uint8_t        *sig_buf,   size_t sig_buf_size,
                    size_t         *sig_len);

int rsa_verify_sha256(const uint8_t *msg,     size_t msg_len,
                      const char    *pem_pubkey,
                      const uint8_t *sig,     size_t sig_len);

/* =========================================================
 * 安全随机数
 *   使用 Windows BCryptGenRandom（FIPS 140-2 合规）
 *
 *   crypto_random_bytes：填充 len 字节强随机数到 buf
 *   返回值：0=成功，-1=系统调用失败
 * ========================================================= */
int crypto_random_bytes(uint8_t *buf, size_t len);

/* 生成随机 8 字节 DES 会话密钥 */
int crypto_gen_des_key(uint8_t key[DES_KEY_LEN]);

/* 生成随机 64 位 Nonce */
int crypto_gen_nonce64(uint64_t *nonce);

#ifdef __cplusplus
}
#endif

#endif /* KERBEROS_BANK_CRYPTO_H */
