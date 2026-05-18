// Author: Xipeng Jiao (Student ID: *234)
// School of Computer Science, China University of Geosciences (Wuhan)
// Project: Distributed Kerberos+RSA Bank Transfer System
//
// common/protocol.h  —  协议核心头文件
//   - 64 字节 PacketHeader 结构体（#pragma pack(push,1)）
//   - Message_Type / CryptoSuite / ErrorCode / Flags 枚举
//   - Ticket_tgs / Ticket_v / Authenticator_ctgs / Authenticator 结构体
//   - TLV 结构体与类型常量
//   - tlv_encode / tlv_decode / 字节序转换辅助函数声明
//
// 依赖：winsock2.h（Windows 字节序函数 htonl/ntohl/htons/ntohs）
// 路径规则：其他模块 #include "../common/protocol.h"

#ifndef KERBEROS_BANK_PROTOCOL_H
#define KERBEROS_BANK_PROTOCOL_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>   /* htonl / ntohl / htons / ntohs */
#include <stdint.h>
#include <stddef.h>     /* size_t */

/* htonll / ntohll 兼容：MSVC 有内置定义，MinGW/GCC 需要手工实现 */
#if !defined(htonll) && !defined(ntohll)
#  if defined(_MSC_VER)
#    include <stdlib.h>
#    define htonll(x) _byteswap_uint64(x)
#    define ntohll(x) _byteswap_uint64(x)
#  elif defined(__GNUC__) || defined(__clang__)
     static __inline uint64_t htonll(uint64_t v) { return __builtin_bswap64(v); }
     static __inline uint64_t ntohll(uint64_t v) { return __builtin_bswap64(v); }
#  else
#    error "htonll / ntohll not available on this platform"
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================
 * 协议常量
 * ========================================================= */

#define KR_MAGIC            0x4B52u   /* 'K','R' 大端 2 字节魔数 */
#define KR_VERSION          0x01u
#define KR_HEADER_LENGTH    64u
#define KR_SESSION_ID_INIT  0x00000000u  /* Step 1–3 固定值 */

/* DES-CBC 块大小与密钥大小 */
#define DES_BLOCK_SIZE      8u
#define DES_KEY_SIZE        8u

/* Integrity_Tag 截断长度（HMAC-SHA256 前 16 字节） */
#define INTEGRITY_TAG_LEN   16u

/* =========================================================
 * Message_Type 枚举
 * ========================================================= */
typedef enum {
    MSG_AS_REQ  = 0x01,   /* Client → AS：申请 TGT */
    MSG_AS_REP  = 0x02,   /* AS → Client：TGT + Kctgs */
    MSG_TGS_REQ = 0x03,   /* Client → TGS：申请 Ticket_v */
    MSG_TGS_REP = 0x04,   /* TGS → Client：Ticket_v + Kcv + Session_ID */
    MSG_V_REQ   = 0x05,   /* Client → V：转账请求 */
    MSG_V_REP   = 0x06,   /* V → Client：认证结果 + 转账结果 */
    MSG_ERR_REP = 0x7F    /* 错误响应 */
} MessageType;

/* =========================================================
 * CryptoSuite 枚举
 * ========================================================= */
typedef enum {
    SUITE_RSA_DES_HMAC    = 0x01,  /* RSA + DES-CBC + HMAC-SHA256（课设默认，全自实现） */
    SUITE_RSA_AES_HMAC    = 0x11   /* RSA-2048 + AES-256-CBC + HMAC-SHA256（可选扩展） */
} CryptoSuite;

/* =========================================================
 * Flags 字段位掩码（16 位大端序，在 Header 中存储前须 htons）
 * ========================================================= */
#define FLAGS_AUTH_MODE_MASK    0xF000u  /* Bits[15:12] */
#define FLAGS_AUTH_KERBEROS     0x1000u  /* Auth_Mode = 0x1 */
#define FLAGS_AUTH_KRB_RSA      0x2000u  /* Auth_Mode = 0x2 (Kerberos+RSA 签名) */
#define FLAGS_NEED_ACK          0x0800u  /* Bit[11]: 要求服务端确认回执 */
#define FLAGS_HAS_CERT          0x0400u  /* Bit[10]: Body 含完整证书文件 */
#define FLAGS_REPLAY_STRICT     0x0200u  /* Bit[9]:  时间戳偏差超 ±60s 立即拒绝 */
/* Bits[8:0] 保留，发送方置 0 */

/* =========================================================
 * 统一错误码
 * ========================================================= */
typedef enum {
    ERR_BAD_MAGIC              = 0x01,
    ERR_BAD_VERSION            = 0x02,
    ERR_BAD_LENGTH             = 0x03,
    ERR_HMAC_FAIL              = 0x04,
    ERR_TICKET_DECRYPT_FAIL    = 0x05,
    ERR_TICKET_EXPIRED         = 0x06,
    ERR_REPLAY_DETECTED        = 0x07,
    ERR_CERT_INVALID           = 0x08,
    ERR_SIGNATURE_INVALID      = 0x09,
    ERR_SERVICE_MISMATCH       = 0x0A,
    ERR_AUTH_MISMATCH          = 0x0B,
    ERR_SESSION_MISMATCH       = 0x0C,
    ERR_DUPLICATE_TXN_CONFLICT = 0x0D
} ErrorCode;

/* =========================================================
 * TLV Type 常量
 *   0x01 — 标识类字段（Client_ID / TGS_ID / Service_ID）
 *   0x02 — 时间戳 / 生命周期
 *   0x03 — Nonce
 *   0x10 — Ticket_tgs / Encrypted_AS_Block / Encrypted_TGS_Block
 *   0x11 — Ticket_v
 *   0x12 — Authenticator（ctgs 阶段与业务阶段共用）
 *   0x13 — Encrypted_Biz_Block
 *   0x14 — Encrypted_V_Result
 *   0x20 — Client_Cert_ID
 * ========================================================= */
#define TLV_ID               0x01u
#define TLV_TIMESTAMP        0x02u
#define TLV_NONCE            0x03u
#define TLV_TICKET_TGS       0x10u   /* 也用于 Encrypted_AS/TGS_Block */
#define TLV_TICKET_V         0x11u
#define TLV_AUTHENTICATOR    0x12u
#define TLV_ENC_BIZ_BLOCK    0x13u
#define TLV_ENC_V_RESULT     0x14u
#define TLV_CLIENT_CERT_ID   0x20u

/* =========================================================
 * TLV 编码结构
 *   在网络字节流中格式为：
 *     Type   (1 Byte)
 *     Length (4 Byte, 大端序) — 仅 Value 的长度，不含 Type/Length 自身
 *     Value  (Length Byte)
 * ========================================================= */
#define TLV_HEADER_SIZE  5u   /* 1(Type) + 4(Length) */

typedef struct {
    uint8_t  type;
    uint32_t length;      /* 主机字节序，编码时须转 htonl */
    uint8_t *value;       /* 指向外部 buffer，不由本结构体管理内存 */
} TLV;

/* =========================================================
 * 64 字节 PacketHeader
 *   所有多字节字段在线上使用大端序（发送前 htonX，接收后 ntohX）
 * ========================================================= */
#pragma pack(push, 1)
typedef struct {
    /* 偏移  0 */ uint16_t magic;            /* 固定 0x4B52 */
    /* 偏移  2 */ uint8_t  version;          /* 固定 0x01 */
    /* 偏移  3 */ uint8_t  header_length;    /* 固定 64 */
    /* 偏移  4 */ uint8_t  message_type;     /* MessageType */
    /* 偏移  5 */ uint8_t  crypto_suite;     /* CryptoSuite */
    /* 偏移  6 */ uint16_t flags;            /* Flags 位字段 */
    /* 偏移  8 */ uint32_t sequence_no;      /* 单调递增联调序号 */
    /* 偏移 12 */ uint32_t session_id;       /* Step 1-3 固定 0 */
    /* 偏移 16 */ uint64_t timestamp_ms;     /* Unix 毫秒时间戳 */
    /* 偏移 24 */ uint64_t nonce;            /* Header 随机数 */
    /* 偏移 32 */ uint16_t src_node_id;      /* 源节点编号 */
    /* 偏移 34 */ uint16_t dst_node_id;      /* 目标节点编号 */
    /* 偏移 36 */ uint32_t total_length;     /* 整包字节数 */
    /* 偏移 40 */ uint8_t  reserved[8];      /* 预留，发送方置 0 */
    /* 偏移 48 */ uint8_t  integrity_tag[INTEGRITY_TAG_LEN]; /* HMAC-SHA256 前 128bit */
    /* 偏移 64 — Body 紧随其后 */
} PacketHeader;
#pragma pack(pop)

/* 编译期断言：保证结构体恰好 64 字节 */
typedef char _static_assert_header_size[
    (sizeof(PacketHeader) == KR_HEADER_LENGTH) ? 1 : -1];

/* =========================================================
 * Ticket_tgs  — 由 Ktgs 保护，Client 无法解密
 *   字段顺序：Kctgs | ID_C | AD_C | ID_tgs | TS_2 | Lifetime_2
 * ========================================================= */
#pragma pack(push, 1)
typedef struct {
    uint8_t  kctgs[DES_KEY_SIZE];  /* Client-TGS 会话密钥 (8 B) */
    uint8_t  id_c[16];             /* 客户端 ID */
    uint8_t  ad_c[32];             /* 客户端规范 IP:Port（取自 nodes.conf） */
    uint8_t  id_tgs[16];           /* TGS 节点 ID */
    uint64_t ts_2;                 /* 票据签发时间戳（毫秒，大端序） */
    uint32_t lifetime_2;           /* 有效时长（秒，大端序） */
} Ticket_tgs;
#pragma pack(pop)

/* =========================================================
 * Ticket_v  — 由 Kv 保护，V 可独立解密
 *   字段顺序：Kcv | Session_ID | ID_C | AD_C | ID_V | TS_4 | Lifetime_4
 * ========================================================= */
#pragma pack(push, 1)
typedef struct {
    uint8_t  kcv[DES_KEY_SIZE];    /* Client-V 会话密钥 (8 B) */
    uint32_t session_id;           /* 由 TGS 分配的会话 ID（大端序） */
    uint8_t  id_c[16];             /* 客户端 ID */
    uint8_t  ad_c[32];             /* 客户端规范 IP:Port */
    uint8_t  id_v[16];             /* V 服务节点 ID */
    uint64_t ts_4;                 /* 票据签发时间戳（毫秒，大端序） */
    uint32_t lifetime_4;           /* 有效时长（秒，大端序） */
} Ticket_v;
#pragma pack(pop)

/* =========================================================
 * Authenticator_ctgs  — TGS 阶段认证器，由 Kctgs 保护
 *   字段顺序：ID_C | AD_C | TS_3 | Nonce_C3
 * ========================================================= */
#pragma pack(push, 1)
typedef struct {
    uint8_t  id_c[16];
    uint8_t  ad_c[32];
    uint64_t ts_3;         /* 客户端当前时间戳（毫秒，大端序） */
    uint64_t nonce_c3;     /* 防重放随机数（大端序） */
} Authenticator_ctgs;
#pragma pack(pop)

/* =========================================================
 * Authenticator  — 业务阶段认证器，由 Kcv 保护
 *   字段顺序：ID_C | AD_C | TS_5 | Nonce_C5
 * ========================================================= */
#pragma pack(push, 1)
typedef struct {
    uint8_t  id_c[16];
    uint8_t  ad_c[32];
    uint64_t ts_5;         /* 客户端当前时间戳（毫秒，大端序） */
    uint64_t nonce_c5;     /* 防重放随机数（大端序） */
} Authenticator;
#pragma pack(pop)

/* =========================================================
 * TransferPlain  — V 阶段业务明文（客户端→V 的转账请求核心字段）
 *   客户端将此结构体序列化（packed binary）后追加 RSA 签名，
 *   整体用 Kcv DES-CBC 加密成 Encrypted_Biz_Block。
 *   所有多字节数值字段使用大端序。
 * ========================================================= */
#pragma pack(push, 1)
typedef struct {
    char     txn_id[32];        /* 全局唯一交易 ID（32 字节 hex ASCII） */
    char     client_id[16];     /* 客户端 ID */
    char     from_account[32];  /* 转出账号 */
    char     to_account[32];    /* 转入账号 */
    char     amount[16];        /* 金额字符串（固定两位小数，如 "1000.00"）*/
    char     currency[3];       /* 币种代码，如 "CNY" */
    char     purpose[64];       /* 交易备注 */
    uint64_t timestamp_ms;      /* 毫秒时间戳（大端序） */
    uint64_t nonce_biz;         /* 业务防重放随机数（大端序） */
    char     operator_id[16];   /* 操作员 ID */
} TransferPlain;
#pragma pack(pop)

/* =========================================================
 * PacketHeader 初始化辅助
 *   填充固定字段（Magic / Version / Header_Length / Integrity_Tag=0）
 *   调用者还须填写 message_type / flags / session_id / src / dst 等
 * ========================================================= */
void packet_header_init(PacketHeader *hdr);

/* =========================================================
 * 字节序转换辅助（64 位）
 *   htonll / ntohll 由 <winsock2.h> 提供（inline），此处不再重复声明。
 * ========================================================= */

/* Header 所有多字节字段转为网络序（发送前调用） */
void packet_header_hton(PacketHeader *hdr);

/* Header 所有多字节字段转为主机序（接收后调用） */
void packet_header_ntoh(PacketHeader *hdr);

/* =========================================================
 * TLV 编解码
 *
 * tlv_encode：将 fields[count] 依次编码写入 out_buf
 *   out_buf   — 调用者提供的目标缓冲区
 *   buf_size  — 缓冲区容量（字节）
 *   out_len   — 编码后实际字节数
 *   返回值：0=成功，-1=缓冲区不足
 *
 * tlv_decode：从 buf 解析出至多 max_fields 个 TLV
 *   buf       — 待解析字节流
 *   buf_len   — 字节流长度
 *   out_fields — 输出数组，value 指针直接指向 buf 内部（零拷贝）
 *   out_count  — 实际解析出的 TLV 数量
 *   返回值：0=成功，-1=格式错误或越界
 * ========================================================= */
int tlv_encode(const TLV *fields, int count,
               uint8_t *out_buf, size_t buf_size, size_t *out_len);

int tlv_decode(const uint8_t *buf, size_t buf_len,
               TLV *out_fields, int max_fields, int *out_count);

/* 按 type 在已解析的 TLV 数组中查找第一个匹配项，未找到返回 NULL */
const TLV *tlv_find(const TLV *fields, int count, uint8_t type);

/* =========================================================
 * HMAC-SHA256 完整性标签
 *
 * packet_compute_integrity_tag：
 *   对整个 (header || body) 计算 HMAC-SHA256，
 *   操作前自动将 hdr->integrity_tag 清零，计算后写回前 16 字节
 *
 *   hdr       — 完整 PacketHeader（字段已转网络序）
 *   body      — Body 起始指针（可为 NULL，body_len=0 时）
 *   body_len  — Body 字节数
 *   key       — HMAC 密钥（8 字节 DES 会话密钥 或 Kc/Ktgs/Kv）
 *   key_len   — 密钥字节数
 *   返回值：0=成功，-1=失败
 *
 * packet_verify_integrity_tag：
 *   验证 hdr->integrity_tag 是否正确
 *   返回值：0=通过，-1=失败
 * ========================================================= */
int packet_compute_integrity_tag(PacketHeader *hdr,
                                 const uint8_t *body, size_t body_len,
                                 const uint8_t *key,  size_t key_len);

int packet_verify_integrity_tag(const PacketHeader *hdr,
                                const uint8_t *body, size_t body_len,
                                const uint8_t *key,  size_t key_len);

#ifdef __cplusplus
}
#endif

#endif /* KERBEROS_BANK_PROTOCOL_H */
