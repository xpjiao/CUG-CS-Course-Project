// Author: Xipeng Jiao (Student ID: *234)
// School of Computer Science, China University of Geosciences (Wuhan)
// Project: Distributed Kerberos+RSA Bank Transfer System
//
// common/protocol.cpp  —  协议核心实现
//   - PacketHeader 初始化与字节序转换
//   - TLV 编码 / 解码 / 查找
//   - HMAC-SHA256 完整性标签计算与验证

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <string.h>
#include <assert.h>

#include "../common/protocol.h"
#include "../common/crypto.h"   /* hmac_sha256() */

/* =========================================================
 * 内部辅助：当前 Unix 毫秒时间戳
 * ========================================================= */
static uint64_t get_timestamp_ms(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    /* FILETIME epoch: 1601-01-01; Unix epoch: 1970-01-01
     * 差值 = 116444736000000000 个 100ns 单位 */
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    t -= 116444736000000000ULL;
    return t / 10000ULL;   /* 100ns → ms */
}

/* =========================================================
 * PacketHeader 初始化
 * ========================================================= */
void packet_header_init(PacketHeader *hdr) {
    assert(hdr != NULL);
    memset(hdr, 0, sizeof(PacketHeader));
    hdr->magic         = KR_MAGIC;           /* 主机序，发送前 hton */
    hdr->version       = KR_VERSION;
    hdr->header_length = KR_HEADER_LENGTH;
    hdr->session_id    = KR_SESSION_ID_INIT;
    hdr->timestamp_ms  = get_timestamp_ms();
    /* integrity_tag 已由 memset 清零 */
}

/* =========================================================
 * 字节序转换（整包发送前调用 hton，接收后调用 ntoh）
 * ========================================================= */
void packet_header_hton(PacketHeader *hdr) {
    assert(hdr != NULL);
    hdr->magic        = htons(hdr->magic);
    hdr->flags        = htons(hdr->flags);
    hdr->sequence_no  = htonl(hdr->sequence_no);
    hdr->session_id   = htonl(hdr->session_id);
    hdr->timestamp_ms = htonll(hdr->timestamp_ms);
    hdr->nonce        = htonll(hdr->nonce);
    hdr->src_node_id  = htons(hdr->src_node_id);
    hdr->dst_node_id  = htons(hdr->dst_node_id);
    hdr->total_length = htonl(hdr->total_length);
}

void packet_header_ntoh(PacketHeader *hdr) {
    assert(hdr != NULL);
    hdr->magic        = ntohs(hdr->magic);
    hdr->flags        = ntohs(hdr->flags);
    hdr->sequence_no  = ntohl(hdr->sequence_no);
    hdr->session_id   = ntohl(hdr->session_id);
    hdr->timestamp_ms = ntohll(hdr->timestamp_ms);
    hdr->nonce        = ntohll(hdr->nonce);
    hdr->src_node_id  = ntohs(hdr->src_node_id);
    hdr->dst_node_id  = ntohs(hdr->dst_node_id);
    hdr->total_length = ntohl(hdr->total_length);
}

/* =========================================================
 * TLV 编码
 * ========================================================= */
int tlv_encode(const TLV *fields, int count,
               uint8_t *out_buf, size_t buf_size, size_t *out_len) {
    size_t pos = 0;
    int i;

    assert(fields != NULL);
    assert(out_buf != NULL);
    assert(out_len != NULL);

    for (i = 0; i < count; i++) {
        uint32_t len_net;
        size_t needed = TLV_HEADER_SIZE + (size_t)fields[i].length;

        if (pos + needed > buf_size) {
            return -1;   /* 缓冲区不足 */
        }

        /* Type (1 B) */
        out_buf[pos++] = fields[i].type;

        /* Length (4 B, 大端序) */
        len_net = htonl(fields[i].length);
        memcpy(out_buf + pos, &len_net, 4);
        pos += 4;

        /* Value */
        if (fields[i].length > 0 && fields[i].value != NULL) {
            memcpy(out_buf + pos, fields[i].value, fields[i].length);
        }
        pos += fields[i].length;
    }

    *out_len = pos;
    return 0;
}

/* =========================================================
 * TLV 解码（零拷贝：value 指针直接指向 buf 内部）
 * ========================================================= */
int tlv_decode(const uint8_t *buf, size_t buf_len,
               TLV *out_fields, int max_fields, int *out_count) {
    size_t pos = 0;
    int    n   = 0;

    assert(buf       != NULL);
    assert(out_fields != NULL);
    assert(out_count  != NULL);

    *out_count = 0;

    while (pos < buf_len) {
        uint32_t vlen;

        /* 必须至少有 5 字节的 Type+Length */
        if (pos + TLV_HEADER_SIZE > buf_len) {
            return -1;
        }
        if (n >= max_fields) {
            return -1;   /* 字段数超出调用者分配的数组 */
        }

        out_fields[n].type = buf[pos++];

        memcpy(&vlen, buf + pos, 4);
        out_fields[n].length = ntohl(vlen);
        pos += 4;

        /* Value 边界检查 */
        if (pos + (size_t)out_fields[n].length > buf_len) {
            return -1;   /* Length 越界 */
        }

        /* 零拷贝：直接指向原始缓冲区 */
        out_fields[n].value = (uint8_t *)(buf + pos);
        pos += out_fields[n].length;
        n++;
    }

    *out_count = n;
    return 0;
}

/* =========================================================
 * TLV 查找：按 type 返回第一个匹配的 TLV 指针
 * ========================================================= */
const TLV *tlv_find(const TLV *fields, int count, uint8_t type) {
    int i;
    for (i = 0; i < count; i++) {
        if (fields[i].type == type) {
            return &fields[i];
        }
    }
    return NULL;
}

/* =========================================================
 * HMAC-SHA256 完整性标签计算
 *
 *   计算顺序（不能改变）：
 *   1. 将 hdr->integrity_tag 清零
 *   2. 对 (Header || Body) 整包计算 HMAC-SHA256
 *   3. 取前 INTEGRITY_TAG_LEN 字节写回 hdr->integrity_tag
 *
 *   注意：调用前 hdr 字段应已转为网络序（即已 hton）
 * ========================================================= */
int packet_compute_integrity_tag(PacketHeader *hdr,
                                 const uint8_t *body, size_t body_len,
                                 const uint8_t *key,  size_t key_len) {
    uint8_t  hmac_full[32];   /* SHA-256 输出 32 字节 */
    uint8_t *pkt;
    size_t   pkt_len;

    assert(hdr != NULL);
    assert(key != NULL && key_len > 0);

    /* Step 1: 清零 Integrity_Tag */
    memset(hdr->integrity_tag, 0, INTEGRITY_TAG_LEN);

    /* Step 2: 拼接整包计算 HMAC
     *   为避免额外堆分配，分两段传入：先 Header，再 Body
     *   hmac_sha256_iov 在 crypto.h 中声明 */
    pkt_len = KR_HEADER_LENGTH + body_len;
    pkt     = (uint8_t *)hdr;

    /* 利用 crypto 模块的两段式 HMAC 接口 */
    {
        const uint8_t *segments[2];
        size_t         lengths[2];
        segments[0] = pkt;
        lengths[0]  = KR_HEADER_LENGTH;
        segments[1] = body;
        lengths[1]  = body_len;
        if (hmac_sha256_iov(key, key_len,
                            segments, lengths,
                            (body_len > 0) ? 2 : 1,
                            hmac_full) != 0) {
            return -1;
        }
    }

    /* Step 3: 回填前 16 字节 */
    memcpy(hdr->integrity_tag, hmac_full, INTEGRITY_TAG_LEN);
    return 0;
}

/* =========================================================
 * HMAC-SHA256 完整性标签验证
 * ========================================================= */
int packet_verify_integrity_tag(const PacketHeader *hdr,
                                const uint8_t *body, size_t body_len,
                                const uint8_t *key,  size_t key_len) {
    PacketHeader tmp_hdr;
    uint8_t      expected[INTEGRITY_TAG_LEN];

    assert(hdr != NULL);
    assert(key != NULL && key_len > 0);

    /* 复制一份 header 用于重新计算（不修改原始数据） */
    memcpy(&tmp_hdr, hdr, sizeof(PacketHeader));

    if (packet_compute_integrity_tag(&tmp_hdr, body, body_len,
                                     key, key_len) != 0) {
        return -1;
    }
    memcpy(expected, tmp_hdr.integrity_tag, INTEGRITY_TAG_LEN);

    /* 定时安全比较，防止时序攻击 */
    {
        uint8_t diff = 0;
        int i;
        for (i = 0; i < INTEGRITY_TAG_LEN; i++) {
            diff |= (expected[i] ^ hdr->integrity_tag[i]);
        }
        return (diff == 0) ? 0 : -1;
    }
}
