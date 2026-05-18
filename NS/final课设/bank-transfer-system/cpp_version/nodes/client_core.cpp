// Author: Xipeng Jiao (Student ID: *234)
// School of Computer Science, China University of Geosciences (Wuhan)
// Project: Distributed Kerberos+RSA Bank Transfer System

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/config.h"
#include "../common/crypto.h"
#include "../common/protocol.h"
#include "client_core.h"

/* ---- Trace 基础设施 ---- */
static ClientTraceFunc g_cli_trace = NULL;
void client_core_set_trace(ClientTraceFunc fn) { g_cli_trace = fn; }

#define CLI_TRACEF(fmt, ...) do { \
    if (g_cli_trace) { \
        char _tb[2048]; \
        snprintf(_tb, sizeof(_tb), fmt, ##__VA_ARGS__); \
        g_cli_trace(_tb); \
    } \
} while(0)

static void cli_trace_hex(const char *label, const uint8_t *data, size_t len) {
    char line[64];
    size_t i, j;
    int n;
    if (!g_cli_trace) return;
    CLI_TRACEF("  %s (%zu B 前缀):\n", label, len);
    for (i = 0; i < len; i += 16) {
        n = 0;
        for (j = i; j < i + 16 && j < len; j++)
            n += snprintf(line + n, sizeof(line) - n, "%02X ", data[j]);
        CLI_TRACEF("    %s\n", line);
    }
}

#pragma comment(lib, "Ws2_32.lib")

#define DEFAULT_CONFIG     "system.cfg"
#define DEFAULT_SERVICE_ID "V"
#define CLIENT_IO_BUF_SIZE 4096

typedef struct {
    SysConfig cfg;
    char client_id[CONFIG_ID_MAX];
    uint8_t kc[DES_KEY_LEN];
    uint8_t kctgs[DES_KEY_LEN];
    uint8_t kcv[DES_KEY_LEN];
    uint32_t session_id;
    uint8_t ticket_tgs[512];
    size_t ticket_tgs_len;
    uint8_t ticket_v[512];
    size_t ticket_v_len;
} ClientContext;

/* ----------------------------------------------------------------
 * 票据缓存（模拟 Kerberos credentials cache）
 *   TGT       有效期 5 分钟  — 缓存后跳过 AS 阶段
 *   服务票据   有效期 2 分钟  — 缓存后跳过 AS + TGS 阶段
 * ---------------------------------------------------------------- */
#define TGT_LIFETIME_MS      (5ULL * 60 * 1000)
#define SVC_TICKET_LIFETIME_MS (2ULL * 60 * 1000)

typedef struct {
    char     client_id[CONFIG_ID_MAX];
    uint8_t  kctgs[DES_KEY_LEN];
    uint8_t  ticket_tgs[512];
    size_t   ticket_tgs_len;
    uint64_t expire_ms;
} TgtCache;

typedef struct {
    char     client_id[CONFIG_ID_MAX];
    char     service_id[64];
    uint8_t  kcv[DES_KEY_LEN];
    uint8_t  ticket_v[512];
    size_t   ticket_v_len;
    uint32_t session_id;
    uint64_t expire_ms;
} SvcTicketCache;

static TgtCache       g_tgt_cache;
static SvcTicketCache g_svc_cache;
static int            g_tgt_valid  = 0;
static int            g_svc_valid  = 0;
static ClientLastResult g_last_result_info;

#define CLIENT_STAGE_NONE 0
#define CLIENT_STAGE_AS   1
#define CLIENT_STAGE_TGS  2
#define CLIENT_STAGE_V    3

static void set_last_result_info(int success,
                                 int stage,
                                 unsigned int server_error_code,
                                 unsigned int txn_result,
                                 const char *summary,
                                 const char *detail) {
    memset(&g_last_result_info, 0, sizeof(g_last_result_info));
    g_last_result_info.success = success;
    g_last_result_info.stage = stage;
    g_last_result_info.server_error_code = server_error_code;
    g_last_result_info.txn_result = txn_result;
    if (summary) {
        strncpy(g_last_result_info.summary, summary,
                sizeof(g_last_result_info.summary) - 1);
    }
    if (detail) {
        strncpy(g_last_result_info.detail, detail,
                sizeof(g_last_result_info.detail) - 1);
    }
}

static const char *client_stage_name(int stage) {
    switch (stage) {
    case CLIENT_STAGE_AS: return "AS 认证阶段";
    case CLIENT_STAGE_TGS: return "TGS 票据阶段";
    case CLIENT_STAGE_V: return "V 服务阶段";
    default: return "本地处理";
    }
}

static const char *error_code_summary(unsigned int error_code) {
    switch (error_code) {
    case ERR_BAD_MAGIC: return "报文格式错误";
    case ERR_BAD_VERSION: return "协议版本不兼容";
    case ERR_BAD_LENGTH: return "报文长度非法";
    case ERR_HMAC_FAIL: return "完整性校验失败";
    case ERR_TICKET_DECRYPT_FAIL: return "票据解密失败";
    case ERR_TICKET_EXPIRED: return "票据已过期";
    case ERR_REPLAY_DETECTED: return "检测到重复提交";
    case ERR_CERT_INVALID: return "客户端证书无效";
    case ERR_SIGNATURE_INVALID: return "数字签名验证失败";
    case ERR_SERVICE_MISMATCH: return "服务标识不匹配";
    case ERR_AUTH_MISMATCH: return "认证器与票据不一致";
    case ERR_SESSION_MISMATCH: return "会话标识不匹配";
    case ERR_DUPLICATE_TXN_CONFLICT: return "交易流水冲突";
    default: return "未知服务端错误";
    }
}

static void set_protocol_failure(int stage,
                                 unsigned int error_code,
                                 const char *fallback_detail) {
    char detail[192];
    if (error_code != 0) {
        snprintf(detail, sizeof(detail), "%s返回错误码 0x%02X：%s",
                 client_stage_name(stage), error_code,
                 error_code_summary(error_code));
        set_last_result_info(0, stage, error_code, 0,
                             error_code_summary(error_code), detail);
        return;
    }

    snprintf(detail, sizeof(detail), "%s执行失败：%s",
             client_stage_name(stage),
             fallback_detail ? fallback_detail : "本地处理异常或网络连接失败");
    set_last_result_info(0, stage, 0, 0,
                         "协议执行失败", detail);
}

void client_core_get_last_result(ClientLastResult *result) {
    if (!result) return;
    *result = g_last_result_info;
}

void client_core_get_cache_status(const char *client_id,
                                  const char *service_id,
                                  ClientCacheStatus *status) {
    uint64_t now_ms;

    if (!status) return;
    memset(status, 0, sizeof(*status));
    if (!client_id || !service_id) return;

    now_ms = (uint64_t)GetTickCount64();
    if (g_tgt_valid && strcmp(g_tgt_cache.client_id, client_id) == 0 &&
        now_ms < g_tgt_cache.expire_ms) {
        status->tgt_valid = 1;
        status->tgt_remaining_sec =
            (unsigned int)((g_tgt_cache.expire_ms - now_ms) / 1000u);
    }
    if (g_svc_valid && strcmp(g_svc_cache.client_id, client_id) == 0 &&
        strcmp(g_svc_cache.service_id, service_id) == 0 &&
        now_ms < g_svc_cache.expire_ms) {
        status->service_ticket_valid = 1;
        status->service_ticket_remaining_sec =
            (unsigned int)((g_svc_cache.expire_ms - now_ms) / 1000u);
    }
}

static int parse_error_rep(const uint8_t *packet,
                           size_t packet_len,
                           unsigned int *error_code_out) {
    PacketHeader hdr_net;
    PacketHeader hdr_host;

    if (error_code_out) *error_code_out = 0;
    if (!packet || packet_len < KR_HEADER_LENGTH) return -1;
    memcpy(&hdr_net, packet, KR_HEADER_LENGTH);
    hdr_host = hdr_net;
    packet_header_ntoh(&hdr_host);
    if (hdr_host.message_type != MSG_ERR_REP) return -1;
    if (error_code_out) *error_code_out = hdr_host.reserved[0];
    return 0;
}

static int is_hex_char(char ch) {
    return ((ch >= '0' && ch <= '9') ||
            (ch >= 'a' && ch <= 'f') ||
            (ch >= 'A' && ch <= 'F')) ? 1 : 0;
}

static int hex_value(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

static int decode_hex_16(const char *text, uint8_t out[DES_KEY_LEN]) {
    int i;
    for (i = 0; i < (int)DES_KEY_LEN; i++) {
        int hi = hex_value(text[i * 2]);
        int lo = hex_value(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int read_entire_file(const char *path, uint8_t **data, size_t *len) {
    FILE *fp;
    long size;
    uint8_t *buf;

    if (!path || !data || !len) return -1;
    *data = NULL;
    *len = 0;
    fp = fopen(path, "rb");
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    size = ftell(fp);
    if (size < 0) { fclose(fp); return -1; }
    if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return -1; }

    buf = (uint8_t *)malloc((size_t)size + 1u);
    if (!buf) { fclose(fp); return -1; }
    if (size > 0 && fread(buf, 1, (size_t)size, fp) != (size_t)size) {
        free(buf);
        fclose(fp);
        return -1;
    }
    buf[size] = 0;
    fclose(fp);

    *data = buf;
    *len = (size_t)size;
    return 0;
}

static int extract_hex_key_after_anchor(const char *text,
                                        const char *anchor,
                                        uint8_t out[DES_KEY_LEN]) {
    const char *pos;
    const char *scan;
    char hexbuf[DES_KEY_LEN * 2 + 1];
    int count = 0;

    pos = strstr(text, anchor);
    if (!pos) return -1;
    scan = pos + strlen(anchor);
    while (*scan && count < (int)(DES_KEY_LEN * 2)) {
        if (is_hex_char(*scan)) hexbuf[count++] = *scan;
        scan++;
    }
    if (count != (int)(DES_KEY_LEN * 2)) return -1;
    hexbuf[count] = '\0';
    return decode_hex_16(hexbuf, out);
}

static int load_client_kc(const SysConfig *cfg,
                          const char *client_id,
                          uint8_t key[DES_KEY_LEN]) {
    char resolved[CONFIG_PATH_MAX * 2];
    uint8_t *data;
    size_t len;

    if (config_resolve_path(cfg, cfg->kc_map, resolved, sizeof(resolved)) != 0) return -1;
    if (read_entire_file(resolved, &data, &len) != 0) return -1;
    if (extract_hex_key_after_anchor((const char *)data, client_id, key) != 0) {
        free(data);
        return -1;
    }
    free(data);
    return 0;
}

static uint16_t node_wire_id(const SysConfig *cfg, const char *node_id) {
    int i;
    for (i = 0; i < cfg->node_count; i++) {
        if (strcmp(cfg->nodes[i].id, node_id) == 0) return (uint16_t)(i + 1);
    }
    return 0;
}

static void copy_fixed_text(uint8_t *dst, size_t dst_len, const char *src) {
    memset(dst, 0, dst_len);
    if (src) strncpy((char *)dst, src, dst_len - 1);
}

static void write_u32_be(uint8_t *dst, uint32_t value) {
    uint32_t net = htonl(value);
    memcpy(dst, &net, sizeof(net));
}

static void write_u64_be(uint8_t *dst, uint64_t value) {
    uint64_t net = htonll(value);
    memcpy(dst, &net, sizeof(net));
}

static uint32_t read_u32_be(const uint8_t *src) {
    uint32_t net;
    memcpy(&net, src, sizeof(net));
    return ntohl(net);
}

static uint64_t read_u64_be(const uint8_t *src) {
    uint64_t net;
    memcpy(&net, src, sizeof(net));
    return ntohll(net);
}

static int format_ad_c(const SysConfig *cfg,
                       const char *client_id,
                       uint8_t ad_c[32]) {
    const NodeEntry *node;
    char buf[64];
    int written;

    node = config_get_node(cfg, client_id);
    if (!node) return -1;
    written = snprintf(buf, sizeof(buf), "%s:%u", node->ip, (unsigned int)node->port);
    if (written < 0 || written >= (int)sizeof(buf)) return -1;
    copy_fixed_text(ad_c, 32, buf);
    return 0;
}

static int connect_to_node(const NodeEntry *node) {
    SOCKET sock;
    struct sockaddr_in addr;

    if (!node) return -1;
    sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(node->port);
    addr.sin_addr.s_addr = inet_addr(node->ip);

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        closesocket(sock);
        return -1;
    }
    return (int)sock;
}

static int send_all(SOCKET sock, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int ret = send(sock, (const char *)(buf + sent), (int)(len - sent), 0);
        if (ret <= 0) return -1;
        sent += (size_t)ret;
    }
    return 0;
}

static int recv_single_packet(SOCKET sock, uint8_t *buf, size_t buf_size, size_t *out_len) {
    int ret = recv(sock, (char *)buf, (int)buf_size, 0);
    if (ret <= 0) return -1;
    *out_len = (size_t)ret;
    return 0;
}

static int build_as_req(ClientContext *ctx,
                        uint32_t sequence_no,
                        uint8_t *out_packet,
                        size_t out_size,
                        size_t *out_len) {
    PacketHeader hdr;
    TLV fields[4];
    uint8_t body[256];
    uint8_t nonce_bytes[8];
    size_t body_len;
    uint64_t nonce_c1;
    uint64_t ts_1;
    size_t total_len;

    if (crypto_random_bytes(nonce_bytes, sizeof(nonce_bytes)) != 0) return -1;
    memcpy(&nonce_c1, nonce_bytes, sizeof(nonce_c1));
    ts_1 = (uint64_t)GetTickCount64();

    fields[0].type = TLV_ID;
    fields[0].length = (uint32_t)strlen(ctx->client_id);
    fields[0].value = (uint8_t *)ctx->client_id;
    fields[1].type = TLV_ID;
    fields[1].length = 3;
    fields[1].value = (uint8_t *)"TGS";
    fields[2].type = TLV_TIMESTAMP;
    fields[2].length = 8;
    fields[2].value = nonce_bytes;
    write_u64_be(fields[2].value, ts_1);
    fields[3].type = TLV_NONCE;
    fields[3].length = 8;
    fields[3].value = nonce_bytes;
    write_u64_be(fields[3].value, nonce_c1);

    fields[2].value = body + 64;
    fields[3].value = body + 72;
    write_u64_be(fields[2].value, ts_1);
    write_u64_be(fields[3].value, nonce_c1);

    if (tlv_encode(fields, 4, body, sizeof(body), &body_len) != 0) return -1;
    total_len = KR_HEADER_LENGTH + body_len;
    if (total_len > out_size) return -1;

    packet_header_init(&hdr);
    hdr.message_type = MSG_AS_REQ;
    hdr.crypto_suite = ctx->cfg.default_suite;
    hdr.flags = FLAGS_AUTH_KERBEROS;
    hdr.sequence_no = sequence_no;
    hdr.session_id = KR_SESSION_ID_INIT;
    hdr.timestamp_ms = ts_1;
    if (crypto_gen_nonce64(&hdr.nonce) != 0) return -1;
    hdr.src_node_id = node_wire_id(&ctx->cfg, ctx->client_id);
    hdr.dst_node_id = node_wire_id(&ctx->cfg, "AS");
    hdr.total_length = (uint32_t)total_len;
    packet_header_hton(&hdr);
    if (packet_compute_integrity_tag(&hdr, body, body_len, ctx->kc, DES_KEY_LEN) != 0) return -1;

    memcpy(out_packet, &hdr, KR_HEADER_LENGTH);
    memcpy(out_packet + KR_HEADER_LENGTH, body, body_len);
    *out_len = total_len;
    {
        uint8_t nc[8]; write_u64_be(nc, nonce_c1);
        cli_trace_hex("[AS_REQ] Nonce_C1 明文 (随机 8B)", nc, 8);
        CLI_TRACEF("  [AS_REQ] TS_1 = %llu ms  总包长 %zu B  HMAC密鑰=Kc\n",
                   (unsigned long long)ts_1, total_len);
    }
    return 0;
}

static int parse_as_rep(ClientContext *ctx, const uint8_t *packet, size_t packet_len) {
    PacketHeader hdr_net;
    PacketHeader hdr_host;
    TLV fields[4];
    int field_count;
    const TLV *enc_field;
    uint8_t plain[768];
    size_t plain_len;
    size_t offset;
    uint32_t ticket_len;

    if (packet_len < KR_HEADER_LENGTH) return -1;
    memcpy(&hdr_net, packet, KR_HEADER_LENGTH);
    hdr_host = hdr_net;
    packet_header_ntoh(&hdr_host);
    if (hdr_host.message_type != MSG_AS_REP) return -1;
    if (packet_verify_integrity_tag(&hdr_net, packet + KR_HEADER_LENGTH,
                                    packet_len - KR_HEADER_LENGTH,
                                    ctx->kc, DES_KEY_LEN) != 0) {
        return -1;
    }
    if (tlv_decode(packet + KR_HEADER_LENGTH, packet_len - KR_HEADER_LENGTH,
                   fields, 4, &field_count) != 0) return -1;
    enc_field = tlv_find(fields, field_count, TLV_TICKET_TGS);
    if (!enc_field) return -1;

    if (des_cbc_decrypt(enc_field->value, enc_field->length, ctx->kc,
                        plain, sizeof(plain), &plain_len) != 0) {
        return -1;
    }

    offset = 0;
    if (plain_len < DES_KEY_LEN + 16 + 8 + 4 + 8 + 4) return -1;
    memcpy(ctx->kctgs, plain + offset, DES_KEY_LEN);
    offset += DES_KEY_LEN + 16 + 8 + 4 + 8;
    ticket_len = read_u32_be(plain + offset);
    offset += 4;
    if (offset + ticket_len > plain_len || ticket_len > sizeof(ctx->ticket_tgs)) return -1;
    memcpy(ctx->ticket_tgs, plain + offset, ticket_len);
    ctx->ticket_tgs_len = ticket_len;
    cli_trace_hex("[AS_REP] 加密响应 E_Kc[...] 密文前缀",
                  enc_field->value, enc_field->length < 32 ? enc_field->length : 32);
    CLI_TRACEF("  [AS_REP] 解密后 Kctgs: %02X%02X%02X%02X %02X%02X%02X%02X\n",
               ctx->kctgs[0],ctx->kctgs[1],ctx->kctgs[2],ctx->kctgs[3],
               ctx->kctgs[4],ctx->kctgs[5],ctx->kctgs[6],ctx->kctgs[7]);
    CLI_TRACEF("  [AS_REP] TGT 长度: %u B (加密票据)\n", ticket_len);
    return 0;
}

static int build_tgs_req(ClientContext *ctx,
                         const char *service_id,
                         uint32_t sequence_no,
                         uint8_t *out_packet,
                         size_t out_size,
                         size_t *out_len) {
    PacketHeader hdr;
    TLV fields[3];
    uint8_t auth_cipher[256];
    uint8_t body[1024];
    Authenticator_ctgs auth;
    size_t auth_len;
    size_t body_len;
    size_t total_len;

    memset(&auth, 0, sizeof(auth));
    copy_fixed_text(auth.id_c, sizeof(auth.id_c), ctx->client_id);
    if (format_ad_c(&ctx->cfg, ctx->client_id, auth.ad_c) != 0) return -1;
    auth.ts_3 = htonll((uint64_t)GetTickCount64());
    if (crypto_gen_nonce64(&auth.nonce_c3) != 0) return -1;
    auth.nonce_c3 = htonll(auth.nonce_c3);

    if (des_cbc_encrypt((const uint8_t *)&auth, sizeof(auth), ctx->kctgs,
                        auth_cipher, sizeof(auth_cipher), &auth_len) != 0) {
        return -1;
    }
    {
        char id_z[17] = {0};
        uint64_t ts3h;
        memcpy(id_z, auth.id_c, 16);
        ts3h = ntohll(auth.ts_3);
        CLI_TRACEF("  [TGS_REQ] Authenticator 明文: ID_C=%s  TS_3=%llu ms\n",
                   id_z, (unsigned long long)ts3h);
        CLI_TRACEF("  [密鑰] Kctgs: %02X%02X%02X%02X %02X%02X%02X%02X\n",
                   ctx->kctgs[0],ctx->kctgs[1],ctx->kctgs[2],ctx->kctgs[3],
                   ctx->kctgs[4],ctx->kctgs[5],ctx->kctgs[6],ctx->kctgs[7]);
        cli_trace_hex("[TGS_REQ] Authenticator 密文 (DES-CBC/Kctgs) 前缀",
                      auth_cipher, auth_len < 32 ? auth_len : 32);
    }

    fields[0].type = TLV_ID;
    fields[0].length = (uint32_t)strlen(service_id);
    fields[0].value = (uint8_t *)service_id;
    fields[1].type = TLV_TICKET_TGS;
    fields[1].length = (uint32_t)ctx->ticket_tgs_len;
    fields[1].value = ctx->ticket_tgs;
    fields[2].type = TLV_AUTHENTICATOR;
    fields[2].length = (uint32_t)auth_len;
    fields[2].value = auth_cipher;
    if (tlv_encode(fields, 3, body, sizeof(body), &body_len) != 0) return -1;

    total_len = KR_HEADER_LENGTH + body_len;
    if (total_len > out_size) return -1;

    packet_header_init(&hdr);
    hdr.message_type = MSG_TGS_REQ;
    hdr.crypto_suite = ctx->cfg.default_suite;
    hdr.flags = FLAGS_AUTH_KERBEROS;
    hdr.sequence_no = sequence_no;
    hdr.session_id = KR_SESSION_ID_INIT;
    hdr.timestamp_ms = (uint64_t)GetTickCount64();
    if (crypto_gen_nonce64(&hdr.nonce) != 0) return -1;
    hdr.src_node_id = node_wire_id(&ctx->cfg, ctx->client_id);
    hdr.dst_node_id = node_wire_id(&ctx->cfg, "TGS");
    hdr.total_length = (uint32_t)total_len;
    packet_header_hton(&hdr);
    if (packet_compute_integrity_tag(&hdr, body, body_len, ctx->kctgs, DES_KEY_LEN) != 0) return -1;

    memcpy(out_packet, &hdr, KR_HEADER_LENGTH);
    memcpy(out_packet + KR_HEADER_LENGTH, body, body_len);
    *out_len = total_len;
    return 0;
}

static int parse_tgs_rep(ClientContext *ctx, const uint8_t *packet, size_t packet_len) {
    PacketHeader hdr_net;
    PacketHeader hdr_host;
    TLV fields[4];
    int field_count;
    const TLV *enc_field;
    uint8_t plain[768];
    size_t plain_len;
    size_t offset;
    uint32_t ticket_len;

    if (packet_len < KR_HEADER_LENGTH) return -1;
    memcpy(&hdr_net, packet, KR_HEADER_LENGTH);
    hdr_host = hdr_net;
    packet_header_ntoh(&hdr_host);
    if (hdr_host.message_type != MSG_TGS_REP) return -1;
    if (packet_verify_integrity_tag(&hdr_net, packet + KR_HEADER_LENGTH,
                                    packet_len - KR_HEADER_LENGTH,
                                    ctx->kctgs, DES_KEY_LEN) != 0) {
        return -1;
    }
    if (tlv_decode(packet + KR_HEADER_LENGTH, packet_len - KR_HEADER_LENGTH,
                   fields, 4, &field_count) != 0) return -1;
    enc_field = tlv_find(fields, field_count, TLV_TICKET_TGS);
    if (!enc_field) return -1;
    if (des_cbc_decrypt(enc_field->value, enc_field->length, ctx->kctgs,
                        plain, sizeof(plain), &plain_len) != 0) {
        return -1;
    }

    offset = 0;
    if (plain_len < DES_KEY_LEN + 4 + 16 + 8 + 4 + 4) return -1;
    memcpy(ctx->kcv, plain + offset, DES_KEY_LEN);
    offset += DES_KEY_LEN;
    ctx->session_id = read_u32_be(plain + offset);
    offset += 4 + 16 + 8 + 4;
    ticket_len = read_u32_be(plain + offset);
    offset += 4;
    if (offset + ticket_len > plain_len || ticket_len > sizeof(ctx->ticket_v)) return -1;
    memcpy(ctx->ticket_v, plain + offset, ticket_len);
    ctx->ticket_v_len = ticket_len;
    cli_trace_hex("[TGS_REP] 加密响应块 密文前缀",
                  enc_field->value, enc_field->length < 32 ? enc_field->length : 32);
    CLI_TRACEF("  [TGS_REP] 解密后 Kcv: %02X%02X%02X%02X %02X%02X%02X%02X\n",
               ctx->kcv[0],ctx->kcv[1],ctx->kcv[2],ctx->kcv[3],
               ctx->kcv[4],ctx->kcv[5],ctx->kcv[6],ctx->kcv[7]);
    CLI_TRACEF("  [TGS_REP] Session_ID=%u  Ticket_v=%u B\n",
               ctx->session_id, ticket_len);
    return 0;
}

static int transact_with_node(const NodeEntry *node,
                              const uint8_t *request,
                              size_t request_len,
                              uint8_t *response,
                              size_t response_size,
                              size_t *response_len) {
    SOCKET sock;
    sock = (SOCKET)connect_to_node(node);
    if (sock == INVALID_SOCKET) return -1;
    if (send_all(sock, request, request_len) != 0 ||
        recv_single_packet(sock, response, response_size, response_len) != 0) {
        closesocket(sock);
        return -1;
    }
    closesocket(sock);
    return 0;
}

static int client_init(ClientContext *ctx,
                       const char *config_path,
                       const char *client_id) {
    memset(ctx, 0, sizeof(*ctx));
    if (config_load(config_path, &ctx->cfg) != 0) return -1;
    strncpy(ctx->client_id, client_id, sizeof(ctx->client_id) - 1);
    if (config_selfcheck(&ctx->cfg, ctx->client_id, NODE_TYPE_CLIENT) != 0) return -1;
    if (load_client_kc(&ctx->cfg, ctx->client_id, ctx->kc) != 0) return -1;
    CLI_TRACEF("  [密鑰] Kc (%s): %02X%02X%02X%02X %02X%02X%02X%02X\n",
               ctx->client_id,
               ctx->kc[0],ctx->kc[1],ctx->kc[2],ctx->kc[3],
               ctx->kc[4],ctx->kc[5],ctx->kc[6],ctx->kc[7]);
    return 0;
}

/* ----------------------------------------------------------------
 * gen_txn_id: 生成 32 字符十六进制交易 ID（16 字节随机 → hex）
 * ---------------------------------------------------------------- */
static int gen_txn_id(char out[33])
{
    static const char hex[] = "0123456789abcdef";
    uint8_t rnd[16];
    int i;
    if (crypto_random_bytes(rnd, sizeof(rnd)) != 0) return -1;
    for (i = 0; i < 16; i++) {
        out[i * 2]     = hex[rnd[i] >> 4];
        out[i * 2 + 1] = hex[rnd[i] & 0x0F];
    }
    out[32] = '\0';
    return 0;
}

/* ----------------------------------------------------------------
 * load_skc_pem: 从 cfg->skc_dir/<client_id>.pem 加载客户端 RSA 私钥 PEM 文本
 * ---------------------------------------------------------------- */
static int load_skc_pem(const SysConfig *cfg, char *pem_buf, size_t pem_buf_size)
{
    char dir_resolved[CONFIG_PATH_MAX * 2];
    char key_path[CONFIG_PATH_MAX * 2 + 32];
    uint8_t *data;
    size_t len;

    /* 解析目录路径 */
    if (config_resolve_path(cfg, cfg->skc_dir, dir_resolved, sizeof(dir_resolved)) != 0) return -1;
    /* 拼接 <dir>/<client_id>.pem — ctx->client_id 在调用点可访问，通过 ClientContext 传递 */
    /* 注意：此静态函数在 build_v_req 中被调用，ctx 在作用域内 */
    /* 实际 client_id 在 ctx 中，此处改为通过 ctx 参数传入 */
    /* 见下方包装: load_skc_pem_for_client */
    (void)pem_buf; (void)pem_buf_size; (void)dir_resolved; (void)key_path;
    (void)data; (void)len;
    return -1; /* 不应直接调用，见 load_skc_pem_for_client */
}

static int load_skc_pem_for_client(const SysConfig *cfg,
                                   const char      *client_id,
                                   char            *pem_buf,
                                   size_t           pem_buf_size)
{
    char dir_resolved[CONFIG_PATH_MAX * 2];
    char key_path[CONFIG_PATH_MAX * 2 + 64];
    uint8_t *data;
    size_t len;

    if (config_resolve_path(cfg, cfg->skc_dir, dir_resolved, sizeof(dir_resolved)) != 0) return -1;
    /* 防路径穿越：拒绝 client_id 中含 / \ .. */
    if (strpbrk(client_id, "/\\") || strstr(client_id, "..")) return -1;
    snprintf(key_path, sizeof(key_path), "%s\\%s.pem", dir_resolved, client_id);
    if (read_entire_file(key_path, &data, &len) != 0) return -1;
    if (len >= pem_buf_size) { free(data); return -1; }
    memcpy(pem_buf, data, len);
    pem_buf[len] = '\0';
    free(data);
    return 0;
}

/* ----------------------------------------------------------------
 * build_v_req: 构建完整 V_REQ 数据包
 *   1. 填充 TransferPlain + 生成 txn_id
 *   2. 构建签名原文 sign_base（与 v_server build_sign_base 规则一致）
 *   3. 加载 skc.pem，RSA 签名 sign_base
 *   4. 序列化 biz_plain = TransferPlain || sig_len(4BE) || sig
 *   5. DES-CBC 加密 biz_plain → Encrypted_Biz_Block
 *   6. 构建并加密 Authenticator（ID_C, AD_C, TS_5, Nonce_C5）
 *   7. TLV 编码 Body
 *   8. 填充 PacketHeader（MSG_V_REQ, FLAGS_AUTH_KRB_RSA, HMAC with Kcv）
 *   out_ts5: 输出本次 TS_5（主机序），用于 parse_v_rep 绑定验证
 * ---------------------------------------------------------------- */
static int build_v_req(ClientContext *ctx,
                       const char   *from_account,
                       const char   *to_account,
                       const char   *amount,
                       const char   *purpose,
                       uint32_t      sequence_no,
                       uint8_t      *out_packet,
                       size_t        out_size,
                       size_t       *out_len,
                       uint64_t     *out_ts5)
{
    TransferPlain tp;
    char sign_base[512];
    int  sb_written;
    uint64_t ts5_host;
    uint64_t nonce_biz;
    char pem_skc[2048];
    uint8_t sig[RSA_SIG_MAX_LEN];
    size_t  sig_len;
    /* biz_plain: TransferPlain + 4B sig_len + sig（最大 RSA_SIG_MAX_LEN） */
    uint8_t biz_plain[sizeof(TransferPlain) + 4u + RSA_SIG_MAX_LEN];
    uint8_t enc_biz  [sizeof(TransferPlain) + 4u + RSA_SIG_MAX_LEN + 16u];
    size_t  enc_biz_len;
    size_t  biz_plain_len;
    Authenticator auth;
    uint8_t enc_auth[sizeof(Authenticator) + 16u]; /* IV + 密文，Authenticator=64B，无需额外填充 */
    size_t  enc_auth_len;
    TLV     fields[4];
    uint8_t body[CLIENT_IO_BUF_SIZE - KR_HEADER_LENGTH];
    size_t  body_len;
    size_t  total_len;
    PacketHeader hdr;

    /* ---- 1. 填充 TransferPlain ---- */
    memset(&tp, 0, sizeof(tp));
    if (gen_txn_id(tp.txn_id) != 0) return -1;
    copy_fixed_text((uint8_t *)tp.client_id,    sizeof(tp.client_id),    ctx->client_id);
    copy_fixed_text((uint8_t *)tp.from_account, sizeof(tp.from_account), from_account);
    copy_fixed_text((uint8_t *)tp.to_account,   sizeof(tp.to_account),   to_account);
    copy_fixed_text((uint8_t *)tp.amount,       sizeof(tp.amount),       amount);
    memcpy(tp.currency, "CNY", 3);
    copy_fixed_text((uint8_t *)tp.purpose,     sizeof(tp.purpose),     purpose ? purpose : "transfer");
    copy_fixed_text((uint8_t *)tp.operator_id, sizeof(tp.operator_id), ctx->client_id);
    ts5_host = (uint64_t)GetTickCount64();
    if (crypto_random_bytes((uint8_t *)&nonce_biz, 8) != 0) return -1;
    tp.timestamp_ms = htonll(ts5_host);
    tp.nonce_biz    = htonll(nonce_biz);
    *out_ts5 = ts5_host;
    {
        char t[33]={0}, f[33]={0}, tos[33]={0}, a[17]={0}, c[4]={0};
        memcpy(t,   tp.txn_id,       32); memcpy(f,  tp.from_account, 32);
        memcpy(tos, tp.to_account,   32); memcpy(a,  tp.amount,       16);
        memcpy(c,   tp.currency,      3);
        CLI_TRACEF("  [V_REQ] TransferPlain 明文:\n");
        CLI_TRACEF("    TxnID  = %s\n", t);
        CLI_TRACEF("    From   = %s\n    To     = %s\n", f, tos);
        CLI_TRACEF("    Amount = %s %s\n    TS_5   = %llu ms\n",
                   a, c, (unsigned long long)ts5_host);
    }

    /* ---- 2. 构建签名原文（规则与 v_server::build_sign_base 一致）---- */
    {
        char txn_id_z[33] = {0}, cid_z[17] = {0};
        char from_z[33]   = {0}, to_z[33]  = {0};
        char amt_z[17]    = {0}, cur_z[4]  = {0};
        memcpy(txn_id_z, tp.txn_id,       32);
        memcpy(cid_z,    tp.client_id,    16);
        memcpy(from_z,   tp.from_account, 32);
        memcpy(to_z,     tp.to_account,   32);
        memcpy(amt_z,    tp.amount,       16);
        memcpy(cur_z,    tp.currency,      3);
        sb_written = snprintf(sign_base, sizeof(sign_base),
                              "%s|%s|%s|%s|%s|%s|%llu",
                              txn_id_z, cid_z, from_z, to_z, amt_z, cur_z,
                              (unsigned long long)ts5_host);
        if (sb_written <= 0 || (size_t)sb_written >= sizeof(sign_base)) return -1;
    }    CLI_TRACEF("  [签名原文] %s\n", sign_base);
    /* ---- 3. 加载私钥 + RSA 签名 ---- */
    if (load_skc_pem_for_client(&ctx->cfg, ctx->client_id, pem_skc, sizeof(pem_skc)) != 0) return -1;
    sig_len = sizeof(sig);
    if (rsa_sign_sha256((const uint8_t *)sign_base, (size_t)sb_written,
                        pem_skc, sig, sizeof(sig), &sig_len) != 0) {
        SecureZeroMemory(pem_skc, sizeof(pem_skc));
        return -1;
    }
    SecureZeroMemory(pem_skc, sizeof(pem_skc));
    cli_trace_hex("[RSA签名] sig 前缀 (全长 256B)", sig, 32);

    /* ---- 4. 序列化 biz_plain: TransferPlain || sig_len(4BE) || sig ---- */
    {
        size_t off = 0;
        uint32_t sig_len_net = htonl((uint32_t)sig_len);
        memcpy(biz_plain + off, &tp,          sizeof(tp)); off += sizeof(tp);
        memcpy(biz_plain + off, &sig_len_net, 4u);         off += 4u;
        memcpy(biz_plain + off, sig,          sig_len);
        biz_plain_len = off + sig_len;
    }
    if (des_cbc_encrypt(biz_plain, biz_plain_len, ctx->kcv,
                        enc_biz, sizeof(enc_biz), &enc_biz_len) != 0) return -1;
    CLI_TRACEF("  [密鑰] Kcv: %02X%02X%02X%02X %02X%02X%02X%02X\n",
               ctx->kcv[0],ctx->kcv[1],ctx->kcv[2],ctx->kcv[3],
               ctx->kcv[4],ctx->kcv[5],ctx->kcv[6],ctx->kcv[7]);
    cli_trace_hex("[V_REQ] EncBizBlock 密文 (DES-CBC/Kcv) 前缀", enc_biz, 32);

    /* ---- 5. 构建 Authenticator，DES-CBC 加密 ---- */
    memset(&auth, 0, sizeof(auth));
    copy_fixed_text(auth.id_c, sizeof(auth.id_c), ctx->client_id);
    if (format_ad_c(&ctx->cfg, ctx->client_id, auth.ad_c) != 0) return -1;
    auth.ts_5 = htonll(ts5_host);
    if (crypto_gen_nonce64(&auth.nonce_c5) != 0) return -1;
    auth.nonce_c5 = htonll(auth.nonce_c5);
    if (des_cbc_encrypt((const uint8_t *)&auth, sizeof(auth), ctx->kcv,
                        enc_auth, sizeof(enc_auth), &enc_auth_len) != 0) return -1;

    /* ---- 6. TLV 编码 Body ---- */
    fields[0].type   = TLV_CLIENT_CERT_ID;
    fields[0].length = (uint32_t)strlen(ctx->client_id);
    fields[0].value  = (uint8_t *)ctx->client_id;
    fields[1].type   = TLV_TICKET_V;
    fields[1].length = (uint32_t)ctx->ticket_v_len;
    fields[1].value  = ctx->ticket_v;
    fields[2].type   = TLV_AUTHENTICATOR;
    fields[2].length = (uint32_t)enc_auth_len;
    fields[2].value  = enc_auth;
    fields[3].type   = TLV_ENC_BIZ_BLOCK;
    fields[3].length = (uint32_t)enc_biz_len;
    fields[3].value  = enc_biz;
    if (tlv_encode(fields, 4, body, sizeof(body), &body_len) != 0) return -1;

    total_len = KR_HEADER_LENGTH + body_len;
    if (total_len > out_size) return -1;

    /* ---- 7. PacketHeader ---- */
    packet_header_init(&hdr);
    hdr.message_type = MSG_V_REQ;
    hdr.crypto_suite = ctx->cfg.default_suite;
    hdr.flags        = htons(FLAGS_AUTH_KRB_RSA);
    hdr.sequence_no  = sequence_no;
    hdr.session_id   = ctx->session_id;
    hdr.timestamp_ms = ts5_host;
    if (crypto_gen_nonce64(&hdr.nonce) != 0) return -1;
    hdr.src_node_id  = node_wire_id(&ctx->cfg, ctx->client_id);
    hdr.dst_node_id  = node_wire_id(&ctx->cfg, "V");
    hdr.total_length = (uint32_t)total_len;
    packet_header_hton(&hdr);
    if (packet_compute_integrity_tag(&hdr, body, body_len,
                                     ctx->kcv, DES_KEY_LEN) != 0) return -1;

    memcpy(out_packet,                    &hdr,  KR_HEADER_LENGTH);
    memcpy(out_packet + KR_HEADER_LENGTH, body,  body_len);
    *out_len = total_len;
    return 0;
}

/* ----------------------------------------------------------------
 * parse_v_rep: 解析 V_REP 包
 *   验证 HMAC、TS_5+1 绑定，提取转账结果字节
 *   sent_ts5: build_v_req 输出的 TS_5（主机序）
 *   result_out: 0=转账成功，非0=服务端错误码
 * ---------------------------------------------------------------- */
static int parse_v_rep(ClientContext *ctx,
                       const uint8_t *packet,
                       size_t         packet_len,
                       uint64_t       sent_ts5,
                       uint8_t       *result_out)
{
    PacketHeader hdr_net, hdr_host;
    TLV fields[4];
    int field_count;
    const TLV *enc_field;
    uint8_t plain[64];
    size_t  plain_len;
    uint64_t ts_reply;

    if (packet_len < KR_HEADER_LENGTH) return -1;
    memcpy(&hdr_net, packet, KR_HEADER_LENGTH);
    hdr_host = hdr_net;
    packet_header_ntoh(&hdr_host);
    if (hdr_host.message_type != MSG_V_REP) return -1;
    if (packet_verify_integrity_tag(&hdr_net,
                                    packet + KR_HEADER_LENGTH,
                                    packet_len - KR_HEADER_LENGTH,
                                    ctx->kcv, DES_KEY_LEN) != 0) return -1;

    if (tlv_decode(packet + KR_HEADER_LENGTH,
                   packet_len - KR_HEADER_LENGTH,
                   fields, 4, &field_count) != 0) return -1;

    enc_field = tlv_find(fields, field_count, TLV_ENC_V_RESULT);
    if (!enc_field) return -1;
    if (des_cbc_decrypt(enc_field->value, enc_field->length, ctx->kcv,
                        plain, sizeof(plain), &plain_len) != 0) return -1;
    if (plain_len < 9u) return -1;

    ts_reply = read_u64_be(plain);
    cli_trace_hex("[V_REP] 加密结果块 密文前缀",
                  enc_field->value, enc_field->length < 32 ? enc_field->length : 32);
    CLI_TRACEF("  [V_REP] 解密: TS_reply=%llu  期望=%llu (TS_5+1) %s\n",
               (unsigned long long)ts_reply,
               (unsigned long long)(sent_ts5 + 1u),
               ts_reply == sent_ts5 + 1u ? "\xe2\x9c\x93" : "\xe2\x9c\x97 不匹配!");
    if (ts_reply != sent_ts5 + 1u) return -1;   /* TS 绑定验证 */

    *result_out = plain[8];
    CLI_TRACEF("  [V_REP] result = 0x%02X  %s\n", *result_out,
               *result_out == 0 ? "转账成功 \xe2\x9c\x93" : "转账失败 \xe2\x9c\x97");
    return 0;
}

int client_run_transfer(const char *config_path,
                        const char *client_id,
                        const char *service_id,
                        const char *from_account,
                        const char *to_account,
                        const char *amount,
                        const char *purpose) {
    ClientContext ctx;
    const NodeEntry *as_node;
    const NodeEntry *tgs_node;
    const NodeEntry *v_node;
    WSADATA wsa;
    uint8_t request[CLIENT_IO_BUF_SIZE];
    uint8_t response[CLIENT_IO_BUF_SIZE];
    size_t request_len;
    size_t response_len;
    uint64_t ts5;
    uint8_t txn_result;

    uint64_t now_ms;
    int skip_as  = 0;
    int skip_tgs = 0;

    set_last_result_info(0, CLIENT_STAGE_NONE, 0, 0,
                         "处理中", "正在执行 Kerberos+RSA 转账流程");

    CLI_TRACEF("══════════ 开始 Kerberos+RSA 转账 ══════════\n");
    CLI_TRACEF("  客户端: %s\n  %s → %s  金额: %s CNY\n  用途: %s\n\n",
               client_id, from_account, to_account, amount,
               purpose ? purpose : "");
    if (client_init(&ctx, config_path, client_id) != 0) {
        set_protocol_failure(CLIENT_STAGE_NONE, 0, "客户端初始化失败");
        return -1;
    }
    as_node  = config_get_node(&ctx.cfg, "AS");
    tgs_node = config_get_node(&ctx.cfg, "TGS");
    v_node   = config_get_node(&ctx.cfg, service_id);
    if (!as_node || !tgs_node || !v_node) {
        set_protocol_failure(CLIENT_STAGE_NONE, 0, "配置中缺少目标节点定义");
        return -1;
    }

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        set_protocol_failure(CLIENT_STAGE_NONE, 0, "网络库初始化失败");
        return -1;
    }

    /* ---- 检查票据缓存 ---- */
    now_ms = (uint64_t)GetTickCount64();
    if (g_tgt_valid &&
        strcmp(g_tgt_cache.client_id, client_id) == 0 &&
        now_ms < g_tgt_cache.expire_ms) {
        memcpy(ctx.kctgs,      g_tgt_cache.kctgs,      DES_KEY_LEN);
        memcpy(ctx.ticket_tgs, g_tgt_cache.ticket_tgs, g_tgt_cache.ticket_tgs_len);
        ctx.ticket_tgs_len = g_tgt_cache.ticket_tgs_len;
        skip_as = 1;
    }
    if (skip_as && g_svc_valid &&
        strcmp(g_svc_cache.client_id,  client_id)  == 0 &&
        strcmp(g_svc_cache.service_id, service_id) == 0 &&
        now_ms < g_svc_cache.expire_ms) {
        memcpy(ctx.kcv,      g_svc_cache.kcv,      DES_KEY_LEN);
        memcpy(ctx.ticket_v, g_svc_cache.ticket_v, g_svc_cache.ticket_v_len);
        ctx.ticket_v_len = g_svc_cache.ticket_v_len;
        ctx.session_id   = g_svc_cache.session_id;
        skip_tgs = 1;
    }

    /* ---- Step 1: AS_REQ → AS_REP ---- */
    if (!skip_as) {
        CLI_TRACEF("\n━━━ Step 1/3: AS 认证交换 ━━━\n");
        if (build_as_req(&ctx, 1, request, sizeof(request), &request_len) != 0)
            { set_protocol_failure(CLIENT_STAGE_AS, 0, "AS 请求构造失败"); WSACleanup(); return -1; }
        if (transact_with_node(as_node, request, request_len,
                               response, sizeof(response), &response_len) != 0)
            { set_protocol_failure(CLIENT_STAGE_AS, 0, "无法连接 AS 或接收响应失败"); WSACleanup(); return -1; }
        if (parse_as_rep(&ctx, response, response_len) != 0)
            { set_protocol_failure(CLIENT_STAGE_AS, 0, "AS 响应解析失败"); WSACleanup(); return -1; }
        printf("[Client] AS_REP OK\n");
        CLI_TRACEF("  [OK] AS_REP 通过\n");

        /* 保存 TGT 到缓存 */
        strncpy(g_tgt_cache.client_id, client_id, sizeof(g_tgt_cache.client_id) - 1);
        memcpy(g_tgt_cache.kctgs,      ctx.kctgs,      DES_KEY_LEN);
        memcpy(g_tgt_cache.ticket_tgs, ctx.ticket_tgs, ctx.ticket_tgs_len);
        g_tgt_cache.ticket_tgs_len = ctx.ticket_tgs_len;
        g_tgt_cache.expire_ms      = (uint64_t)GetTickCount64() + TGT_LIFETIME_MS;
        g_tgt_valid = 1;
        CLI_TRACEF("  [缓存] TGT 已存入凭据缓存，有效期 %u 分钟\n",
                   (unsigned)(TGT_LIFETIME_MS / 60000));
    } else {
        uint64_t remain_s = (g_tgt_cache.expire_ms - now_ms) / 1000;
        CLI_TRACEF("\n━━━ [跳过] Step 1/3: TGT 缓存命中，剩余 %llu 秒 ━━━\n",
                   (unsigned long long)remain_s);
        CLI_TRACEF("  复用已缓存 TGT，无需重新向 AS 认证\n");
    }

    /* ---- Step 2: TGS_REQ → TGS_REP ---- */
    if (!skip_tgs) {
        CLI_TRACEF("\n━━━ Step 2/3: TGS 票据申请 ━━━\n");
        if (build_tgs_req(&ctx, service_id, 2, request, sizeof(request), &request_len) != 0)
            { set_protocol_failure(CLIENT_STAGE_TGS, 0, "TGS 请求构造失败"); WSACleanup(); return -1; }
        if (transact_with_node(tgs_node, request, request_len,
                               response, sizeof(response), &response_len) != 0)
            { set_protocol_failure(CLIENT_STAGE_TGS, 0, "无法连接 TGS 或接收响应失败"); WSACleanup(); return -1; }
        if (parse_tgs_rep(&ctx, response, response_len) != 0)
            { set_protocol_failure(CLIENT_STAGE_TGS, 0, "TGS 响应解析失败"); WSACleanup(); return -1; }
        printf("[Client] TGS_REP OK  Session_ID=%u  Ticket_v_Len=%u\n",
               (unsigned int)ctx.session_id, (unsigned int)ctx.ticket_v_len);
        CLI_TRACEF("  [OK] TGS_REP 通过  Session_ID=%u  Ticket_v=%u B\n",
                   (unsigned int)ctx.session_id, (unsigned int)ctx.ticket_v_len);

        /* 保存服务票据到缓存 */
        strncpy(g_svc_cache.client_id,  client_id,  sizeof(g_svc_cache.client_id)  - 1);
        strncpy(g_svc_cache.service_id, service_id, sizeof(g_svc_cache.service_id) - 1);
        memcpy(g_svc_cache.kcv,      ctx.kcv,      DES_KEY_LEN);
        memcpy(g_svc_cache.ticket_v, ctx.ticket_v, ctx.ticket_v_len);
        g_svc_cache.ticket_v_len = ctx.ticket_v_len;
        g_svc_cache.session_id   = ctx.session_id;
        g_svc_cache.expire_ms    = (uint64_t)GetTickCount64() + SVC_TICKET_LIFETIME_MS;
        g_svc_valid = 1;
        CLI_TRACEF("  [缓存] 服务票据已存入凭据缓存，有效期 %u 秒\n",
                   (unsigned)(SVC_TICKET_LIFETIME_MS / 1000));
    } else {
        uint64_t remain_s = (g_svc_cache.expire_ms - now_ms) / 1000;
        CLI_TRACEF("\n━━━ [跳过] Step 2/3: 服务票据缓存命中，剩余 %llu 秒 ━━━\n",
                   (unsigned long long)remain_s);
        CLI_TRACEF("  复用已缓存服务票据，无需重新向 TGS 申请\n");
    }

    /* ---- Step 3: V_REQ → V_REP ---- */
    CLI_TRACEF("\n━━━ Step 3/3: V 服务转账 ━━━\n");
    if (build_v_req(&ctx, from_account, to_account, amount, purpose,
                    3, request, sizeof(request), &request_len, &ts5) != 0)
        { set_protocol_failure(CLIENT_STAGE_V, 0, "业务请求构造失败"); WSACleanup(); return -1; }
    if (transact_with_node(v_node, request, request_len,
                           response, sizeof(response), &response_len) != 0)
        { set_protocol_failure(CLIENT_STAGE_V, 0, "无法连接业务服务或接收响应失败"); WSACleanup(); return -1; }
    if (parse_v_rep(&ctx, response, response_len, ts5, &txn_result) != 0) {
        unsigned int error_code = 0;
        if (parse_error_rep(response, response_len, &error_code) == 0) {
            set_protocol_failure(CLIENT_STAGE_V, error_code, NULL);
        } else {
            set_protocol_failure(CLIENT_STAGE_V, 0, "业务响应解析失败");
        }
        WSACleanup();
        return -1;
    }

    printf("[Client] Transfer %s  (result=0x%02X)\n",
           txn_result == 0 ? "SUCCESS" : "FAILED", (unsigned int)txn_result);
    CLI_TRACEF("\n══════ %s ══════\n",
               txn_result == 0 ? "转账成功" : "转账失败");
    if (txn_result == 0) {
        set_last_result_info(1, CLIENT_STAGE_V, 0, txn_result,
                             "转账成功", "业务服务已完成转账并返回成功结果");
    } else {
        set_last_result_info(0, CLIENT_STAGE_V, 0, txn_result,
                             "转账失败", "业务服务已返回失败结果，请检查账户状态或服务端日志");
    }
    WSACleanup();
    return (int)txn_result;
}

#ifndef CLIENT_UI_BUILD
int main(int argc, char **argv) {
    const char *config_path  = (argc > 1) ? argv[1] : DEFAULT_CONFIG;
    const char *client_id    = (argc > 2) ? argv[2] : "CLIENT_A";
    const char *service_id   = (argc > 3) ? argv[3] : DEFAULT_SERVICE_ID;
    const char *from_account = (argc > 4) ? argv[4] : "ACC_A001";
    const char *to_account   = (argc > 5) ? argv[5] : "ACC_B001";
    const char *amount       = (argc > 6) ? argv[6] : "100.00";
    const char *purpose      = (argc > 7) ? argv[7] : "test transfer";
    return client_run_transfer(config_path, client_id, service_id,
                               from_account, to_account, amount, purpose);
}
#endif /* CLIENT_UI_BUILD */