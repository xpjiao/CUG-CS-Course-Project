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

#pragma comment(lib, "Ws2_32.lib")

#define NODE_ID_AS      "AS"
#define NODE_ID_TGS     "TGS"
#define DEFAULT_CONFIG  "keys\\nodes.conf"
#define AS_IO_BUF_SIZE  4096

typedef struct {
    SysConfig cfg;
} ASServerContext;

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

static int read_entire_file(const char *path, uint8_t **data, size_t *len) {
    FILE *fp;
    long size;
    uint8_t *buf;

    if (!path || !data || !len) return -1;
    *data = NULL;
    *len = 0;

    fp = fopen(path, "rb");
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    size = ftell(fp);
    if (size < 0) {
        fclose(fp);
        return -1;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return -1;
    }

    buf = (uint8_t *)malloc((size_t)size + 1u);
    if (!buf) {
        fclose(fp);
        return -1;
    }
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

static int decode_hex_16(const char *text, uint8_t out[DES_KEY_LEN]) {
    int i;
    if (!text || !out) return -1;
    for (i = 0; i < (int)DES_KEY_LEN; i++) {
        int hi = hex_value(text[i * 2]);
        int lo = hex_value(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int extract_hex_key_after_anchor(const char *text,
                                        const char *anchor,
                                        uint8_t out[DES_KEY_LEN]) {
    const char *pos;
    const char *scan;
    char hexbuf[DES_KEY_LEN * 2 + 1];
    int count = 0;

    if (!text || !anchor || !out) return -1;
    pos = strstr(text, anchor);
    if (!pos) return -1;

    scan = pos + strlen(anchor);
    while (*scan && count < (int)(DES_KEY_LEN * 2)) {
        if (is_hex_char(*scan)) {
            hexbuf[count++] = *scan;
        }
        scan++;
    }
    if (count != (int)(DES_KEY_LEN * 2)) return -1;
    hexbuf[count] = '\0';
    return decode_hex_16(hexbuf, out);
}

static int read_des_key_file(const char *path, uint8_t key[DES_KEY_LEN]) {
    uint8_t *data;
    size_t len;

    if (read_entire_file(path, &data, &len) != 0) return -1;
    if (len >= DES_KEY_LEN) {
        memcpy(key, data, DES_KEY_LEN);
        free(data);
        return 0;
    }
    free(data);
    return -1;
}

static int load_shared_key(const SysConfig *cfg,
                           const char *raw_path,
                           uint8_t key[DES_KEY_LEN]) {
    char resolved[CONFIG_PATH_MAX * 2];

    if (config_resolve_path(cfg, raw_path, resolved, sizeof(resolved)) != 0) {
        return -1;
    }
    return read_des_key_file(resolved, key);
}

static int load_client_kc(const SysConfig *cfg,
                          const char *client_id,
                          uint8_t key[DES_KEY_LEN]) {
    char resolved[CONFIG_PATH_MAX * 2];
    uint8_t *data;
    size_t len;

    if (config_resolve_path(cfg, cfg->kc_map, resolved, sizeof(resolved)) != 0) {
        return -1;
    }
    if (read_entire_file(resolved, &data, &len) != 0) {
        return -1;
    }
    if (extract_hex_key_after_anchor((const char *)data, client_id, key) != 0) {
        free(data);
        return -1;
    }
    free(data);
    return 0;
}

static void copy_fixed_text(uint8_t *dst, size_t dst_len, const char *src) {
    memset(dst, 0, dst_len);
    if (src) {
        strncpy((char *)dst, src, dst_len - 1);
    }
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

static uint16_t node_wire_id(const SysConfig *cfg, const char *node_id) {
    int i;
    if (!cfg || !node_id) return 0;
    for (i = 0; i < cfg->node_count; i++) {
        if (strcmp(cfg->nodes[i].id, node_id) == 0) {
            return (uint16_t)(i + 1);
        }
    }
    return 0;
}

static void write_u32_be(uint8_t *dst, uint32_t value) {
    uint32_t net = htonl(value);
    memcpy(dst, &net, sizeof(net));
}

static void write_u64_be(uint8_t *dst, uint64_t value) {
    uint64_t net = htonll(value);
    memcpy(dst, &net, sizeof(net));
}

static int read_u64_tlv(const TLV *field, uint64_t *value) {
    uint64_t net;
    if (!field || !value || field->length != sizeof(uint64_t)) return -1;
    memcpy(&net, field->value, sizeof(net));
    *value = ntohll(net);
    return 0;
}

static int build_ticket_tgs_cipher(const SysConfig *cfg,
                                   const char *client_id,
                                   uint64_t ts_2,
                                   const uint8_t kctgs[DES_KEY_LEN],
                                   uint8_t *out,
                                   size_t out_size,
                                   size_t *out_len) {
    Ticket_tgs ticket;
    uint8_t ktgs[DES_KEY_LEN];

    memset(&ticket, 0, sizeof(ticket));
    memcpy(ticket.kctgs, kctgs, DES_KEY_LEN);
    copy_fixed_text(ticket.id_c, sizeof(ticket.id_c), client_id);
    if (format_ad_c(cfg, client_id, ticket.ad_c) != 0) return -1;
    copy_fixed_text(ticket.id_tgs, sizeof(ticket.id_tgs), NODE_ID_TGS);
    ticket.ts_2 = htonll(ts_2);
    ticket.lifetime_2 = htonl((uint32_t)cfg->ticket_lifetime);

    if (load_shared_key(cfg, cfg->ktgs_key, ktgs) != 0) return -1;
    return des_cbc_encrypt((const uint8_t *)&ticket, sizeof(ticket), ktgs,
                           out, out_size, out_len);
}

static int build_as_rep_packet(const SysConfig *cfg,
                               const char *client_id,
                               const char *tgs_id,
                               uint64_t nonce_c1,
                               uint32_t sequence_no,
                               uint8_t *out_packet,
                               size_t out_size,
                               size_t *out_len) {
    uint8_t kc[DES_KEY_LEN];
    uint8_t kctgs[DES_KEY_LEN];
    uint8_t ticket_cipher[256];
    uint8_t enc_plain[512];
    uint8_t enc_cipher[768];
    uint8_t body[1024];
    size_t ticket_len;
    size_t enc_plain_len;
    size_t enc_cipher_len;
    size_t body_len;
    size_t total_len;
    PacketHeader hdr;
    TLV field;
    uint64_t ts_2;

    if (!cfg || !client_id || !tgs_id || !out_packet || !out_len) return -1;
    if (load_client_kc(cfg, client_id, kc) != 0) return -1;
    if (crypto_gen_des_key(kctgs) != 0) return -1;
    if (crypto_gen_nonce64(&ts_2) != 0) return -1;
    ts_2 = (uint64_t)GetTickCount64();

    if (build_ticket_tgs_cipher(cfg, client_id, ts_2, kctgs,
                                ticket_cipher, sizeof(ticket_cipher), &ticket_len) != 0) {
        return -1;
    }

    enc_plain_len = 0;
    memcpy(enc_plain + enc_plain_len, kctgs, DES_KEY_LEN);
    enc_plain_len += DES_KEY_LEN;
    copy_fixed_text(enc_plain + enc_plain_len, 16, tgs_id);
    enc_plain_len += 16;
    write_u64_be(enc_plain + enc_plain_len, ts_2);
    enc_plain_len += 8;
    write_u32_be(enc_plain + enc_plain_len, (uint32_t)cfg->ticket_lifetime);
    enc_plain_len += 4;
    write_u64_be(enc_plain + enc_plain_len, nonce_c1);
    enc_plain_len += 8;
    write_u32_be(enc_plain + enc_plain_len, (uint32_t)ticket_len);
    enc_plain_len += 4;
    memcpy(enc_plain + enc_plain_len, ticket_cipher, ticket_len);
    enc_plain_len += ticket_len;

    if (des_cbc_encrypt(enc_plain, enc_plain_len, kc,
                        enc_cipher, sizeof(enc_cipher), &enc_cipher_len) != 0) {
        return -1;
    }

    field.type = TLV_TICKET_TGS;
    field.length = (uint32_t)enc_cipher_len;
    field.value = enc_cipher;
    if (tlv_encode(&field, 1, body, sizeof(body), &body_len) != 0) return -1;

    total_len = KR_HEADER_LENGTH + body_len;
    if (total_len > out_size) return -1;

    packet_header_init(&hdr);
    hdr.message_type = MSG_AS_REP;
    hdr.crypto_suite = cfg->default_suite;
    hdr.flags = FLAGS_AUTH_KERBEROS;
    hdr.sequence_no = sequence_no;
    hdr.session_id = KR_SESSION_ID_INIT;
    hdr.timestamp_ms = ts_2;
    if (crypto_gen_nonce64(&hdr.nonce) != 0) return -1;
    hdr.src_node_id = node_wire_id(cfg, NODE_ID_AS);
    hdr.dst_node_id = node_wire_id(cfg, client_id);
    hdr.total_length = (uint32_t)total_len;
    packet_header_hton(&hdr);
    if (packet_compute_integrity_tag(&hdr, body, body_len, kc, DES_KEY_LEN) != 0) return -1;

    memcpy(out_packet, &hdr, KR_HEADER_LENGTH);
    memcpy(out_packet + KR_HEADER_LENGTH, body, body_len);
    *out_len = total_len;
    return 0;
}

static int handle_as_req(const SysConfig *cfg,
                         const uint8_t *request,
                         size_t request_len,
                         uint8_t *response,
                         size_t response_size,
                         size_t *response_len) {
    PacketHeader hdr_net;
    PacketHeader hdr_host;
    TLV fields[8];
    int field_count;
    const TLV *client_field;
    const TLV *tgs_field;
    const TLV *nonce_field;
    char client_id[17];
    char tgs_id[17];
    uint8_t kc[DES_KEY_LEN];
    uint64_t nonce_c1;

    if (!cfg || !request || !response || !response_len) return -1;
    if (request_len < KR_HEADER_LENGTH) return -1;

    memcpy(&hdr_net, request, KR_HEADER_LENGTH);
    hdr_host = hdr_net;
    packet_header_ntoh(&hdr_host);
    if (hdr_host.magic != KR_MAGIC || hdr_host.version != KR_VERSION) return -1;
    if (hdr_host.message_type != MSG_AS_REQ) return -1;
    if (hdr_host.total_length != request_len) return -1;

    if (tlv_decode(request + KR_HEADER_LENGTH, request_len - KR_HEADER_LENGTH,
                   fields, 8, &field_count) != 0) {
        return -1;
    }

    client_field = tlv_find(fields, field_count, TLV_ID);
    if (!client_field || client_field->length == 0 || client_field->length > 16) return -1;
    memset(client_id, 0, sizeof(client_id));
    memcpy(client_id, client_field->value, client_field->length);

    tgs_field = NULL;
    if (field_count >= 2 && fields[1].type == TLV_ID) {
        tgs_field = &fields[1];
    }
    if (!tgs_field || tgs_field->length == 0 || tgs_field->length > 16) return -1;
    memset(tgs_id, 0, sizeof(tgs_id));
    memcpy(tgs_id, tgs_field->value, tgs_field->length);

    printf("[AS] << AS_REQ  client=%-12s -> tgs=%s\n", client_id, tgs_id);

    if (load_client_kc(cfg, client_id, kc) != 0) {
        printf("[AS] !! Kc 加载失败  client=%s\n", client_id);
        return -1;
    }
    if (packet_verify_integrity_tag(&hdr_net,
                                    request + KR_HEADER_LENGTH,
                                    request_len - KR_HEADER_LENGTH,
                                    kc,
                                    DES_KEY_LEN) != 0) {
        printf("[AS] !! HMAC 验证失败  client=%s\n", client_id);
        return -1;
    }

    nonce_field = tlv_find(fields, field_count, TLV_NONCE);
    if (read_u64_tlv(nonce_field, &nonce_c1) != 0) return -1;

    {
        int r = build_as_rep_packet(cfg, client_id, tgs_id, nonce_c1,
                                    hdr_host.sequence_no,
                                    response, response_size, response_len);
        if (r == 0) printf("[AS] >> AS_REP OK   Kctgs 已颁发 -> %-12s\n", client_id);
        else        printf("[AS] !! AS_REP 构建失败  client=%s\n", client_id);
        return r;
    }
}

static int recv_single_packet(SOCKET sock, uint8_t *buf, size_t buf_size, size_t *out_len) {
    int ret;
    ret = recv(sock, (char *)buf, (int)buf_size, 0);
    if (ret <= 0) return -1;
    *out_len = (size_t)ret;
    return 0;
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

static int start_as_server(const char *config_path) {
    ASServerContext ctx;
    const NodeEntry *as_node;
    WSADATA wsa;
    SOCKET listen_sock = INVALID_SOCKET;
    struct sockaddr_in addr;

    memset(&ctx, 0, sizeof(ctx));
    if (config_load(config_path, &ctx.cfg) != 0) return -1;
    if (config_selfcheck(&ctx.cfg, NODE_ID_AS, NODE_TYPE_AS) != 0) return -1;

    as_node = config_get_node(&ctx.cfg, NODE_ID_AS);
    if (!as_node) return -1;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;

    listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == INVALID_SOCKET) {
        WSACleanup();
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(as_node->port);
    addr.sin_addr.s_addr = inet_addr(as_node->ip);

    if (bind(listen_sock, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR ||
        listen(listen_sock, 8) == SOCKET_ERROR) {
        closesocket(listen_sock);
        WSACleanup();
        return -1;
    }

    printf("[AS] listening on %s:%u\n", as_node->ip, (unsigned int)as_node->port);
    for (;;) {
        SOCKET client = accept(listen_sock, NULL, NULL);
        uint8_t req[AS_IO_BUF_SIZE];
        uint8_t rep[AS_IO_BUF_SIZE];
        size_t req_len = 0;
        size_t rep_len = 0;

        if (client == INVALID_SOCKET) continue;
        if (recv_single_packet(client, req, sizeof(req), &req_len) == 0 &&
            handle_as_req(&ctx.cfg, req, req_len, rep, sizeof(rep), &rep_len) == 0) {
            send_all(client, rep, rep_len);
        }
        closesocket(client);
    }
}

int main(int argc, char **argv) {
    SetConsoleOutputCP(65001);
    const char *config_path = (argc > 1) ? argv[1] : DEFAULT_CONFIG;
    return start_as_server(config_path);
}