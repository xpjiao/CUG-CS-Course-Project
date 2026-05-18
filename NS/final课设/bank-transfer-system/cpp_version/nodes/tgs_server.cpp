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

#define NODE_ID_TGS     "TGS"
#define DEFAULT_CONFIG  "keys\\nodes.conf"
#define TGS_IO_BUF_SIZE 4096

typedef struct {
    SysConfig cfg;
} TGSServerContext;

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

static int read_des_key_file(const char *path, uint8_t key[DES_KEY_LEN]) {
    uint8_t *data;
    size_t len;

    if (read_entire_file(path, &data, &len) != 0) return -1;
    if (len < DES_KEY_LEN) {
        free(data);
        return -1;
    }
    memcpy(key, data, DES_KEY_LEN);
    free(data);
    return 0;
}

static int load_shared_key(const SysConfig *cfg,
                           const char *raw_path,
                           uint8_t key[DES_KEY_LEN]) {
    char resolved[CONFIG_PATH_MAX * 2];
    if (config_resolve_path(cfg, raw_path, resolved, sizeof(resolved)) != 0) return -1;
    return read_des_key_file(resolved, key);
}

static void copy_fixed_text(uint8_t *dst, size_t dst_len, const char *src) {
    memset(dst, 0, dst_len);
    if (src) strncpy((char *)dst, src, dst_len - 1);
}

static uint16_t node_wire_id(const SysConfig *cfg, const char *node_id) {
    int i;
    if (!cfg || !node_id) return 0;
    for (i = 0; i < cfg->node_count; i++) {
        if (strcmp(cfg->nodes[i].id, node_id) == 0) return (uint16_t)(i + 1);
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

static uint32_t read_u32_be(const uint8_t *src) {
    uint32_t net;
    memcpy(&net, src, sizeof(net));
    return ntohl(net);
}

static int crypto_random_u32(uint32_t *value) {
    uint8_t raw[4];
    if (!value) return -1;
    if (crypto_random_bytes(raw, sizeof(raw)) != 0) return -1;
    memcpy(value, raw, sizeof(*value));
    return 0;
}

static int build_ticket_v_cipher(const SysConfig *cfg,
                                 const char *client_id,
                                 const uint8_t ad_c[32],
                                 const char *service_id,
                                 uint32_t session_id,
                                 uint64_t ts_4,
                                 const uint8_t kcv[DES_KEY_LEN],
                                 uint8_t *out,
                                 size_t out_size,
                                 size_t *out_len) {
    Ticket_v ticket;
    uint8_t kv[DES_KEY_LEN];

    memset(&ticket, 0, sizeof(ticket));
    memcpy(ticket.kcv, kcv, DES_KEY_LEN);
    ticket.session_id = htonl(session_id);
    copy_fixed_text(ticket.id_c, sizeof(ticket.id_c), client_id);
    memcpy(ticket.ad_c, ad_c, sizeof(ticket.ad_c));
    copy_fixed_text(ticket.id_v, sizeof(ticket.id_v), service_id);
    ticket.ts_4 = htonll(ts_4);
    ticket.lifetime_4 = htonl((uint32_t)cfg->ticket_lifetime);

    if (load_shared_key(cfg, cfg->kv_key, kv) != 0) return -1;
    return des_cbc_encrypt((const uint8_t *)&ticket, sizeof(ticket), kv,
                           out, out_size, out_len);
}

static int build_tgs_rep_packet(const SysConfig *cfg,
                                const char *client_id,
                                const uint8_t kctgs[DES_KEY_LEN],
                                const uint8_t ad_c[32],
                                const char *service_id,
                                uint32_t sequence_no,
                                uint8_t *out_packet,
                                size_t out_size,
                                size_t *out_len) {
    uint8_t kcv[DES_KEY_LEN];
    uint8_t ticket_cipher[256];
    uint8_t plain[512];
    uint8_t enc[768];
    uint8_t body[1024];
    size_t ticket_len;
    size_t plain_len;
    size_t enc_len;
    size_t body_len;
    uint64_t ts_4;
    uint32_t session_id;
    PacketHeader hdr;
    TLV field;
    size_t total_len;

    if (crypto_gen_des_key(kcv) != 0) return -1;
    if (crypto_random_u32(&session_id) != 0) return -1;
    ts_4 = (uint64_t)GetTickCount64();

    if (build_ticket_v_cipher(cfg, client_id, ad_c, service_id, session_id,
                              ts_4, kcv, ticket_cipher, sizeof(ticket_cipher), &ticket_len) != 0) {
        return -1;
    }

    plain_len = 0;
    memcpy(plain + plain_len, kcv, DES_KEY_LEN);
    plain_len += DES_KEY_LEN;
    write_u32_be(plain + plain_len, session_id);
    plain_len += 4;
    copy_fixed_text(plain + plain_len, 16, service_id);
    plain_len += 16;
    write_u64_be(plain + plain_len, ts_4);
    plain_len += 8;
    write_u32_be(plain + plain_len, (uint32_t)cfg->ticket_lifetime);
    plain_len += 4;
    write_u32_be(plain + plain_len, (uint32_t)ticket_len);
    plain_len += 4;
    memcpy(plain + plain_len, ticket_cipher, ticket_len);
    plain_len += ticket_len;

    if (des_cbc_encrypt(plain, plain_len, kctgs, enc, sizeof(enc), &enc_len) != 0) return -1;

    field.type = TLV_TICKET_TGS;
    field.length = (uint32_t)enc_len;
    field.value = enc;
    if (tlv_encode(&field, 1, body, sizeof(body), &body_len) != 0) return -1;

    total_len = KR_HEADER_LENGTH + body_len;
    if (total_len > out_size) return -1;

    packet_header_init(&hdr);
    hdr.message_type = MSG_TGS_REP;
    hdr.crypto_suite = cfg->default_suite;
    hdr.flags = FLAGS_AUTH_KERBEROS;
    hdr.sequence_no = sequence_no;
    hdr.session_id = session_id;
    hdr.timestamp_ms = ts_4;
    if (crypto_gen_nonce64(&hdr.nonce) != 0) return -1;
    hdr.src_node_id = node_wire_id(cfg, NODE_ID_TGS);
    hdr.dst_node_id = node_wire_id(cfg, client_id);
    hdr.total_length = (uint32_t)total_len;
    packet_header_hton(&hdr);
    if (packet_compute_integrity_tag(&hdr, body, body_len, kctgs, DES_KEY_LEN) != 0) return -1;

    memcpy(out_packet, &hdr, KR_HEADER_LENGTH);
    memcpy(out_packet + KR_HEADER_LENGTH, body, body_len);
    *out_len = total_len;
    return 0;
}

static int parse_ticket_tgs(const SysConfig *cfg,
                            const uint8_t *cipher,
                            size_t cipher_len,
                            Ticket_tgs *ticket_out) {
    uint8_t ktgs[DES_KEY_LEN];
    uint8_t plain[256];
    size_t plain_len;

    if (load_shared_key(cfg, cfg->ktgs_key, ktgs) != 0) return -1;
    if (des_cbc_decrypt(cipher, cipher_len, ktgs, plain, sizeof(plain), &plain_len) != 0) return -1;
    if (plain_len != sizeof(Ticket_tgs)) return -1;
    memcpy(ticket_out, plain, sizeof(Ticket_tgs));
    return 0;
}

static int parse_authenticator_ctgs(const uint8_t *cipher,
                                    size_t cipher_len,
                                    const uint8_t kctgs[DES_KEY_LEN],
                                    Authenticator_ctgs *auth_out) {
    uint8_t plain[128];
    size_t plain_len;

    if (des_cbc_decrypt(cipher, cipher_len, kctgs, plain, sizeof(plain), &plain_len) != 0) return -1;
    if (plain_len != sizeof(Authenticator_ctgs)) return -1;
    memcpy(auth_out, plain, sizeof(Authenticator_ctgs));
    return 0;
}

static int handle_tgs_req(const SysConfig *cfg,
                          const uint8_t *request,
                          size_t request_len,
                          uint8_t *response,
                          size_t response_size,
                          size_t *response_len) {
    PacketHeader hdr_net;
    PacketHeader hdr_host;
    TLV fields[8];
    int field_count;
    const TLV *service_field;
    const TLV *ticket_field;
    const TLV *auth_field;
    Ticket_tgs ticket;
    Authenticator_ctgs auth;
    char service_id[17];
    char client_id[17];

    if (!cfg || !request || !response || !response_len) return -1;
    if (request_len < KR_HEADER_LENGTH) return -1;

    memcpy(&hdr_net, request, KR_HEADER_LENGTH);
    hdr_host = hdr_net;
    packet_header_ntoh(&hdr_host);
    if (hdr_host.magic != KR_MAGIC || hdr_host.version != KR_VERSION) return -1;
    if (hdr_host.message_type != MSG_TGS_REQ) return -1;
    if (hdr_host.total_length != request_len) return -1;

    if (tlv_decode(request + KR_HEADER_LENGTH, request_len - KR_HEADER_LENGTH,
                   fields, 8, &field_count) != 0) {
        return -1;
    }

    service_field = &fields[0];
    ticket_field = tlv_find(fields, field_count, TLV_TICKET_TGS);
    auth_field = tlv_find(fields, field_count, TLV_AUTHENTICATOR);
    if (!service_field || service_field->type != TLV_ID || service_field->length == 0 || service_field->length > 16) return -1;
    if (!ticket_field || !auth_field) return -1;

    memset(service_id, 0, sizeof(service_id));
    memcpy(service_id, service_field->value, service_field->length);

    if (parse_ticket_tgs(cfg, ticket_field->value, ticket_field->length, &ticket) != 0) return -1;
    if (packet_verify_integrity_tag(&hdr_net,
                                    request + KR_HEADER_LENGTH,
                                    request_len - KR_HEADER_LENGTH,
                                    ticket.kctgs,
                                    DES_KEY_LEN) != 0) {
        return -1;
    }
    if (parse_authenticator_ctgs(auth_field->value, auth_field->length,
                                 ticket.kctgs, &auth) != 0) {
        return -1;
    }

    memset(client_id, 0, sizeof(client_id));
    memcpy(client_id, ticket.id_c, 16);

    printf("[TGS] << TGS_REQ  client=%-12s -> svc=%s\n", client_id, service_id);

    if (memcmp(ticket.id_c, auth.id_c, sizeof(ticket.id_c)) != 0) {
        printf("[TGS] !! ID_C 不匹配  client=%s\n", client_id);
        return -1;
    }
    if (memcmp(ticket.ad_c, auth.ad_c, sizeof(ticket.ad_c)) != 0) {
        printf("[TGS] !! AD_C 不匹配  client=%s\n", client_id);
        return -1;
    }
    if (strcmp((const char *)ticket.id_tgs, NODE_ID_TGS) != 0) return -1;

    {
        int r = build_tgs_rep_packet(cfg, client_id, ticket.kctgs, ticket.ad_c,
                                     service_id, hdr_host.sequence_no,
                                     response, response_size, response_len);
        if (r == 0) printf("[TGS] >> TGS_REP OK  Kcv 已颁发 -> %-12s\n", client_id);
        else        printf("[TGS] !! TGS_REP 构建失败  client=%s\n", client_id);
        return r;
    }
}

static int recv_single_packet(SOCKET sock, uint8_t *buf, size_t buf_size, size_t *out_len) {
    int ret = recv(sock, (char *)buf, (int)buf_size, 0);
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

static int start_tgs_server(const char *config_path) {
    TGSServerContext ctx;
    const NodeEntry *tgs_node;
    WSADATA wsa;
    SOCKET listen_sock = INVALID_SOCKET;
    struct sockaddr_in addr;

    memset(&ctx, 0, sizeof(ctx));
    if (config_load(config_path, &ctx.cfg) != 0) return -1;
    if (config_selfcheck(&ctx.cfg, NODE_ID_TGS, NODE_TYPE_TGS) != 0) return -1;

    tgs_node = config_get_node(&ctx.cfg, NODE_ID_TGS);
    if (!tgs_node) return -1;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == INVALID_SOCKET) {
        WSACleanup();
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(tgs_node->port);
    addr.sin_addr.s_addr = inet_addr(tgs_node->ip);

    if (bind(listen_sock, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR ||
        listen(listen_sock, 8) == SOCKET_ERROR) {
        closesocket(listen_sock);
        WSACleanup();
        return -1;
    }

    printf("[TGS] listening on %s:%u\n", tgs_node->ip, (unsigned int)tgs_node->port);
    for (;;) {
        SOCKET client = accept(listen_sock, NULL, NULL);
        uint8_t req[TGS_IO_BUF_SIZE];
        uint8_t rep[TGS_IO_BUF_SIZE];
        size_t req_len = 0;
        size_t rep_len = 0;

        if (client == INVALID_SOCKET) continue;
        if (recv_single_packet(client, req, sizeof(req), &req_len) == 0 &&
            handle_tgs_req(&ctx.cfg, req, req_len, rep, sizeof(rep), &rep_len) == 0) {
            send_all(client, rep, rep_len);
        }
        closesocket(client);
    }
}

int main(int argc, char **argv) {
    SetConsoleOutputCP(65001);
    const char *config_path = (argc > 1) ? argv[1] : DEFAULT_CONFIG;
    return start_tgs_server(config_path);
}