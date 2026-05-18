// Author: Xipeng Jiao (Student ID: *234)
// School of Computer Science, China University of Geosciences (Wuhan)
// Project: Distributed Kerberos+RSA Bank Transfer System
//
// nodes/v_server.cpp — V 服务节点（业务验证 + 转账记账）
//   协议流程：
//     Step 5：收到 V_REQ → 解密 Ticket_v 得 Kcv →
//             验 HMAC → 解密 Authenticator → 验重放 →
//             解密 Encrypted_Biz_Block → 验 RSA 签名 →
//             幂等校验 → 原子记账 → 返回 V_REP
//     Step 6：V_REP Body = E_Kcv[ TS_5+1 || Transfer_Result ]
//
// 依赖：common/protocol.h  common/crypto.h  common/config.h

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../common/config.h"
#include "../common/crypto.h"
#include "../common/protocol.h"
#include "../db/db_init.h"
#include "../db/db_ops.h"

#pragma comment(lib, "Ws2_32.lib")

/* =========================================================
 * 宏常量
 * ========================================================= */
#define NODE_ID_V           "V"
#define DEFAULT_CONFIG      "keys\\nodes.conf"
#define V_IO_BUF_SIZE       8192

/* 账户、幂等、日志文件名（相对 cert_dir 父目录） */
#define ACCOUNTS_FILE       "accounts.json"
#define IDEMPOTENCY_FILE    "idempotency.json"
#define JOURNAL_FILE        "txn_journal.json"

/* 会话缓存上限 */
#define MAX_SESSIONS        64
/* 重放缓存深度（每会话） */
#define REPLAY_CACHE_DEPTH  10

/* =========================================================
 * 业务结构体
 * ========================================================= */

/* TransferPlain 已迁移至 common/protocol.h，此处直接使用 */

/* 会话条目（内存中维护，不落盘） */
typedef struct {
    uint32_t session_id;
    char     client_id[16];
    uint8_t  kcv[DES_KEY_LEN];
    uint64_t expire_time;                     /* Unix 毫秒 */
    uint64_t replay_cache[REPLAY_CACHE_DEPTH];/* 已见 Nonce_C5 */
    int      replay_count;
    int      in_use;
} SessionEntry;

/* 日志条目（PREPARE / COMMITTED / ABORTED） */
typedef struct {
    char     txn_id[32];
    char     state[16];
    char     from_account[32];
    char     to_account[32];
    double   amount;
    uint64_t timestamp;
} JournalEntry;

/* V 服务端上下文 */
typedef struct {
    SysConfig    cfg;
    SessionEntry sessions[MAX_SESSIONS];
    CRITICAL_SECTION session_lock;
    /* 数据目录（cert_dir 父级，用于存放账户/幂等/日志文件） */
    char         data_dir[CONFIG_PATH_MAX];
    /* SQLite 数据库句柄（NULL = 降级到文件模式） */
    sqlite3*     db;
} VServerContext;

/* =========================================================
 * Part-1: 工具函数
 * ========================================================= */

/* 读整文件到堆缓冲区，调用方 free(*data) */
static int read_entire_file(const char *path, uint8_t **data, size_t *len)
{
    FILE *fp;
    long  size;
    uint8_t *buf;

    if (!path || !data || !len) return -1;
    *data = NULL;
    *len  = 0;

    fp = fopen(path, "rb");
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    size = ftell(fp);
    if (size < 0)  { fclose(fp); return -1; }
    if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return -1; }

    buf = (uint8_t *)malloc((size_t)size + 1u);
    if (!buf) { fclose(fp); return -1; }
    if (size > 0 && fread(buf, 1, (size_t)size, fp) != (size_t)size) {
        free(buf); fclose(fp); return -1;
    }
    buf[size] = 0;
    fclose(fp);
    *data = buf;
    *len  = (size_t)size;
    return 0;
}

/* 读 8 字节 DES 密钥文件 */
static int read_des_key_file(const char *path, uint8_t key[DES_KEY_LEN])
{
    uint8_t *data;
    size_t   len;

    if (read_entire_file(path, &data, &len) != 0) return -1;
    if (len < DES_KEY_LEN) { free(data); return -1; }
    memcpy(key, data, DES_KEY_LEN);
    free(data);
    return 0;
}

/* 加载配置中的 DES 密钥（自动解析相对路径） */
static int load_shared_key(const SysConfig *cfg,
                           const char *raw_path,
                           uint8_t key[DES_KEY_LEN])
{
    char resolved[CONFIG_PATH_MAX * 2];
    if (config_resolve_path(cfg, raw_path, resolved, sizeof(resolved)) != 0)
        return -1;
    return read_des_key_file(resolved, key);
}

/* 将字符串复制到定长字节数组（多余部分置 0） */
static void copy_fixed_text(uint8_t *dst, size_t dst_len, const char *src)
{
    memset(dst, 0, dst_len);
    if (src) strncpy((char *)dst, src, dst_len - 1);
}

/* 大端序写 uint32 */
static void write_u32_be(uint8_t *dst, uint32_t value)
{
    uint32_t net = htonl(value);
    memcpy(dst, &net, sizeof(net));
}

/* 大端序写 uint64 */
static void write_u64_be(uint8_t *dst, uint64_t value)
{
    uint64_t net = htonll(value);
    memcpy(dst, &net, sizeof(net));
}

/* 大端序读 uint64 */
static uint64_t read_u64_be(const uint8_t *src)
{
    uint64_t net;
    memcpy(&net, src, sizeof(net));
    return ntohll(net);
}

/* 获取 node wire id */
static uint16_t node_wire_id(const SysConfig *cfg, const char *node_id)
{
    int i;
    if (!cfg || !node_id) return 0;
    for (i = 0; i < cfg->node_count; i++) {
        if (strcmp(cfg->nodes[i].id, node_id) == 0)
            return (uint16_t)(i + 1);
    }
    return 0;
}

/* 当前 Unix 毫秒时间戳 */
static uint64_t now_ms(void)
{
    return (uint64_t)GetTickCount64();
}

/* 追加一行到日志文件（纯文本，简单 fopen append） */
static void append_log(const char *path, const char *line)
{
    FILE *fp = fopen(path, "a");
    if (!fp) return;
    fprintf(fp, "%s\n", line);
    fclose(fp);
}

/* =========================================================
 * Part-2: 文件存储模块
 *   账户文件      accounts.json      —— 简化格式 "ACCOUNT:余额\n"
 *   幂等文件      idempotency.json   —— "TXN_ID:result:process_time\n"
 *   交易日志      txn_journal.json   —— "TXN_ID:STATE:FROM:TO:AMOUNT:TS\n"
 *   审计日志      audit.log          —— 追加文本
 *   安全事件日志  security_events.log—— 追加文本
 * ========================================================= */

/* ---------- 账户操作 ---------- */

/* 从 accounts.json 查询账户余额，返回 0 成功，-1 找不到 */
static int account_find(const char *data_dir,
                        const char *account_no,
                        double     *out_balance)
{
    char path[CONFIG_PATH_MAX * 2];
    uint8_t *data;
    size_t len;
    const char *p;
    char needle[68]; /* account_no 最多 32 字符 + ':' */

    snprintf(path, sizeof(path), "%s\\%s", data_dir, ACCOUNTS_FILE);
    if (read_entire_file(path, &data, &len) != 0) return -1;

    snprintf(needle, sizeof(needle), "%s:", account_no);
    p = strstr((const char *)data, needle);
    if (!p) { free(data); return -1; }
    p += strlen(needle);
    *out_balance = atof(p);
    free(data);
    return 0;
}

/* 更新账户余额：读取全文，替换对应行，回写 */
static int account_update_balance(const char *data_dir,
                                  const char *account_no,
                                  double      new_balance)
{
    char path[CONFIG_PATH_MAX * 2];
    uint8_t *data;
    size_t len;
    char needle[68];
    const char *pos;
    const char *line_end;
    FILE *fp;
    char new_line[96];
    int  new_line_len;

    snprintf(path, sizeof(path), "%s\\%s", data_dir, ACCOUNTS_FILE);
    if (read_entire_file(path, &data, &len) != 0) return -1;

    snprintf(needle, sizeof(needle), "%s:", account_no);
    pos = strstr((const char *)data, needle);
    if (!pos) { free(data); return -1; }

    /* 找到该行末尾 */
    line_end = strchr(pos, '\n');

    /* 构建新文件内容：前段 + 新行 + 后段 */
    new_line_len = snprintf(new_line, sizeof(new_line),
                            "%s:%.2f", account_no, new_balance);
    if (new_line_len < 0) { free(data); return -1; }

    fp = fopen(path, "wb");
    if (!fp) { free(data); return -1; }

    /* 写前段（到 pos 为止） */
    fwrite(data, 1, (size_t)(pos - (const char *)data), fp);
    /* 写新行 */
    fwrite(new_line, 1, (size_t)new_line_len, fp);
    /* 写后段（从 line_end 开始，含换行） */
    if (line_end) {
        fwrite(line_end, 1, strlen(line_end), fp);
    } else {
        fwrite("\n", 1, 1, fp);
    }
    fclose(fp);
    free(data);
    return 0;
}

/* ---------- 幂等检查 ---------- */

/* 检查 txn_id 是否已处理，out_result: 0=成功/1=失败 */
static int idempotency_check(const char *data_dir,
                             const char *txn_id,
                             int        *out_is_processed,
                             int        *out_result)
{
    char path[CONFIG_PATH_MAX * 2];
    uint8_t *data;
    size_t len;
    char needle[40];
    const char *pos;

    *out_is_processed = 0;
    *out_result       = 0;

    snprintf(path, sizeof(path), "%s\\%s", data_dir, IDEMPOTENCY_FILE);
    if (read_entire_file(path, &data, &len) != 0) return 0; /* 文件不存在=未处理 */

    snprintf(needle, sizeof(needle), "%s:", txn_id);
    pos = strstr((const char *)data, needle);
    if (!pos) { free(data); return 0; }

    pos += strlen(needle);
    *out_is_processed = 1;
    *out_result       = atoi(pos); /* 0=成功 1=失败 */
    free(data);
    return 0;
}

/* 写入幂等记录 */
static void idempotency_write(const char *data_dir,
                              const char *txn_id,
                              int         result)
{
    char path[CONFIG_PATH_MAX * 2];
    char line[96];
    snprintf(path, sizeof(path), "%s\\%s", data_dir, IDEMPOTENCY_FILE);
    snprintf(line, sizeof(line), "%s:%d:%llu",
             txn_id, result, (unsigned long long)now_ms());
    append_log(path, line);
}

/* ---------- 交易日志（崩溃恢复用） ---------- */

/* 写 PREPARE 条目 */
static void journal_write_prepare(const char *data_dir,
                                  const JournalEntry *e)
{
    char path[CONFIG_PATH_MAX * 2];
    char line[256];
    snprintf(path, sizeof(path), "%s\\%s", data_dir, JOURNAL_FILE);
    snprintf(line, sizeof(line),
             "TXN:%s:PREPARE:%s:%s:%.2f:%llu",
             e->txn_id, e->from_account, e->to_account,
             e->amount, (unsigned long long)e->timestamp);
    append_log(path, line);
}

/* 将最近一条 PREPARE 更新为 COMMITTED（简单追加 COMMITTED 行） */
static void journal_write_committed(const char *data_dir,
                                    const char *txn_id)
{
    char path[CONFIG_PATH_MAX * 2];
    char line[128];
    snprintf(path, sizeof(path), "%s\\%s", data_dir, JOURNAL_FILE);
    snprintf(line, sizeof(line), "TXN:%s:COMMITTED", txn_id);
    append_log(path, line);
}

/* 将最近一条 PREPARE 更新为 ABORTED */
static void journal_write_aborted(const char *data_dir,
                                  const char *txn_id)
{
    char path[CONFIG_PATH_MAX * 2];
    char line[128];
    snprintf(path, sizeof(path), "%s\\%s", data_dir, JOURNAL_FILE);
    snprintf(line, sizeof(line), "TXN:%s:ABORTED", txn_id);
    append_log(path, line);
}

/* ---------- 审计日志 ---------- */
static void audit_log_write(const SysConfig *cfg,
                            const char      *txn_id,
                            const char      *client_id,
                            uint32_t         session_id,
                            const char      *from_account,
                            const char      *to_account,
                            const char      *amount,
                            int              verify_result,
                            int              biz_result,
                            int              idempotency_hit)
{
    char resolved[CONFIG_PATH_MAX * 2];
    char line[512];
    if (config_resolve_path(cfg, cfg->audit_log, resolved, sizeof(resolved)) != 0)
        return;
    snprintf(line, sizeof(line),
             "[AUDIT] ts=%llu txn=%s client=%s session=%u from=%s to=%s "
             "amount=%s verify=%d biz=%d idem_hit=%d",
             (unsigned long long)now_ms(),
             txn_id, client_id, (unsigned int)session_id,
             from_account, to_account, amount,
             verify_result, biz_result, idempotency_hit);
    append_log(resolved, line);
}

/* ---------- 安全事件日志 ---------- */
static void security_event_log(const SysConfig *cfg,
                               const char      *event_type,
                               const char      *node_id,
                               const char      *client_id,
                               const char      *fail_stage,
                               int              error_code,
                               const char      *detail)
{
    char resolved[CONFIG_PATH_MAX * 2];
    char line[512];
    if (config_resolve_path(cfg, cfg->security_log, resolved, sizeof(resolved)) != 0)
        return;
    snprintf(line, sizeof(line),
             "[SEC] ts=%llu event=%s node=%s client=%s stage=%s err=0x%02X detail=%s",
             (unsigned long long)now_ms(),
             event_type  ? event_type  : "UNKNOWN",
             node_id     ? node_id     : "-",
             client_id   ? client_id   : "-",
             fail_stage  ? fail_stage  : "-",
             (unsigned int)(unsigned char)error_code,
             detail      ? detail      : "");
    append_log(resolved, line);
}

/* ---------- 崩溃恢复：扫描日志中孤立的 PREPARE 条目 ---------- */
static void crash_recover(const char *data_dir)
{
    char path[CONFIG_PATH_MAX * 2];
    uint8_t *data;
    size_t len;
    const char *p;
    char txn_id[33];

    snprintf(path, sizeof(path), "%s\\%s", data_dir, JOURNAL_FILE);
    if (read_entire_file(path, &data, &len) != 0) return; /* 无日志，不需恢复 */

    /* 简单扫描：找到所有 "TXN:xxx:PREPARE" 行，
       若在日志中找不到对应的 "TXN:xxx:COMMITTED" 行，
       则追加 ABORTED（保守策略：回滚未确认事务） */
    p = (const char *)data;
    while ((p = strstr(p, "TXN:")) != NULL) {
        const char *colon1 = strchr(p + 4, ':');
        const char *colon2;
        char state[20];
        int  txn_id_len;

        if (!colon1) break;
        txn_id_len = (int)(colon1 - (p + 4));
        if (txn_id_len <= 0 || txn_id_len > 32) { p = colon1 + 1; continue; }

        memset(txn_id, 0, sizeof(txn_id));
        memcpy(txn_id, p + 4, (size_t)txn_id_len);

        colon2 = strchr(colon1 + 1, ':');
        if (!colon2) { p = colon1 + 1; continue; }
        memset(state, 0, sizeof(state));
        memcpy(state, colon1 + 1,
               (size_t)(colon2 - colon1 - 1) < sizeof(state) - 1
                   ? (size_t)(colon2 - colon1 - 1) : sizeof(state) - 1);

        if (strcmp(state, "PREPARE") == 0) {
            /* 检查是否已有 COMMITTED */
            char committed_needle[72];
            snprintf(committed_needle, sizeof(committed_needle),
                     "TXN:%s:COMMITTED", txn_id);
            if (strstr((const char *)data, committed_needle) == NULL) {
                fprintf(stderr, "[V] crash-recover: aborting txn %s\n", txn_id);
                journal_write_aborted(data_dir, txn_id);
            }
        }
        p = colon1 + 1;
    }
    free(data);
}

/* =========================================================
 * Part-3: 会话管理 + 证书加载 + 密文解析 + 签名原文构建
 * ========================================================= */

/* ---------- 会话管理 ---------- */

/* 查找或创建会话条目（session_id 唯一键），返回指针或 NULL */
static SessionEntry *session_find(VServerContext *ctx, uint32_t session_id)
{
    int i;
    for (i = 0; i < MAX_SESSIONS; i++) {
        if (ctx->sessions[i].in_use &&
            ctx->sessions[i].session_id == session_id)
            return &ctx->sessions[i];
    }
    return NULL;
}

/* 创建会话（如已存在则直接返回），填充 Kcv + expire_time */
static SessionEntry *session_create(VServerContext *ctx,
                                    uint32_t        session_id,
                                    const char     *client_id,
                                    const uint8_t   kcv[DES_KEY_LEN],
                                    uint64_t        expire_time)
{
    int i;
    /* 找空槽 */
    for (i = 0; i < MAX_SESSIONS; i++) {
        if (!ctx->sessions[i].in_use) {
            memset(&ctx->sessions[i], 0, sizeof(SessionEntry));
            ctx->sessions[i].in_use     = 1;
            ctx->sessions[i].session_id = session_id;
            copy_fixed_text((uint8_t *)ctx->sessions[i].client_id, 16, client_id);
            memcpy(ctx->sessions[i].kcv, kcv, DES_KEY_LEN);
            ctx->sessions[i].expire_time  = expire_time;
            ctx->sessions[i].replay_count = 0;
            return &ctx->sessions[i];
        }
    }
    return NULL; /* 会话表满 */
}

/* 清理过期会话 */
static void session_destroy_expired(VServerContext *ctx)
{
    int i;
    uint64_t ts = now_ms();
    for (i = 0; i < MAX_SESSIONS; i++) {
        if (ctx->sessions[i].in_use && ctx->sessions[i].expire_time < ts)
            ctx->sessions[i].in_use = 0;
    }
}

/* 重放检测：nonce 是否在 replay_cache 中 */
static int replay_cache_check(SessionEntry *sess, uint64_t nonce)
{
    int i;
    for (i = 0; i < sess->replay_count && i < REPLAY_CACHE_DEPTH; i++) {
        if (sess->replay_cache[i] == nonce) return -1; /* 重放 */
    }
    /* 未见过：写入缓存（环形，淘汰最旧的） */
    if (sess->replay_count < REPLAY_CACHE_DEPTH) {
        sess->replay_cache[sess->replay_count++] = nonce;
    } else {
        /* 循环覆盖：简单前移 */
        memmove(sess->replay_cache, sess->replay_cache + 1,
                (REPLAY_CACHE_DEPTH - 1) * sizeof(uint64_t));
        sess->replay_cache[REPLAY_CACHE_DEPTH - 1] = nonce;
    }
    return 0;
}

/* ---------- 解密 Ticket_v ---------- */
static int parse_ticket_v(const SysConfig *cfg,
                          const uint8_t   *cipher,
                          size_t           cipher_len,
                          Ticket_v        *ticket_out)
{
    uint8_t kv[DES_KEY_LEN];
    uint8_t plain[256];
    size_t  plain_len;

    if (load_shared_key(cfg, cfg->kv_key, kv) != 0) return -1;
    if (des_cbc_decrypt(cipher, cipher_len, kv,
                        plain, sizeof(plain), &plain_len) != 0) return -1;
    if (plain_len != sizeof(Ticket_v)) return -1;
    memcpy(ticket_out, plain, sizeof(Ticket_v));
    return 0;
}

/* ---------- 解密 Authenticator（V 阶段，Kcv 保护） ---------- */
static int parse_authenticator_v(const uint8_t   *cipher,
                                 size_t           cipher_len,
                                 const uint8_t    kcv[DES_KEY_LEN],
                                 Authenticator   *auth_out)
{
    uint8_t plain[256];
    size_t  plain_len;

    if (des_cbc_decrypt(cipher, cipher_len, kcv,
                        plain, sizeof(plain), &plain_len) != 0) return -1;
    if (plain_len != sizeof(Authenticator)) return -1;
    memcpy(auth_out, plain, sizeof(Authenticator));
    return 0;
}

/* ---------- 解密 Encrypted_Biz_Block ----------
 *  布局（客户端加密前）：
 *    TransferPlain (sizeof) || Signature_Blob_Len(4BE) || Signature_Blob
 *  全部用 Kcv DES-CBC 加密
 */
static int parse_biz_block(const uint8_t  *cipher,
                           size_t          cipher_len,
                           const uint8_t   kcv[DES_KEY_LEN],
                           TransferPlain  *tp_out,
                           uint8_t        *sig_out,
                           size_t          sig_out_size,
                           size_t         *sig_len_out)
{
    uint8_t plain[2048];
    size_t  plain_len;
    uint32_t sig_len_net;
    uint32_t sig_len_host;

    if (des_cbc_decrypt(cipher, cipher_len, kcv,
                        plain, sizeof(plain), &plain_len) != 0) return -1;

    /* 最小长度：TransferPlain + 4 字节 sig_len */
    if (plain_len < sizeof(TransferPlain) + 4u) return -1;

    memcpy(tp_out, plain, sizeof(TransferPlain));

    memcpy(&sig_len_net, plain + sizeof(TransferPlain), 4u);
    sig_len_host = ntohl(sig_len_net);

    if (plain_len < sizeof(TransferPlain) + 4u + sig_len_host) return -1;
    if (sig_len_host > sig_out_size) return -1;

    memcpy(sig_out, plain + sizeof(TransferPlain) + 4u, sig_len_host);
    *sig_len_out = (size_t)sig_len_host;
    return 0;
}

/* ---------- 证书加载（从 cert_dir 按 Client_Cert_ID 读取 PEM 公钥） ---------- */
static int load_cert_pubkey(const SysConfig *cfg,
                            const char      *cert_id,
                            char            *pem_buf,
                            size_t           pem_buf_size)
{
    char cert_path[CONFIG_PATH_MAX * 2];
    char resolved_dir[CONFIG_PATH_MAX * 2];
    uint8_t *data;
    size_t   len;

    if (config_resolve_path(cfg, cfg->cert_dir,
                            resolved_dir, sizeof(resolved_dir)) != 0)
        return -1;

    /* cert_id 用作文件名（如 CLIENT_A.pem），防路径穿越：拒绝含 '/' '\' '..' */
    if (strchr(cert_id, '/') || strchr(cert_id, '\\') ||
        strstr(cert_id, "..")) return -1;

    snprintf(cert_path, sizeof(cert_path), "%s\\%s.pem", resolved_dir, cert_id);

    if (read_entire_file(cert_path, &data, &len) != 0) return -1;
    if (len >= pem_buf_size) { free(data); return -1; }

    memcpy(pem_buf, data, len);
    pem_buf[len] = '\0';
    free(data);
    return 0;
}

/* ---------- 构建签名原文 sign_base(TransferPlain) ----------
 *  规则：txn_id | client_id | from | to | amount | currency | timestamp_ms
 *  各字段以 '|' 分隔，拼接为 ASCII 字符串
 */
static int build_sign_base(const TransferPlain *tp,
                           uint8_t *out, size_t out_size, size_t *out_len)
{
    char txn_id[33], client_id[17], from[33], to[33], amount[17], currency[4];
    char buf[512];
    int  written;
    uint64_t ts;

    /* 拷贝并确保以 \0 结尾 */
    memset(txn_id,    0, sizeof(txn_id));
    memset(client_id, 0, sizeof(client_id));
    memset(from,      0, sizeof(from));
    memset(to,        0, sizeof(to));
    memset(amount,    0, sizeof(amount));
    memset(currency,  0, sizeof(currency));

    memcpy(txn_id,    tp->txn_id,      32);
    memcpy(client_id, tp->client_id,   16);
    memcpy(from,      tp->from_account,32);
    memcpy(to,        tp->to_account,  32);
    memcpy(amount,    tp->amount,      16);
    memcpy(currency,  tp->currency,     3);

    ts = ntohll(tp->timestamp_ms); /* 大端序 → 主机序 */

    written = snprintf(buf, sizeof(buf),
                       "%s|%s|%s|%s|%s|%s|%llu",
                       txn_id, client_id, from, to, amount, currency,
                       (unsigned long long)ts);
    if (written < 0 || (size_t)written >= sizeof(buf)) return -1;
    if ((size_t)written >= out_size) return -1;

    memcpy(out, buf, (size_t)written);
    *out_len = (size_t)written;
    return 0;
}

/* =========================================================
 * Part-4: V_REP 构建 + 核心请求处理 + TCP 主循环
 * ========================================================= */

/* ---------- 构建 V_REP 响应包 ----------
 *  Body TLV: TLV_ENC_V_RESULT → E_Kcv[ TS_5+1(8B) || result(1B) ]
 */
static int build_v_rep_packet(const SysConfig *cfg,
                              const char      *client_id,
                              const uint8_t    kcv[DES_KEY_LEN],
                              uint32_t         session_id,
                              uint32_t         sequence_no,
                              uint64_t         ts_5,
                              uint8_t          transfer_result,
                              uint8_t         *out_packet,
                              size_t           out_size,
                              size_t          *out_len)
{
    uint8_t plain[16];
    uint8_t enc[64];
    uint8_t body[128];
    size_t  enc_len, body_len, total_len;
    PacketHeader hdr;
    TLV field;
    uint64_t ts_reply;

    /* 明文：TS_5+1（8B 大端） || Transfer_Result（1B） */
    ts_reply = ts_5 + 1u;
    write_u64_be(plain, ts_reply);
    plain[8] = transfer_result;

    if (des_cbc_encrypt(plain, 9u, kcv, enc, sizeof(enc), &enc_len) != 0)
        return -1;

    field.type   = TLV_ENC_V_RESULT;
    field.length = (uint32_t)enc_len;
    field.value  = enc;
    if (tlv_encode(&field, 1, body, sizeof(body), &body_len) != 0) return -1;

    total_len = KR_HEADER_LENGTH + body_len;
    if (total_len > out_size) return -1;

    packet_header_init(&hdr);
    hdr.message_type = MSG_V_REP;
    hdr.crypto_suite = cfg->default_suite;
    hdr.flags        = FLAGS_AUTH_KRB_RSA;
    hdr.sequence_no  = sequence_no;
    hdr.session_id   = session_id;
    hdr.timestamp_ms = now_ms();
    if (crypto_gen_nonce64(&hdr.nonce) != 0) return -1;
    hdr.src_node_id  = node_wire_id(cfg, NODE_ID_V);
    hdr.dst_node_id  = node_wire_id(cfg, client_id);
    hdr.total_length = (uint32_t)total_len;
    packet_header_hton(&hdr);
    if (packet_compute_integrity_tag(&hdr, body, body_len,
                                     kcv, DES_KEY_LEN) != 0) return -1;

    memcpy(out_packet, &hdr, KR_HEADER_LENGTH);
    memcpy(out_packet + KR_HEADER_LENGTH, body, body_len);
    *out_len = total_len;
    return 0;
}

/* ---------- 发送错误响应（无 HMAC，仅 Header + error_code） ---------- */
static void send_error_rep(SOCKET sock,
                           const SysConfig *cfg,
                           uint8_t  error_code,
                           uint32_t sequence_no)
{
    uint8_t pkt[KR_HEADER_LENGTH];
    PacketHeader hdr;
    packet_header_init(&hdr);
    hdr.message_type = MSG_ERR_REP;
    hdr.crypto_suite = cfg->default_suite;
    hdr.flags        = 0;
    hdr.sequence_no  = sequence_no;
    hdr.session_id   = 0;
    hdr.timestamp_ms = now_ms();
    hdr.total_length = KR_HEADER_LENGTH;
    /* 将 error_code 放入 reserved[0] */
    hdr.reserved[0]  = error_code;
    packet_header_hton(&hdr);
    memcpy(pkt, &hdr, KR_HEADER_LENGTH);
    send(sock, (const char *)pkt, KR_HEADER_LENGTH, 0);
}

/* ---------- 核心处理：V_REQ → V_REP ---------- */
static int handle_v_req(VServerContext  *ctx,
                        SOCKET           sock,
                        const uint8_t   *request,
                        size_t           request_len)
{
    PacketHeader hdr_net, hdr_host;
    TLV          fields[8];
    int          field_count;
    const TLV   *ticket_field, *auth_field, *biz_field, *cert_id_field;

    Ticket_v      ticket;
    Authenticator auth;
    TransferPlain tp;
    uint8_t       sig_buf[RSA_SIG_MAX_LEN];
    size_t        sig_len = 0;
    uint8_t       sign_base[512];
    size_t        sign_base_len = 0;
    char          pem_pubkey[4096];
    char          cert_id[64];
    char          client_id[17];

    uint32_t session_id_ticket;
    uint64_t ts_4, lifetime_4, ts_5, nonce_c5;
    uint64_t expire_ms;
    uint64_t cur_ms;

    SessionEntry *sess = NULL;
    int  is_processed = 0, cached_result = 0;
    uint8_t transfer_result = 1; /* 默认失败 */

    double from_balance = 0.0, to_balance = 0.0, txn_amount = 0.0;
    JournalEntry je;
    uint8_t  rep[V_IO_BUF_SIZE];
    size_t   rep_len = 0;

    /* ---- 1. 基础包头解析 ---- */
    if (!request || request_len < KR_HEADER_LENGTH) return -1;
    memcpy(&hdr_net, request, KR_HEADER_LENGTH);
    hdr_host = hdr_net;
    packet_header_ntoh(&hdr_host);

    if (hdr_host.magic != KR_MAGIC || hdr_host.version != KR_VERSION) {
        send_error_rep(sock, &ctx->cfg, ERR_BAD_MAGIC, 0);
        return -1;
    }
    if (hdr_host.message_type != MSG_V_REQ) {
        send_error_rep(sock, &ctx->cfg, ERR_BAD_MAGIC, hdr_host.sequence_no);
        return -1;
    }
    if (hdr_host.total_length != (uint32_t)request_len) {
        send_error_rep(sock, &ctx->cfg, ERR_BAD_LENGTH, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 2. TLV 解码 Body ---- */
    if (tlv_decode(request + KR_HEADER_LENGTH,
                   request_len - KR_HEADER_LENGTH,
                   fields, 8, &field_count) != 0) {
        send_error_rep(sock, &ctx->cfg, ERR_BAD_LENGTH, hdr_host.sequence_no);
        return -1;
    }

    ticket_field  = tlv_find(fields, field_count, TLV_TICKET_V);
    auth_field    = tlv_find(fields, field_count, TLV_AUTHENTICATOR);
    biz_field     = tlv_find(fields, field_count, TLV_ENC_BIZ_BLOCK);
    cert_id_field = tlv_find(fields, field_count, TLV_CLIENT_CERT_ID);

    if (!ticket_field || !auth_field || !biz_field || !cert_id_field) {
        send_error_rep(sock, &ctx->cfg, ERR_BAD_LENGTH, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 3. 解密 Ticket_v 得 Kcv ---- */
    if (parse_ticket_v(&ctx->cfg,
                       ticket_field->value, ticket_field->length,
                       &ticket) != 0) {
        security_event_log(&ctx->cfg, "TICKET_DECRYPT_FAIL", NODE_ID_V,
                           "-", "TICKET_DECRYPT", ERR_TICKET_DECRYPT_FAIL, "");
        send_error_rep(sock, &ctx->cfg,
                       ERR_TICKET_DECRYPT_FAIL, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 4. 用 Kcv 验 HMAC ---- */
    if (packet_verify_integrity_tag(&hdr_net,
                                    request + KR_HEADER_LENGTH,
                                    request_len - KR_HEADER_LENGTH,
                                    ticket.kcv, DES_KEY_LEN) != 0) {
        memset(client_id, 0, sizeof(client_id));
        memcpy(client_id, ticket.id_c, 16);
        security_event_log(&ctx->cfg, "HMAC_FAIL", NODE_ID_V,
                           client_id, "HMAC_VERIFY", ERR_HMAC_FAIL, "");
        send_error_rep(sock, &ctx->cfg, ERR_HMAC_FAIL, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 5. 检查 Ticket_v 有效期 ---- */
    ts_4       = ntohll(ticket.ts_4);
    lifetime_4 = (uint64_t)ntohl(ticket.lifetime_4);
    cur_ms     = now_ms();
    expire_ms  = ts_4 + lifetime_4 * 1000u;

    if (cur_ms > expire_ms) {
        memset(client_id, 0, sizeof(client_id));
        memcpy(client_id, ticket.id_c, 16);
        security_event_log(&ctx->cfg, "TICKET_EXPIRED", NODE_ID_V,
                           client_id, "TICKET_VERIFY", ERR_TICKET_EXPIRED, "");
        send_error_rep(sock, &ctx->cfg,
                       ERR_TICKET_EXPIRED, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 6. 检查 ID_V 是否指向本节点 ---- */
    {
        char id_v_str[17];
        memset(id_v_str, 0, sizeof(id_v_str));
        memcpy(id_v_str, ticket.id_v, 16);
        if (strcmp(id_v_str, NODE_ID_V) != 0) {
            send_error_rep(sock, &ctx->cfg,
                           ERR_SERVICE_MISMATCH, hdr_host.sequence_no);
            return -1;
        }
    }

    /* ---- 7. 检查 Header.session_id == Ticket_v.session_id ---- */
    session_id_ticket = ntohl(ticket.session_id);
    if (hdr_host.session_id != session_id_ticket) {
        send_error_rep(sock, &ctx->cfg,
                       ERR_SESSION_MISMATCH, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 8. 查找 / 创建会话 ---- */
    EnterCriticalSection(&ctx->session_lock);
    session_destroy_expired(ctx);
    sess = session_find(ctx, session_id_ticket);
    if (!sess) {
        /* 首次使用此 Ticket_v，建立会话 */
        memset(client_id, 0, sizeof(client_id));
        memcpy(client_id, ticket.id_c, 16);
        sess = session_create(ctx, session_id_ticket, client_id,
                              ticket.kcv, expire_ms);
    }
    if (!sess) {
        LeaveCriticalSection(&ctx->session_lock);
        send_error_rep(sock, &ctx->cfg,
                       ERR_SESSION_MISMATCH, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 9. 解密 Authenticator ---- */
    if (parse_authenticator_v(auth_field->value, auth_field->length,
                              ticket.kcv, &auth) != 0) {
        LeaveCriticalSection(&ctx->session_lock);
        security_event_log(&ctx->cfg, "AUTH_DECRYPT_FAIL", NODE_ID_V,
                           (char *)ticket.id_c, "AUTH_DECRYPT",
                           ERR_HMAC_FAIL, "");
        send_error_rep(sock, &ctx->cfg, ERR_HMAC_FAIL, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 10. 验 ID_C / AD_C 一致性 ---- */
    if (memcmp(ticket.id_c, auth.id_c, 16) != 0 ||
        memcmp(ticket.ad_c, auth.ad_c, 32) != 0) {
        LeaveCriticalSection(&ctx->session_lock);
        security_event_log(&ctx->cfg, "AUTH_MISMATCH", NODE_ID_V,
                           (char *)ticket.id_c, "AUTH_VERIFY",
                           ERR_AUTH_MISMATCH, "id_c or ad_c mismatch");
        send_error_rep(sock, &ctx->cfg,
                       ERR_AUTH_MISMATCH, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 11. 重放检测（Nonce_C5） ---- */
    ts_5     = ntohll(auth.ts_5);
    nonce_c5 = ntohll(auth.nonce_c5);
    if (replay_cache_check(sess, nonce_c5) != 0) {
        LeaveCriticalSection(&ctx->session_lock);
        security_event_log(&ctx->cfg, "REPLAY_DETECTED", NODE_ID_V,
                           (char *)ticket.id_c, "REPLAY_CHECK",
                           ERR_REPLAY_DETECTED, "nonce reused");
        send_error_rep(sock, &ctx->cfg,
                       ERR_REPLAY_DETECTED, hdr_host.sequence_no);
        return -1;
    }
    LeaveCriticalSection(&ctx->session_lock);

    /* ---- 12. 解密 Encrypted_Biz_Block ---- */
    if (parse_biz_block(biz_field->value, biz_field->length,
                        ticket.kcv,
                        &tp, sig_buf, sizeof(sig_buf), &sig_len) != 0) {
        send_error_rep(sock, &ctx->cfg,
                       ERR_TICKET_DECRYPT_FAIL, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 13. 加载客户端证书公钥 ---- */
    memset(cert_id, 0, sizeof(cert_id));
    {
        size_t copy_len = cert_id_field->length < sizeof(cert_id) - 1
                          ? cert_id_field->length : sizeof(cert_id) - 1;
        memcpy(cert_id, cert_id_field->value, copy_len);
    }
    if (load_cert_pubkey(&ctx->cfg, cert_id,
                         pem_pubkey, sizeof(pem_pubkey)) != 0) {
        security_event_log(&ctx->cfg, "CERT_INVALID", NODE_ID_V,
                           (char *)ticket.id_c, "CERT_LOAD",
                           ERR_CERT_INVALID, cert_id);
        send_error_rep(sock, &ctx->cfg,
                       ERR_CERT_INVALID, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 14. 验 RSA 签名 ---- */
    if (build_sign_base(&tp, sign_base, sizeof(sign_base),
                        &sign_base_len) != 0 ||
        rsa_verify_sha256(sign_base, sign_base_len,
                          pem_pubkey, sig_buf, sig_len) != 0) {
        security_event_log(&ctx->cfg, "SIGNATURE_INVALID", NODE_ID_V,
                           (char *)ticket.id_c, "RSA_VERIFY",
                           ERR_SIGNATURE_INVALID, "");
        send_error_rep(sock, &ctx->cfg,
                       ERR_SIGNATURE_INVALID, hdr_host.sequence_no);
        return -1;
    }

    /* ---- 15-16. 幂等校验 + 原子记账（SQLite 事务） ---- */
    memset(client_id, 0, sizeof(client_id));
    memcpy(client_id, ticket.id_c, 16);
    txn_amount = atof(tp.amount);

    printf("[V]   << V_REQ  client=%-12s  %s -> %s  ¥%s\n",
           client_id, tp.from_account, tp.to_account, tp.amount);

    if (ctx->db) {
        /* === SQLite 路径 === */
        int idem_hit = 0, cached_ok = 1;
        int db_rc = db_transfer_atomic(
            ctx->db, tp.txn_id, client_id,
            tp.from_account, tp.to_account, txn_amount,
            &idem_hit, &cached_ok);

        if (idem_hit) {
            printf("[V]   == 幂等重复请求  txn=%.8s...  cached=%s\n",
                   tp.txn_id, cached_ok == 0 ? "OK" : "FAIL");
            db_audit_write(ctx->db, tp.txn_id, client_id, session_id_ticket,
                           tp.from_account, tp.to_account, txn_amount,
                           1, cached_ok, 1);
            build_v_rep_packet(&ctx->cfg, client_id, ticket.kcv,
                               session_id_ticket, hdr_host.sequence_no,
                               ts_5, (uint8_t)cached_ok,
                               rep, sizeof(rep), &rep_len);
            send(sock, (const char *)rep, (int)rep_len, 0);
            return 0;
        }
        transfer_result = (db_rc == 0) ? 0 : 1;

        /* ---- 17. 写审计日志（SQLite） ---- */
        db_audit_write(ctx->db, tp.txn_id, client_id, session_id_ticket,
                       tp.from_account, tp.to_account, txn_amount,
                       1, (int)transfer_result, 0);
    } else {
        /* === 降级：文件存储路径（保留兼容性） === */
        idempotency_check(ctx->data_dir, tp.txn_id,
                          &is_processed, &cached_result);
        if (is_processed) {
            printf("[V]   == 幂等重复请求  txn=%.8s...  cached=%s\n",
                   tp.txn_id, cached_result == 0 ? "OK" : "FAIL");
            audit_log_write(&ctx->cfg, tp.txn_id, client_id, session_id_ticket,
                            tp.from_account, tp.to_account, tp.amount,
                            1, cached_result, 1);
            build_v_rep_packet(&ctx->cfg, client_id, ticket.kcv,
                               session_id_ticket, hdr_host.sequence_no,
                               ts_5, (uint8_t)cached_result,
                               rep, sizeof(rep), &rep_len);
            send(sock, (const char *)rep, (int)rep_len, 0);
            return 0;
        }
        /* 文件方式记账（原逻辑保持不变） */
        memset(&je, 0, sizeof(je));
        memcpy(je.txn_id,       tp.txn_id,       32);
        memcpy(je.from_account, tp.from_account, 32);
        memcpy(je.to_account,   tp.to_account,   32);
        memcpy(je.state,        "PREPARE",        7);
        je.amount    = txn_amount;
        je.timestamp = cur_ms;
        journal_write_prepare(ctx->data_dir, &je);
        if (account_find(ctx->data_dir, tp.from_account, &from_balance) != 0 ||
            account_find(ctx->data_dir, tp.to_account,   &to_balance)   != 0 ||
            from_balance < txn_amount) {
            journal_write_aborted(ctx->data_dir, tp.txn_id);
            transfer_result = 1;
        } else {
            int ok1 = account_update_balance(ctx->data_dir, tp.from_account,
                                             from_balance - txn_amount);
            int ok2 = account_update_balance(ctx->data_dir, tp.to_account,
                                             to_balance + txn_amount);
            if (ok1 != 0 || ok2 != 0) {
                if (ok1 == 0)
                    account_update_balance(ctx->data_dir, tp.from_account, from_balance);
                journal_write_aborted(ctx->data_dir, tp.txn_id);
                transfer_result = 1;
            } else {
                idempotency_write(ctx->data_dir, tp.txn_id, 0);
                journal_write_committed(ctx->data_dir, tp.txn_id);
                transfer_result = 0;
            }
        }
        /* ---- 17. 写审计日志（文件） ---- */
        audit_log_write(&ctx->cfg, tp.txn_id, client_id, session_id_ticket,
                        tp.from_account, tp.to_account, tp.amount,
                        1, (int)transfer_result, 0);
    }

    if (transfer_result == 0)
        printf("[V]   >> V_REP OK   转账成功  %s -> %s  ¥%s\n",
               tp.from_account, tp.to_account, tp.amount);
    else
        printf("[V]   >> V_REP FAIL 转账失败（余额不足）  client=%s\n", client_id);

    /* ---- 18. 构建并发送 V_REP ---- */
    if (build_v_rep_packet(&ctx->cfg, client_id, ticket.kcv,
                           session_id_ticket, hdr_host.sequence_no,
                           ts_5, transfer_result,
                           rep, sizeof(rep), &rep_len) != 0) return -1;

    send(sock, (const char *)rep, (int)rep_len, 0);
    return 0;
}

/* ---------- TCP IO 工具 ---------- */
static int recv_single_packet(SOCKET sock,
                              uint8_t *buf, size_t buf_size,
                              size_t *out_len)
{
    int ret = recv(sock, (char *)buf, (int)buf_size, 0);
    if (ret <= 0) return -1;
    *out_len = (size_t)ret;
    return 0;
}

/* ---------- 每连接处理线程参数 ---------- */
typedef struct {
    VServerContext *ctx;
    SOCKET          sock;
} ConnThreadArgs;

static DWORD WINAPI conn_thread(LPVOID arg)
{
    ConnThreadArgs *a = (ConnThreadArgs *)arg;
    uint8_t req[V_IO_BUF_SIZE];
    size_t  req_len = 0;

    if (recv_single_packet(a->sock, req, sizeof(req), &req_len) == 0) {
        handle_v_req(a->ctx, a->sock, req, req_len);
    }
    closesocket(a->sock);
    free(a);
    return 0;
}

/* ---------- V 服务端启动 ---------- */
static int start_v_server(const char *config_path)
{
    VServerContext ctx;
    const NodeEntry *v_node;
    WSADATA wsa;
    SOCKET listen_sock = INVALID_SOCKET;
    struct sockaddr_in addr;
    char resolved_cert[CONFIG_PATH_MAX * 2];
    char *last_sep;

    memset(&ctx, 0, sizeof(ctx));
    if (config_load(config_path, &ctx.cfg) != 0) {
        fprintf(stderr, "[V] config_load failed\n");
        return -1;
    }
    if (config_selfcheck(&ctx.cfg, NODE_ID_V, NODE_TYPE_V) != 0) {
        fprintf(stderr, "[V] selfcheck failed\n");
        return -1;
    }

    /* 推导 data_dir：cert_dir 的父目录 */
    if (config_resolve_path(&ctx.cfg, ctx.cfg.cert_dir,
                            resolved_cert, sizeof(resolved_cert)) != 0) {
        fprintf(stderr, "[V] cannot resolve cert_dir\n");
        return -1;
    }
    strncpy(ctx.data_dir, resolved_cert, sizeof(ctx.data_dir) - 1);
    /* 去掉最后一个路径分量得到父目录（兼容正反斜杠混合路径） */
    {
        char *s1 = strrchr(ctx.data_dir, '\\');
        char *s2 = strrchr(ctx.data_dir, '/');
        last_sep = (s1 && s2) ? (s1 > s2 ? s1 : s2) : (s1 ? s1 : s2);
    }
    if (last_sep && last_sep != ctx.data_dir) {
        *last_sep = '\0';
    }

    /* 崩溃恢复（文件模式降级时仍执行） */
    crash_recover(ctx.data_dir);

    /* 打开 SQLite 数据库（优先使用 db/bank.db） */
    {
        char db_path[CONFIG_PATH_MAX * 2];
        /* data_dir 即 project root/keys 的父目录，bank.db 放同级 db/ */
        snprintf(db_path, sizeof(db_path), "%s\\..\\db\\bank.db", ctx.data_dir);
        ctx.db = db_open(db_path);
        if (!ctx.db)
            fprintf(stderr, "[V] WARNING: SQLite open failed, falling back to file storage\n");
        else
            printf("[V] SQLite database: %s\n", db_path);
    }

    InitializeCriticalSection(&ctx.session_lock);

    v_node = config_get_node(&ctx.cfg, NODE_ID_V);
    if (!v_node) {
        fprintf(stderr, "[V] node V not found in config\n");
        return -1;
    }

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == INVALID_SOCKET) { WSACleanup(); return -1; }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(v_node->port);
    addr.sin_addr.s_addr = inet_addr(v_node->ip);

    if (bind(listen_sock, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR ||
        listen(listen_sock, 16) == SOCKET_ERROR) {
        closesocket(listen_sock);
        WSACleanup();
        return -1;
    }

    printf("[V] listening on %s:%u\n",
           v_node->ip, (unsigned int)v_node->port);

    for (;;) {
        SOCKET client = accept(listen_sock, NULL, NULL);
        ConnThreadArgs *args;
        HANDLE hThread;

        if (client == INVALID_SOCKET) continue;

        args = (ConnThreadArgs *)malloc(sizeof(ConnThreadArgs));
        if (!args) { closesocket(client); continue; }
        args->ctx  = &ctx;
        args->sock = client;

        hThread = CreateThread(NULL, 0, conn_thread, args, 0, NULL);
        if (hThread) {
            CloseHandle(hThread);
        } else {
            closesocket(client);
            free(args);
        }
    }
    /* 正常情况不可达 */
    DeleteCriticalSection(&ctx.session_lock);
    db_close(ctx.db);
    closesocket(listen_sock);
    WSACleanup();
    return 0;
}

/* ---------- main ---------- */
int main(int argc, char **argv)
{
    SetConsoleOutputCP(65001);
    const char *config_path = (argc > 1) ? argv[1] : DEFAULT_CONFIG;
    return start_v_server(config_path);
}
