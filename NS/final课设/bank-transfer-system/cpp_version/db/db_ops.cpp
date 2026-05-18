/*
 * db/db_ops.cpp  ——  v_server 业务层 SQLite 操作实现
 */
#include "db_ops.h"
#include "sqlite3.h"
#include "../common/crypto.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
static uint64_t now_ms_db() { return (uint64_t)GetTickCount64(); }
#else
static uint64_t now_ms_db() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
#endif

/* 当前 ISO 时间字符串，写入 buf（至少20字节），格式 YYYY-MM-DD HH:MM:SS */
static void iso_now(char* buf, int buf_size) {
    time_t t = time(NULL);
    struct tm* tm_info = localtime(&t);
    strftime(buf, buf_size, "%Y-%m-%d %H:%M:%S", tm_info);
}

/* SHA-256 hex（复用 common/crypto.h 中的实现） */
static void sha256_to_hex(const char* input, char out_hex[65]) {
    uint8_t digest[SHA256_DIGEST_SIZE];
    sha256((const uint8_t*)input, strlen(input), digest);
    for (int i = 0; i < 32; i++)
        snprintf(out_hex + i * 2, 3, "%02x", digest[i]);
    out_hex[64] = '\0';
}

/* ---------- 账户查询 ---------- */
int db_account_find(sqlite3* db, const char* account_id, double* out_balance) {
    sqlite3_stmt* stmt;
    int rc = sqlite3_prepare_v2(db,
        "SELECT balance FROM accounts WHERE account_id=? LIMIT 1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, account_id, -1, SQLITE_STATIC);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        *out_balance = sqlite3_column_double(stmt, 0);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1; /* 账号不存在 */
}

/* ---------- 原子转账 ---------- */
int db_transfer_atomic(
    sqlite3*    db,
    const char* txn_id,
    const char* client_id,
    const char* from_account,
    const char* to_account,
    double      amount,
    int*        out_idem_hit,
    int*        out_cached_ok)
{
    *out_idem_hit  = 0;
    *out_cached_ok = 1;

    /* --- 幂等检查（在事务外先查，减少锁持有时间） --- */
    {
        sqlite3_stmt* stmt;
        int rc = sqlite3_prepare_v2(db,
            "SELECT result FROM idempotency WHERE txn_id=? LIMIT 1;",
            -1, &stmt, NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, txn_id, -1, SQLITE_STATIC);
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                *out_idem_hit  = 1;
                *out_cached_ok = sqlite3_column_int(stmt, 0);
                sqlite3_finalize(stmt);
                return *out_cached_ok == 0 ? 0 : -1;
            }
            sqlite3_finalize(stmt);
        }
    }

    /* --- 确保幂等表存在（首次使用时建表） --- */
    sqlite3_exec(db,
        "CREATE TABLE IF NOT EXISTS idempotency("
        "  txn_id TEXT PRIMARY KEY,"
        "  result INTEGER NOT NULL,"
        "  ts     INTEGER NOT NULL"
        ");", NULL, NULL, NULL);

    /* --- 开始 IMMEDIATE 事务（防止并发写冲突） --- */
    if (sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK)
        return -1;

    /* 读取 from 余额 */
    double from_bal = 0.0, to_bal = 0.0;
    if (db_account_find(db, from_account, &from_bal) != 0 ||
        db_account_find(db, to_account,   &to_bal)   != 0 ||
        from_bal < amount) {
        sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1; /* 余额不足 or 账号不存在 */
    }

    char ts_buf[20];
    iso_now(ts_buf, sizeof(ts_buf));
    int ok = 1;
    sqlite3_stmt* stmt;

    /* 更新 from 余额 */
    sqlite3_prepare_v2(db, "UPDATE accounts SET balance=? WHERE account_id=?;",
                       -1, &stmt, NULL);
    sqlite3_bind_double(stmt, 1, from_bal - amount);
    sqlite3_bind_text  (stmt, 2, from_account, -1, SQLITE_STATIC);
    ok &= (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);

    /* 更新 to 余额 */
    sqlite3_prepare_v2(db, "UPDATE accounts SET balance=? WHERE account_id=?;",
                       -1, &stmt, NULL);
    sqlite3_bind_double(stmt, 1, to_bal + amount);
    sqlite3_bind_text  (stmt, 2, to_account, -1, SQLITE_STATIC);
    ok &= (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);

    /* 写 from 流水（支出） */
    sqlite3_prepare_v2(db,
        "INSERT INTO transactions(ts,type,account_id,client_id,peer,amount,balance_after)"
        " VALUES(?,?,?,?,?,?,?);", -1, &stmt, NULL);
    sqlite3_bind_text  (stmt, 1, ts_buf,       -1, SQLITE_STATIC);
    sqlite3_bind_text  (stmt, 2, "支出",       -1, SQLITE_STATIC);
    sqlite3_bind_text  (stmt, 3, from_account, -1, SQLITE_STATIC);
    sqlite3_bind_text  (stmt, 4, client_id,    -1, SQLITE_STATIC);
    sqlite3_bind_text  (stmt, 5, to_account,   -1, SQLITE_STATIC);
    sqlite3_bind_double(stmt, 6, -amount);
    sqlite3_bind_double(stmt, 7, from_bal - amount);
    ok &= (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);

    /* 写 to 流水（收入） */
    sqlite3_prepare_v2(db,
        "INSERT INTO transactions(ts,type,account_id,client_id,peer,amount,balance_after)"
        " VALUES(?,?,?,?,?,?,?);", -1, &stmt, NULL);
    sqlite3_bind_text  (stmt, 1, ts_buf,       -1, SQLITE_STATIC);
    sqlite3_bind_text  (stmt, 2, "收入",       -1, SQLITE_STATIC);
    sqlite3_bind_text  (stmt, 3, to_account,   -1, SQLITE_STATIC);
    sqlite3_bind_text  (stmt, 4, client_id,    -1, SQLITE_STATIC);
    sqlite3_bind_text  (stmt, 5, from_account, -1, SQLITE_STATIC);
    sqlite3_bind_double(stmt, 6, amount);
    sqlite3_bind_double(stmt, 7, to_bal + amount);
    ok &= (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);

    /* 写幂等记录 */
    sqlite3_prepare_v2(db,
        "INSERT OR IGNORE INTO idempotency(txn_id,result,ts) VALUES(?,?,?);",
        -1, &stmt, NULL);
    sqlite3_bind_text (stmt, 1, txn_id, -1, SQLITE_STATIC);
    sqlite3_bind_int  (stmt, 2, ok ? 0 : 1);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)now_ms_db());
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (!ok) {
        sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return -1;
    }

    sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
    *out_cached_ok = 0;
    return 0;
}

/* ---------- 审计日志 ---------- */
void db_audit_write(
    sqlite3*     db,
    const char*  txn_id,
    const char*  client_id,
    uint32_t     session_id,
    const char*  from_acc,
    const char*  to_acc,
    double       amount,
    int          verified,
    int          biz_result,
    int          idem_hit)
{
    if (!db) return;
    sqlite3_stmt* stmt;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO audit(ts_raw,txn_id,client,session,from_acc,to_acc,"
        "amount,verified,idem_hit) VALUES(?,?,?,?,?,?,?,?,?);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) return;
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)now_ms_db());
    sqlite3_bind_text (stmt, 2, txn_id,    -1, SQLITE_STATIC);
    sqlite3_bind_text (stmt, 3, client_id, -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)session_id);
    sqlite3_bind_text (stmt, 5, from_acc,  -1, SQLITE_STATIC);
    sqlite3_bind_text (stmt, 6, to_acc,    -1, SQLITE_STATIC);
    sqlite3_bind_double(stmt, 7, amount);
    sqlite3_bind_int  (stmt, 8, verified);
    sqlite3_bind_int  (stmt, 9, idem_hit);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    (void)biz_result; /* biz_result 已通过 idem_hit + verified 体现 */
}

/* ---------- 用户认证 ---------- */
int db_user_auth(sqlite3* db, const char* username, const char* password_plain,
                 char* out_client_id, char* out_default_to)
{
    /* 第一步：只查 username，判断账号是否存在 */
    sqlite3_stmt* stmt;
    int rc = sqlite3_prepare_v2(db,
        "SELECT client_id, default_to, password_hash FROM users"
        " WHERE username=? LIMIT 1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return -1;  /* -1 = 账号不存在 */
    }

    /* 第二步：校验密码哈希 */
    const char* cid  = (const char*)sqlite3_column_text(stmt, 0);
    const char* dto  = (const char*)sqlite3_column_text(stmt, 1);
    const char* hash = (const char*)sqlite3_column_text(stmt, 2);

    char pwd_hash[65];
    sha256_to_hex(password_plain, pwd_hash);

    if (!hash || strcmp(hash, pwd_hash) != 0) {
        sqlite3_finalize(stmt);
        return -2;  /* -2 = 密码错误 */
    }

    if (cid && out_client_id)  strncpy(out_client_id,  cid, 15);
    if (dto && out_default_to) strncpy(out_default_to, dto, 31);
    sqlite3_finalize(stmt);
    return 0;
}

/* ---------- 查询 Kc 密钥 ---------- */
int db_get_kc(sqlite3* db, const char* client_id, char* out_kc_hex) {
    sqlite3_stmt* stmt;
    int rc = sqlite3_prepare_v2(db,
        "SELECT kc_key FROM credentials WHERE client_id=? LIMIT 1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, client_id, -1, SQLITE_STATIC);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const char* kc = (const char*)sqlite3_column_text(stmt, 0);
        if (kc && out_kc_hex) strncpy(out_kc_hex, kc, 16);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}
