#pragma once
/*
 * db/db_ops.h  ——  v_server 业务层 SQLite 操作接口
 *
 * 替代原文件操作：
 *   account_find / account_update_balance  -> db_account_find / db_transfer_atomic
 *   idempotency_check / idempotency_write  -> db_idempotency_check
 *   journal_write_*                        -> SQLite 事务自带原子性，无需单独日志
 *   audit_log_write                        -> db_audit_write
 */

#include "sqlite3.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------- 账户查询 ---------- */
/* 返回 0 成功，-1 账号不存在 */
int db_account_find(sqlite3* db, const char* account_id, double* out_balance);

/* ---------- 原子转账 ----------
 *  在单个 SQLite 事务内：
 *    1. 检查 from_account 余额 >= amount
 *    2. 更新 from/to 余额
 *    3. 写入两条 transactions 记录（支出/收入）
 *    4. 写入幂等记录
 *  成功返回 0，失败返回 -1（余额不足或 DB 错误）
 *  idem_hit: 若 txn_id 已处理则输出 1，直接返回 cached 结果
 */
int db_transfer_atomic(
    sqlite3*    db,
    const char* txn_id,
    const char* client_id,
    const char* from_account,
    const char* to_account,
    double      amount,
    int*        out_idem_hit,   /* 输出：1=命中幂等缓存 */
    int*        out_cached_ok   /* 输出：命中幂等时的历史结果 0=成功 1=失败 */
);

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
    int          idem_hit
);

/* ---------- 用户认证 ---------- */
/* 用 SHA-256 哈希校验密码，返回 0 成功 */
int db_user_auth(sqlite3* db, const char* username, const char* password_plain,
                 char* out_client_id,  /* 至少16字节 */
                 char* out_default_to  /* 至少32字节 */);

/* 根据 client_id 查询 Kc 密钥，out_kc_hex 至少17字节 */
int db_get_kc(sqlite3* db, const char* client_id, char* out_kc_hex);

#ifdef __cplusplus
}
#endif
