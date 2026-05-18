#include "db_init.h"
#include "sqlite3.h"
#include <stdio.h>
#include <string>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

std::string db_default_path() {
#ifdef _WIN32
    char buf[MAX_PATH] = {};
    GetModuleFileNameA(NULL, buf, MAX_PATH);
    std::string path(buf);
    // 去掉 .exe 文件名，找到 bin/ 目录，再跳到上一级 -> db/bank.db
    size_t last = path.rfind('\\');
    if (last != std::string::npos) path = path.substr(0, last); // .../bin
    last = path.rfind('\\');
    if (last != std::string::npos) path = path.substr(0, last); // .../build
    last = path.rfind('\\');
    if (last != std::string::npos) path = path.substr(0, last); // project root
    return path + "\\db\\bank.db";
#else
    return "db/bank.db";
#endif
}

bool db_exec(sqlite3* db, const char* sql) {
    char* errmsg = nullptr;
    int rc = sqlite3_exec(db, sql, nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "[DB] SQL error: %s\nSQL: %s\n", errmsg, sql);
        sqlite3_free(errmsg);
        return false;
    }
    return true;
}

sqlite3* db_open(const std::string& db_path) {
    std::string path = db_path.empty() ? db_default_path() : db_path;

    sqlite3* db = nullptr;
    int rc;

#ifdef _WIN32
    /* 中文路径兼容：用宽字符 API 打开（argv 传入的路径是系统码页 CP_ACP） */
    int wlen = MultiByteToWideChar(CP_ACP, 0, path.c_str(), -1, NULL, 0);
    if (wlen > 0) {
        std::wstring wpath(wlen, L'\0');
        MultiByteToWideChar(CP_ACP, 0, path.c_str(), -1, &wpath[0], wlen);
        rc = sqlite3_open16(wpath.c_str(), &db);
    } else {
        rc = sqlite3_open(path.c_str(), &db);
    }
#else
    rc = sqlite3_open(path.c_str(), &db);
#endif
    if (rc != SQLITE_OK) {
        fprintf(stderr, "[DB] Cannot open database: %s\n", sqlite3_errmsg(db));
        sqlite3_close(db);
        return nullptr;
    }

    // 性能优化
    db_exec(db, "PRAGMA journal_mode=WAL;");
    db_exec(db, "PRAGMA synchronous=NORMAL;");
    db_exec(db, "PRAGMA foreign_keys=ON;");

    // ---- 建表 ----

    // 用户登录表
    db_exec(db,
        "CREATE TABLE IF NOT EXISTS users ("
        "  username    TEXT PRIMARY KEY,"
        "  password_hash TEXT NOT NULL,"   // SHA-256 hex
        "  client_id   TEXT NOT NULL,"
        "  default_to  TEXT NOT NULL DEFAULT ''"
        ");");

    // 账户余额表
    db_exec(db,
        "CREATE TABLE IF NOT EXISTS accounts ("
        "  account_id  TEXT PRIMARY KEY,"
        "  owner       TEXT NOT NULL,"     // 关联 users.username
        "  balance     REAL NOT NULL DEFAULT 0.0"
        ");");

    // 客户端会话密钥 Kc 表
    db_exec(db,
        "CREATE TABLE IF NOT EXISTS credentials ("
        "  client_id   TEXT PRIMARY KEY,"
        "  kc_key      TEXT NOT NULL"      // 16进制字符串
        ");");

    // 流水账表
    db_exec(db,
        "CREATE TABLE IF NOT EXISTS transactions ("
        "  id           INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts           TEXT    NOT NULL,"  // YYYY-MM-DD HH:MM:SS
        "  type         TEXT    NOT NULL,"  // 支出 / 收入
        "  account_id   TEXT    NOT NULL,"  // 本方账号
        "  client_id    TEXT    NOT NULL,"
        "  peer         TEXT    NOT NULL,"  // 对方账号
        "  amount       REAL    NOT NULL,"  // 正=收入 负=支出
        "  balance_after REAL   NOT NULL"
        ");");

    // 审计日志表
    db_exec(db,
        "CREATE TABLE IF NOT EXISTS audit ("
        "  id       INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts_raw   INTEGER NOT NULL,"     // Unix timestamp (服务端 clock())
        "  txn_id   TEXT    NOT NULL,"
        "  client   TEXT    NOT NULL,"
        "  session  INTEGER NOT NULL,"
        "  from_acc TEXT    NOT NULL,"
        "  to_acc   TEXT    NOT NULL,"
        "  amount   REAL    NOT NULL,"
        "  verified INTEGER NOT NULL,"
        "  idem_hit INTEGER NOT NULL DEFAULT 0"
        ");");

    // 常用索引
    db_exec(db, "CREATE INDEX IF NOT EXISTS idx_txn_account ON transactions(account_id);");
    db_exec(db, "CREATE INDEX IF NOT EXISTS idx_txn_ts      ON transactions(ts);");
    db_exec(db, "CREATE INDEX IF NOT EXISTS idx_audit_ts    ON audit(ts_raw);");

    return db;
}

void db_close(sqlite3* db) {
    if (db) sqlite3_close(db);
}
