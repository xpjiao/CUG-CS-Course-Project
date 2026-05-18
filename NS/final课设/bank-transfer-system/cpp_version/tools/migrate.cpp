/*
 * tools/migrate.cpp
 * 一次性数据迁移工具：把文件型存储全部导入 SQLite bank.db
 *
 * 迁移顺序：
 *   1. user_auth.csv   -> users        (密码做 SHA-256 哈希)
 *   2. accounts.json   -> accounts
 *   3. kc_map.json     -> credentials
 *   4. txn_ACC_*.log   -> transactions
 *   5. audit.log       -> audit
 *
 * 编译后直接运行：  migrate.exe [project_root]
 *   project_root 默认为可执行文件上两级目录
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <string>
#include <vector>
#include <windows.h>

#include "db_init.h"
#include "sqlite3.h"
#include "crypto.h"   // sha256_init / sha256_update / sha256_final

// ---- 工具函数 ----

// 把 SHA-256 原始字节转为 64 字符 hex 字符串
static std::string sha256_hex(const std::string& input) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t*)input.c_str(), input.size());
    uint8_t digest[SHA256_DIGEST_SIZE];
    sha256_final(&ctx, digest);
    char hex[65] = {};
    for (int i = 0; i < 32; i++)
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    return std::string(hex);
}

// 去掉字符串两端空白和换行，以及 UTF-8 BOM
static std::string trim(const std::string& s) {
    size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    size_t e = s.find_last_not_of(" \t\r\n");
    std::string r = s.substr(b, e - b + 1);
    // 剥离 UTF-8 BOM (EF BB BF)
    if (r.size() >= 3 &&
        (unsigned char)r[0] == 0xEF &&
        (unsigned char)r[1] == 0xBB &&
        (unsigned char)r[2] == 0xBF)
        r = r.substr(3);
    return r;
}

// 按 delim 分割字符串
static std::vector<std::string> split(const std::string& s, char delim) {
    std::vector<std::string> v;
    std::string cur;
    for (char c : s) {
        if (c == delim) { v.push_back(cur); cur.clear(); }
        else cur += c;
    }
    v.push_back(cur);
    return v;
}

// 递归列举目录下所有 txn_ACC_*.log 文件路径
static std::vector<std::string> find_txn_logs(const std::string& logs_dir) {
    std::vector<std::string> result;
    WIN32_FIND_DATAA fd;
    std::string pattern = logs_dir + "\\txn_ACC_*.log";
    HANDLE h = FindFirstFileA(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return result;
    do {
        result.push_back(logs_dir + "\\" + fd.cFileName);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return result;
}

// 获取 project root（migrate.exe 在 bin/，上两级为 project root）
static std::string get_project_root(const char* argv0) {
    char buf[MAX_PATH] = {};
    GetModuleFileNameA(NULL, buf, MAX_PATH);
    std::string path(buf);
    size_t p = path.rfind('\\'); if (p != std::string::npos) path = path.substr(0, p); // bin/
    p = path.rfind('\\'); if (p != std::string::npos) path = path.substr(0, p);        // build/
    p = path.rfind('\\'); if (p != std::string::npos) path = path.substr(0, p);        // root
    return path;
}

// ---- 迁移函数 ----

static int migrate_users(sqlite3* db, const std::string& csv_path) {
    FILE* f = fopen(csv_path.c_str(), "r");
    if (!f) { fprintf(stderr, "[migrate] Cannot open %s\n", csv_path.c_str()); return -1; }

    int count = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        std::string s = trim(line);
        if (s.empty() || s[0] == '#') continue;

        auto cols = split(s, ',');
        if (cols.size() < 4) continue;
        // account, password, client_id, default_to
        std::string username   = trim(cols[0]);
        std::string pwd_plain  = trim(cols[1]);
        std::string client_id  = trim(cols[2]);
        std::string default_to = trim(cols[3]);
        std::string pwd_hash   = sha256_hex(pwd_plain);

        sqlite3_stmt* stmt;
        const char* sql = "INSERT OR REPLACE INTO users(username,password_hash,client_id,default_to)"
                          " VALUES(?,?,?,?);";
        sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
        sqlite3_bind_text(stmt, 1, username.c_str(),   -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, pwd_hash.c_str(),   -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, client_id.c_str(),  -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, default_to.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        count++;
    }
    fclose(f);
    printf("[migrate] users: %d rows\n", count);
    return count;
}

static int migrate_accounts(sqlite3* db, const std::string& json_path) {
    FILE* f = fopen(json_path.c_str(), "r");
    if (!f) { fprintf(stderr, "[migrate] Cannot open %s\n", json_path.c_str()); return -1; }

    int count = 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        std::string s = trim(line);
        // 格式: ACC_A001:98735.66
        if (s.empty() || s[0] == '{' || s[0] == '}') continue;
        size_t colon = s.rfind(':');
        if (colon == std::string::npos) continue;
        std::string acc_id  = trim(s.substr(0, colon));
        std::string bal_str = trim(s.substr(colon + 1));
        // 去掉可能的尾随逗号
        if (!bal_str.empty() && bal_str.back() == ',') bal_str.pop_back();
        double balance = atof(bal_str.c_str());

        // owner: 从 accounts.json 里 ACC_A001 对应 CLIENT_A 的 username
        // 用 users 表反查 account 对应的 username（users.username == account_id）
        std::string owner = acc_id; // 先用账号ID作为 owner，后续可从 users 表更新

        sqlite3_stmt* stmt;
        const char* sql = "INSERT OR REPLACE INTO accounts(account_id,owner,balance) VALUES(?,?,?);";
        sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
        sqlite3_bind_text(stmt, 1, acc_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, owner.c_str(),  -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(stmt, 3, balance);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        count++;
    }
    fclose(f);

    // 更新 owner 为对应的 username（users 表里 username == account_id）
    db_exec(db, "UPDATE accounts SET owner = account_id WHERE owner = account_id;");

    printf("[migrate] accounts: %d rows\n", count);
    return count;
}

static int migrate_credentials(sqlite3* db, const std::string& json_path) {
    FILE* f = fopen(json_path.c_str(), "r");
    if (!f) { fprintf(stderr, "[migrate] Cannot open %s\n", json_path.c_str()); return -1; }

    int count = 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        std::string s = trim(line);
        if (s.empty() || s[0] == '{' || s[0] == '}') continue;
        // 格式: "CLIENT_A": "698ff5c740659c89",
        // 简单解析: 找两组引号
        size_t q1 = s.find('"');
        if (q1 == std::string::npos) continue;
        size_t q2 = s.find('"', q1 + 1);
        if (q2 == std::string::npos) continue;
        std::string client_id = s.substr(q1 + 1, q2 - q1 - 1);

        size_t q3 = s.find('"', q2 + 1);
        if (q3 == std::string::npos) continue;
        size_t q4 = s.find('"', q3 + 1);
        if (q4 == std::string::npos) continue;
        std::string kc_key = s.substr(q3 + 1, q4 - q3 - 1);

        if (client_id.empty() || kc_key.empty()) continue;

        sqlite3_stmt* stmt;
        const char* sql = "INSERT OR REPLACE INTO credentials(client_id,kc_key) VALUES(?,?);";
        sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
        sqlite3_bind_text(stmt, 1, client_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, kc_key.c_str(),    -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        count++;
    }
    fclose(f);
    printf("[migrate] credentials: %d rows\n", count);
    return count;
}

static int migrate_txn_log(sqlite3* db, const std::string& log_path) {
    // 从文件名提取 account_id，如 txn_ACC_A001.log -> ACC_A001
    std::string fname = log_path;
    size_t slash = fname.rfind('\\');
    if (slash != std::string::npos) fname = fname.substr(slash + 1);
    // txn_ACC_A001.log -> ACC_A001
    std::string account_id;
    if (fname.size() > 8 && fname.substr(0, 4) == "txn_")
        account_id = fname.substr(4, fname.size() - 8); // 去掉 txn_ 和 .log
    else
        account_id = fname;

    FILE* f = fopen(log_path.c_str(), "r");
    if (!f) { fprintf(stderr, "[migrate] Cannot open %s\n", log_path.c_str()); return -1; }

    int count = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        std::string s = trim(line);
        if (s.empty()) continue;
        // 格式: 2026-05-13 16:55:32|支出|CLIENT_A|ACC_B001|-100.00|99002.66
        auto cols = split(s, '|');
        if (cols.size() < 6) continue;
        std::string ts           = trim(cols[0]);
        std::string type         = trim(cols[1]);
        std::string client_id    = trim(cols[2]);
        std::string peer         = trim(cols[3]);
        double amount            = atof(trim(cols[4]).c_str());
        double balance_after     = atof(trim(cols[5]).c_str());

        sqlite3_stmt* stmt;
        const char* sql =
            "INSERT INTO transactions(ts,type,account_id,client_id,peer,amount,balance_after)"
            " VALUES(?,?,?,?,?,?,?);";
        sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
        sqlite3_bind_text(stmt, 1, ts.c_str(),         -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, type.c_str(),        -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, account_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, client_id.c_str(),  -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, peer.c_str(),        -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(stmt, 6, amount);
        sqlite3_bind_double(stmt, 7, balance_after);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        count++;
    }
    fclose(f);
    return count;
}

static int migrate_audit(sqlite3* db, const std::string& audit_path) {
    FILE* f = fopen(audit_path.c_str(), "r");
    if (!f) { fprintf(stderr, "[migrate] Cannot open %s\n", audit_path.c_str()); return -1; }

    int count = 0;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        std::string s = trim(line);
        if (s.empty()) continue;
        // 格式: [AUDIT] ts=183387312 txn=xxx client=CLIENT_A session=xxx from=ACC_A001 to=ACC_B001 amount=100.00 verify=1 biz=0 idem_hit=0

        auto get_val = [&](const char* key) -> std::string {
            std::string k = std::string(key) + "=";
            size_t p = s.find(k);
            if (p == std::string::npos) return "";
            p += k.size();
            size_t e = s.find(' ', p);
            return s.substr(p, e == std::string::npos ? std::string::npos : e - p);
        };

        long long ts_raw = atoll(get_val("ts").c_str());
        std::string txn_id  = get_val("txn");
        std::string client  = get_val("client");
        long long session   = atoll(get_val("session").c_str());
        std::string from    = get_val("from");
        std::string to      = get_val("to");
        double amount       = atof(get_val("amount").c_str());
        int verified        = atoi(get_val("verify").c_str());
        int idem_hit        = atoi(get_val("idem_hit").c_str());

        if (txn_id.empty()) continue;

        sqlite3_stmt* stmt;
        const char* sql =
            "INSERT INTO audit(ts_raw,txn_id,client,session,from_acc,to_acc,amount,verified,idem_hit)"
            " VALUES(?,?,?,?,?,?,?,?,?);";
        sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
        sqlite3_bind_int64(stmt, 1, ts_raw);
        sqlite3_bind_text(stmt, 2, txn_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, client.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 4, session);
        sqlite3_bind_text(stmt, 5, from.c_str(),   -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, to.c_str(),     -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(stmt, 7, amount);
        sqlite3_bind_int(stmt, 8, verified);
        sqlite3_bind_int(stmt, 9, idem_hit);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        count++;
    }
    fclose(f);
    printf("[migrate] audit: %d rows\n", count);
    return count;
}

// ---- main ----
int main(int argc, char* argv[]) {
    std::string root = (argc > 1) ? argv[1] : get_project_root(argv[0]);
    printf("[migrate] Project root: %s\n", root.c_str());

    std::string db_path    = root + "\\db\\bank.db";
    std::string keys_dir   = root + "\\keys";
    std::string logs_dir   = root + "\\logs";

    // 确保 db 目录存在
    CreateDirectoryA((root + "\\db").c_str(), NULL);

    sqlite3* db = db_open(db_path);
    if (!db) { fprintf(stderr, "[migrate] Failed to open database.\n"); return 1; }

    db_exec(db, "BEGIN TRANSACTION;");

    // 清空旧数据（幂等重跑）
    db_exec(db, "DELETE FROM transactions;");
    db_exec(db, "DELETE FROM audit;");
    db_exec(db, "DELETE FROM accounts;");
    db_exec(db, "DELETE FROM credentials;");
    db_exec(db, "DELETE FROM users;");

    migrate_users      (db, keys_dir + "\\user_auth.csv");
    migrate_accounts   (db, keys_dir + "\\accounts.json");
    migrate_credentials(db, keys_dir + "\\kc_map.json");

    // 迁移所有 txn_ACC_*.log
    auto txn_logs = find_txn_logs(logs_dir);
    int txn_total = 0;
    for (auto& lp : txn_logs) txn_total += migrate_txn_log(db, lp);
    printf("[migrate] transactions: %d rows (from %d files)\n", txn_total, (int)txn_logs.size());

    migrate_audit(db, logs_dir + "\\audit.log");

    db_exec(db, "COMMIT;");
    db_close(db);

    printf("[migrate] Done. Database: %s\n", db_path.c_str());
    return 0;
}
