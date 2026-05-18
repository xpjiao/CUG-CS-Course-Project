#pragma once
#include "sqlite3.h"
#include <string>

// 打开（或新建）数据库，创建所有表结构，返回 db 句柄
// db_path: bank.db 文件路径（空字符串则用默认路径 ../db/bank.db）
sqlite3* db_open(const std::string& db_path = "");

// 关闭数据库
void db_close(sqlite3* db);

// 执行一条无返回值的 SQL（建表、PRAGMA 等），失败时打印错误并返回 false
bool db_exec(sqlite3* db, const char* sql);

// 获取默认数据库路径（可执行文件所在目录的上一级 db/bank.db）
std::string db_default_path();
