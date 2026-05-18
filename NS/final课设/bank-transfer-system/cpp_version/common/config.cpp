// Author: Xipeng Jiao (Student ID: *234)
// School of Computer Science, China University of Geosciences (Wuhan)
// Project: Distributed Kerberos+RSA Bank Transfer System
//
// common/config.cpp  —  配置加载与启动自检实现
//
// 支持的 nodes.conf 语法：
//   - 顶级键值对（无节名前缀）：  CONFIG_VERSION = 1
//   - 节标题：                    [nodes]  [keys]  [timing] …
//   - [nodes] 行格式（空格分隔）：  ID  TYPE  IP  PORT
//   - 其余节均为键值对：           KEY = VALUE
//   - 注释行以 # 开头，空行忽略

#define _CRT_SECURE_NO_WARNINGS   /* 抑制 MSVC fopen/strncpy 警告 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <io.h>        /* Windows: _access() */
#include <windows.h>   /* GetFileAttributesA, FILE_ATTRIBUTE_DIRECTORY */

/* =========================================================
 * 内部辅助函数
 * ========================================================= */

/* 就地去除字符串两端空白，返回原指针（指向首个非空白字符）。*/
static char *trim(char *s) {
    char *end;
    while (*s && isspace((unsigned char)*s)) s++;
    if (*s == '\0') return s;
    end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end)) *end-- = '\0';
    return s;
}

/* 字符串 → NodeType。*/
static NodeType parse_node_type(const char *s) {
    if (strcmp(s, "AS")     == 0) return NODE_TYPE_AS;
    if (strcmp(s, "TGS")    == 0) return NODE_TYPE_TGS;
    if (strcmp(s, "V")      == 0) return NODE_TYPE_V;
    if (strcmp(s, "CLIENT") == 0) return NODE_TYPE_CLIENT;
    return NODE_TYPE_UNKNOWN;
}

/* 检查文件是否存在且可读（Windows _access，4 = 只读权限）。*/
static int file_readable(const char *path) {
    if (!path || path[0] == '\0') return 0;
    return (_access(path, 4) == 0) ? 1 : 0;
}

/**
 * 检查指定路径是否可写（文件已存在时检查写权限；不存在时尝试以追加模式创建）。
 * 用于验证日志文件路径是否可落盘。
 */
static int file_writable_or_creatable(const char *path) {
    FILE *f;
    if (!path || path[0] == '\0') return 0;
    if (_access(path, 0) == 0) {
        /* 文件已存在，检查写权限（2 = 写权限）*/
        return (_access(path, 2) == 0) ? 1 : 0;
    }
    /* 文件不存在，尝试以追加模式创建 */
    f = fopen(path, "a");
    if (f) { fclose(f); return 1; }
    return 0;
}

/* 检查目录（或路径）是否存在（_access 0 = 仅检查存在性）。*/
static int path_accessible(const char *path) {
    if (!path || path[0] == '\0') return 0;
    return (_access(path, 0) == 0) ? 1 : 0;
}

/* 检查路径是否为目录。*/
static int directory_exists(const char *path) {
    DWORD attr;
    if (!path || path[0] == '\0') return 0;
    attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) ? 1 : 0;
}

/* 端口合法性（1–65535）。*/
static int port_valid(int p) {
    return (p >= 1 && p <= 65535) ? 1 : 0;
}

static int is_absolute_path(const char *path) {
    if (!path || path[0] == '\0') return 0;
    if ((isalpha((unsigned char)path[0]) && path[1] == ':' &&
         (path[2] == '\\' || path[2] == '/')) ||
        path[0] == '\\' || path[0] == '/') {
        return 1;
    }
    return 0;
}

int config_resolve_path(const SysConfig *cfg,
                        const char      *input,
                        char            *out,
                        size_t           out_size) {
    int written;

    if (!cfg || !input || !out || out_size == 0) return -1;
    if (input[0] == '\0') return -1;

    if (is_absolute_path(input) || cfg->config_dir[0] == '\0') {
        if (strlen(input) >= out_size) return -1;
        strcpy(out, input);
        return 0;
    }

    written = snprintf(out, out_size, "%s\\%s", cfg->config_dir, input);
    if (written < 0 || (size_t)written >= out_size) {
        return -1;
    }
    return 0;
}

/* =========================================================
 * config_load
 * ========================================================= */
int config_load(const char *path, SysConfig *cfg) {
    FILE *f;
    char  line[512];
    char  section[64];

    if (!path || !cfg) return -1;

    memset(cfg,     0, sizeof(SysConfig));
    memset(section, 0, sizeof(section));

    {
        const char *slash1 = strrchr(path, '\\');
        const char *slash2 = strrchr(path, '/');
        const char *slash  = (slash1 && slash2) ? ((slash1 > slash2) ? slash1 : slash2)
                                              : (slash1 ? slash1 : slash2);
        if (slash) {
            size_t dir_len = (size_t)(slash - path);
            if (dir_len >= sizeof(cfg->config_dir)) dir_len = sizeof(cfg->config_dir) - 1;
            memcpy(cfg->config_dir, path, dir_len);
            cfg->config_dir[dir_len] = '\0';
        } else {
            strncpy(cfg->config_dir, ".", sizeof(cfg->config_dir) - 1);
            cfg->config_dir[sizeof(cfg->config_dir) - 1] = '\0';
        }
    }

    f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "[config] 无法打开配置文件: %s\n", path);
        return -1;
    }

    while (fgets(line, (int)sizeof(line), f)) {
        char *p = trim(line);

        /* 跳过空行与注释行 */
        if (*p == '\0' || *p == '#') continue;

        /* ---- 节标题 [xxx] ---------------------------------------- */
        if (*p == '[') {
            char *end = strchr(p, ']');
            if (!end) continue;
            *end = '\0';
            strncpy(section, p + 1, sizeof(section) - 1);
            section[sizeof(section) - 1] = '\0';
            continue;
        }

        /* ---- [nodes] 节：ID TYPE IP PORT（空格分隔，无等号）-------- */
        if (strcmp(section, "nodes") == 0) {
            char     id[CONFIG_ID_MAX];
            char     type_str[16];
            char     ip[CONFIG_IP_MAX];
            int      port;
            NodeEntry *ne;

            if (sscanf(p, "%31s %15s %63s %d",
                       id, type_str, ip, &port) != 4) continue;

            if (cfg->node_count >= MAX_NODES) {
                fprintf(stderr, "[config] 节点数量超限（最大 %d）\n", MAX_NODES);
                fclose(f);
                return -1;
            }

            ne = &cfg->nodes[cfg->node_count++];
            strncpy(ne->id, id, CONFIG_ID_MAX - 1);
            ne->id[CONFIG_ID_MAX - 1] = '\0';
            strncpy(ne->ip, ip, CONFIG_IP_MAX - 1);
            ne->ip[CONFIG_IP_MAX - 1] = '\0';
            ne->port = (uint16_t)port;
            ne->type = parse_node_type(type_str);
            continue;
        }

        /* ---- 其余节（含顶级）：KEY = VALUE ------------------------- */
        {
            char *eq = strchr(p, '=');
            char  key_buf[128];
            char  val_buf[CONFIG_PATH_MAX];
            char *key, *val;

            if (!eq) continue;
            *eq = '\0';

            strncpy(key_buf, p,      sizeof(key_buf) - 1);
            key_buf[sizeof(key_buf) - 1] = '\0';
            strncpy(val_buf, eq + 1, sizeof(val_buf) - 1);
            val_buf[sizeof(val_buf) - 1] = '\0';

            key = trim(key_buf);
            val = trim(val_buf);

            /* ---- 顶级（section 为空）：CONFIG_VERSION -------------- */
            if (section[0] == '\0') {
                if (strcmp(key, "CONFIG_VERSION") == 0)
                    cfg->config_version = atoi(val);
                continue;
            }

            /* ---- [keys] ------------------------------------------- */
            if (strcmp(section, "keys") == 0) {
                if      (strcmp(key, "KTGS_KEY") == 0)
                    { strncpy(cfg->ktgs_key, val, CONFIG_PATH_MAX-1); cfg->ktgs_key[CONFIG_PATH_MAX-1]='\0'; }
                else if (strcmp(key, "KV_KEY")   == 0)
                    { strncpy(cfg->kv_key,   val, CONFIG_PATH_MAX-1); cfg->kv_key  [CONFIG_PATH_MAX-1]='\0'; }
                else if (strcmp(key, "SKROOT")   == 0)
                    { strncpy(cfg->skroot,   val, CONFIG_PATH_MAX-1); cfg->skroot  [CONFIG_PATH_MAX-1]='\0'; }
                else if (strcmp(key, "PKROOT")   == 0)
                    { strncpy(cfg->pkroot,   val, CONFIG_PATH_MAX-1); cfg->pkroot  [CONFIG_PATH_MAX-1]='\0'; }
                else if (strcmp(key, "SKC_DIR") == 0)
                    { strncpy(cfg->skc_dir,  val, CONFIG_PATH_MAX-1); cfg->skc_dir [CONFIG_PATH_MAX-1]='\0'; }
                else if (strcmp(key, "SKC")      == 0)  /* 兼容旧格式 */
                    { strncpy(cfg->skc_dir,  val, CONFIG_PATH_MAX-1); cfg->skc_dir [CONFIG_PATH_MAX-1]='\0'; }
                else if (strcmp(key, "KC_MAP")   == 0)
                    { strncpy(cfg->kc_map,   val, CONFIG_PATH_MAX-1); cfg->kc_map  [CONFIG_PATH_MAX-1]='\0'; }
                continue;
            }

            /* ---- [certs] ------------------------------------------ */
            if (strcmp(section, "certs") == 0) {
                if (strcmp(key, "CERT_DIR") == 0)
                    { strncpy(cfg->cert_dir, val, CONFIG_PATH_MAX-1); cfg->cert_dir[CONFIG_PATH_MAX-1]='\0'; }
                continue;
            }

            /* ---- [timing] ----------------------------------------- */
            if (strcmp(section, "timing") == 0) {
                if      (strcmp(key, "TICKET_LIFETIME") == 0) cfg->ticket_lifetime = atoi(val);
                else if (strcmp(key, "REPLAY_WINDOW")   == 0) cfg->replay_window   = atoi(val);
                else if (strcmp(key, "STRICT_WINDOW")   == 0) cfg->strict_window   = atoi(val);
                continue;
            }

            /* ---- [logs] ------------------------------------------- */
            if (strcmp(section, "logs") == 0) {
                if      (strcmp(key, "AUDIT_LOG")    == 0)
                    { strncpy(cfg->audit_log,    val, CONFIG_PATH_MAX-1); cfg->audit_log   [CONFIG_PATH_MAX-1]='\0'; }
                else if (strcmp(key, "SECURITY_LOG") == 0)
                    { strncpy(cfg->security_log, val, CONFIG_PATH_MAX-1); cfg->security_log[CONFIG_PATH_MAX-1]='\0'; }
                continue;
            }

            /* ---- [crypto] ----------------------------------------- */
            if (strcmp(section, "crypto") == 0) {
                if      (strcmp(key, "DEFAULT_SUITE") == 0)
                    cfg->default_suite = (uint8_t)strtol(val, NULL, 0);
                else if (strcmp(key, "DES_KEY_LEN")   == 0)
                    cfg->des_key_len   = atoi(val);
                else if (strcmp(key, "HMAC_TAG_LEN")  == 0)
                    cfg->hmac_tag_len  = atoi(val);
                continue;
            }
        }
    }

    fclose(f);

    /* 版本合法性最终检查（未知版本拒绝启动）*/
    if (cfg->config_version != SUPPORTED_CONFIG_VERSION) {
        fprintf(stderr,
                "[config] CONFIG_VERSION=%d 不被支持（当前仅支持版本 %d）\n",
                cfg->config_version, SUPPORTED_CONFIG_VERSION);
        return -1;
    }

    return 0;
}

/* =========================================================
 * config_get_node
 * ========================================================= */
const NodeEntry *config_get_node(const SysConfig *cfg, const char *id) {
    int i;
    if (!cfg || !id) return NULL;
    for (i = 0; i < cfg->node_count; i++) {
        if (strcmp(cfg->nodes[i].id, id) == 0)
            return &cfg->nodes[i];
    }
    return NULL;
}

/* =========================================================
 * config_selfcheck
 *
 * 自检项与适用节点（设计文档 表6-1）：
 *   1. CONFIG_VERSION 合法                      — ALL
 *   2. 本节点 Node_ID 存在                      — ALL
 *   3. IP:Port 合法                             — ALL
 *   4. TICKET_LIFETIME > REPLAY_WINDOW > 0      — ALL
 *   5. 所需密钥文件可读                          — ALL（按节点类型不同）
 *   6. 证书目录可访问                            — V only
 *   7. 审计 / 安全日志路径可写                   — V + Client
 * ========================================================= */
int config_selfcheck(const SysConfig *cfg,
                     const char      *node_id,
                     NodeType         ntype) {
    const NodeEntry *ne;
    int ok = 1;   /* 0 表示至少一项失败 */
    char resolved[CONFIG_PATH_MAX * 2];

#define FAIL(fmt, ...) \
    do { fprintf(stderr, "[selfcheck] " fmt "\n", ##__VA_ARGS__); ok = 0; } while(0)

    /* 1. CONFIG_VERSION */
    if (cfg->config_version != SUPPORTED_CONFIG_VERSION)
        FAIL("CONFIG_VERSION=%d 非法，拒绝启动", cfg->config_version);

    /* 2. 本节点 Node_ID 存在 */
    ne = config_get_node(cfg, node_id);
    if (!ne) {
        FAIL("节点 '%s' 未在 nodes.conf 中找到", node_id);
        /* 后续需要 ne，直接返回 */
        return -1;
    }

    /* 3. IP:Port 合法 */
    if (ne->ip[0] == '\0')
        FAIL("节点 '%s' IP 地址为空", node_id);
    if (!port_valid((int)ne->port))
        FAIL("节点 '%s' 端口 %d 不在合法范围 1–65535", node_id, (int)ne->port);

    /* 4. TICKET_LIFETIME > REPLAY_WINDOW > 0 */
    if (cfg->replay_window <= 0)
        FAIL("REPLAY_WINDOW=%d 必须 > 0", cfg->replay_window);
    if (cfg->ticket_lifetime <= cfg->replay_window)
        FAIL("TICKET_LIFETIME=%d 必须 > REPLAY_WINDOW=%d",
             cfg->ticket_lifetime, cfg->replay_window);

    /* 5. 按节点类型检查密钥文件 */
    switch (ntype) {

    case NODE_TYPE_AS:
        /* AS 需要：ktgs.key（加密 Ticket_tgs）、kc_map.json（查 Kc）、skroot.pem（签发证书）*/
        if (config_resolve_path(cfg, cfg->ktgs_key, resolved, sizeof(resolved)) != 0 ||
            !file_readable(resolved))
            FAIL("AS 密钥文件不可读: '%s'", cfg->ktgs_key);
        if (config_resolve_path(cfg, cfg->kc_map, resolved, sizeof(resolved)) != 0 ||
            !file_readable(resolved))
            FAIL("AS kc_map 文件不可读: '%s'", cfg->kc_map);
        if (config_resolve_path(cfg, cfg->skroot, resolved, sizeof(resolved)) != 0 ||
            !file_readable(resolved))
            FAIL("AS 根私钥文件不可读: '%s'", cfg->skroot);
        break;

    case NODE_TYPE_TGS:
        /* TGS 需要：ktgs.key（解密 Ticket_tgs）、kv.key（加密 Ticket_v）*/
        if (config_resolve_path(cfg, cfg->ktgs_key, resolved, sizeof(resolved)) != 0 ||
            !file_readable(resolved))
            FAIL("TGS ktgs.key 文件不可读: '%s'", cfg->ktgs_key);
        if (config_resolve_path(cfg, cfg->kv_key, resolved, sizeof(resolved)) != 0 ||
            !file_readable(resolved))
            FAIL("TGS kv.key 文件不可读: '%s'", cfg->kv_key);
        break;

    case NODE_TYPE_V:
        /* V 需要：kv.key（解密 Ticket_v）、pkroot.pem（验证客户端证书）*/
        if (config_resolve_path(cfg, cfg->kv_key, resolved, sizeof(resolved)) != 0 ||
            !file_readable(resolved))
            FAIL("V kv.key 文件不可读: '%s'", cfg->kv_key);
        if (config_resolve_path(cfg, cfg->pkroot, resolved, sizeof(resolved)) != 0 ||
            !file_readable(resolved))
            FAIL("V 根公钥文件不可读: '%s'", cfg->pkroot);
        /* 6. 证书目录可访问（V only）*/
        if (config_resolve_path(cfg, cfg->cert_dir, resolved, sizeof(resolved)) != 0 ||
            !path_accessible(resolved))
            FAIL("V 证书目录不可访问: '%s'", cfg->cert_dir);
        /* 7. 审计 / 安全日志路径可写（V + Client）*/
        if (config_resolve_path(cfg, cfg->audit_log, resolved, sizeof(resolved)) != 0 ||
            !file_writable_or_creatable(resolved))
            FAIL("V 审计日志路径不可写: '%s'", cfg->audit_log);
        if (config_resolve_path(cfg, cfg->security_log, resolved, sizeof(resolved)) != 0 ||
            !file_writable_or_creatable(resolved))
            FAIL("V 安全日志路径不可写: '%s'", cfg->security_log);
        break;

    case NODE_TYPE_CLIENT:
        /* Client 需要：skc_dir 目录存在（内含 CLIENT_X.pem 私钥）*/
        if (config_resolve_path(cfg, cfg->skc_dir, resolved, sizeof(resolved)) != 0 ||
            !directory_exists(resolved))
            FAIL("Client 私钥目录不存在: '%s'", cfg->skc_dir);
        /* 7. 审计 / 安全日志路径可写（V + Client）*/
        if (config_resolve_path(cfg, cfg->audit_log, resolved, sizeof(resolved)) != 0 ||
            !file_writable_or_creatable(resolved))
            FAIL("Client 审计日志路径不可写: '%s'", cfg->audit_log);
        if (config_resolve_path(cfg, cfg->security_log, resolved, sizeof(resolved)) != 0 ||
            !file_writable_or_creatable(resolved))
            FAIL("Client 安全日志路径不可写: '%s'", cfg->security_log);
        break;

    default:
        FAIL("未知节点类型 %d", (int)ntype);
        break;
    }

#undef FAIL

    if (!ok) {
        fprintf(stderr,
                "[selfcheck] 节点 '%s' 启动前自检失败，拒绝启动。\n",
                node_id);
    }
    return ok ? 0 : -1;
}
