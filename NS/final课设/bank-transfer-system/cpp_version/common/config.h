// Author: Xipeng Jiao (Student ID: *234)
// School of Computer Science, China University of Geosciences (Wuhan)
// Project: Distributed Kerberos+RSA Bank Transfer System
//
// common/config.h  —  配置加载与启动自检接口
//   - 解析 keys/nodes.conf（INI 格式，支持节与键值对）
//   - 填充 SysConfig 全局配置结构体
//   - 提供 config_selfcheck() 按节点类型执行启动前自检（见设计文档 6.2 节）
//   - 提供 config_get_node() 按 Node_ID 查找节点信息

#ifndef COMMON_CONFIG_H
#define COMMON_CONFIG_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- 容量与长度约束 ---- */
#define MAX_NODES          16
#define CONFIG_PATH_MAX   256
#define CONFIG_ID_MAX      32
#define CONFIG_IP_MAX      64

/* ---- 支持的配置文件版本（未知版本拒绝启动） ---- */
#define SUPPORTED_CONFIG_VERSION  1

/* =========================================================
 * 节点类型枚举（对应 nodes.conf [nodes] 节 TYPE 列）
 * ========================================================= */
typedef enum NodeType {
    NODE_TYPE_UNKNOWN = 0,
    NODE_TYPE_AS,
    NODE_TYPE_TGS,
    NODE_TYPE_V,
    NODE_TYPE_CLIENT
} NodeType;

/* =========================================================
 * 节点条目（[nodes] 节中每行一个节点）
 * ========================================================= */
typedef struct NodeEntry {
    char     id  [CONFIG_ID_MAX];   /* 节点标识，e.g. "AS", "CLIENT_A" */
    NodeType type;                  /* 节点类型 */
    char     ip  [CONFIG_IP_MAX];   /* 监听 IP  */
    uint16_t port;                  /* 监听端口 */
} NodeEntry;

/* =========================================================
 * 全局配置结构体（config_load() 填充）
 * ========================================================= */
typedef struct SysConfig {

    /* ---- 版本 ---- */
    int       config_version;           /* 必须 == SUPPORTED_CONFIG_VERSION */
    char      config_dir[CONFIG_PATH_MAX]; /* nodes.conf 所在目录 */

    /* ---- [nodes] ---- */
    int       node_count;               /* 已解析节点数量 */
    NodeEntry nodes[MAX_NODES];

    /* ---- [keys] —— 路径相对于 nodes.conf 所在目录 ---- */
    char ktgs_key [CONFIG_PATH_MAX];    /* AS/TGS 共享长期密钥      */
    char kv_key   [CONFIG_PATH_MAX];    /* TGS/V  共享长期密钥      */
    char skroot   [CONFIG_PATH_MAX];    /* AS ROOT RSA 根私钥       */
    char pkroot   [CONFIG_PATH_MAX];    /* AS ROOT RSA 根公钥       */
    char skc_dir  [CONFIG_PATH_MAX];    /* 客户端 RSA 私钥目录      */
    char kc_map   [CONFIG_PATH_MAX];    /* Kc 映射文件（JSON）      */

    /* ---- [certs] ---- */
    char cert_dir [CONFIG_PATH_MAX];    /* 证书目录                 */

    /* ---- [timing] ---- */
    int  ticket_lifetime;               /* Ticket 最大有效期（秒）  */
    int  replay_window;                 /* 重放防御时间窗口（秒）   */
    int  strict_window;                 /* 严格模式时间窗口（秒）   */

    /* ---- [logs] ---- */
    char audit_log    [CONFIG_PATH_MAX];  /* 业务审计日志路径       */
    char security_log [CONFIG_PATH_MAX];  /* 安全事件日志路径       */

    /* ---- [crypto] ---- */
    uint8_t default_suite;              /* 默认加密套件编号         */
    int     des_key_len;                /* DES 密钥长度（字节）     */
    int     hmac_tag_len;               /* HMAC 截断标签长度（字节）*/

} SysConfig;

/* =========================================================
 * 公共接口
 * ========================================================= */

/**
 * config_load — 解析 nodes.conf，将结果填入 cfg。
 *
 *   path  : nodes.conf 的文件路径（绝对或相对均可）
 *   cfg   : 输出目标结构体指针（调用前无需初始化，函数内部置零）
 *
 *   返回  0 成功
 *        -1 失败（文件不可读 / CONFIG_VERSION 非法 / 关键字段缺失）
 *
 * 注意：[keys] 节下的路径原样存储；调用方负责在需要时拼接工作目录前缀。
 */
int config_load(const char *path, SysConfig *cfg);

/**
 * config_selfcheck — 按节点类型执行启动前自检（设计文档 6.2 节）。
 *
 *   cfg     : 已通过 config_load() 成功填充的配置
 *   node_id : 本节点 ID（必须存在于 cfg->nodes[]）
 *   ntype   : 本节点类型
 *
 *   返回  0 全部通过
 *        -1 任意一项失败（详细原因打印至 stderr）
 *
 * 自检项目（按设计文档 表6-1）：
 *   ALL    : CONFIG_VERSION 合法、Node_ID 存在、IP:Port 合法、
 *            TICKET_LIFETIME > REPLAY_WINDOW > 0、所需密钥文件可读
 *   V only : 证书目录可读、审计/安全日志路径可写
 *   Client : 审计/安全日志路径可写
 */
int config_selfcheck(const SysConfig *cfg,
                     const char      *node_id,
                     NodeType         ntype);

/**
 * config_resolve_path — 将配置中的相对路径解析为基于 nodes.conf 的路径。
 *
 *   input : 配置文件中的原始路径
 *   out   : 解析后的输出缓冲区
 *
 *   返回  0 成功
 *        -1 参数非法或缓冲区不足
 */
int config_resolve_path(const SysConfig *cfg,
                        const char      *input,
                        char            *out,
                        size_t           out_size);

/**
 * config_get_node — 按 Node_ID 查找节点条目。
 *
 *   返回指向 cfg->nodes[] 内对应条目的只读指针；未找到返回 NULL。
 */
const NodeEntry *config_get_node(const SysConfig *cfg, const char *id);

#ifdef __cplusplus
}
#endif

#endif /* COMMON_CONFIG_H */
