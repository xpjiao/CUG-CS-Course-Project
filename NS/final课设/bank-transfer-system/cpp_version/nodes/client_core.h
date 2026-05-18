// nodes/client_core.h  —  client_core.cpp 公开 API
//   供 UI 层注册 trace 回调并驱动完整三阶段转账。

#ifndef CLIENT_CORE_H
#define CLIENT_CORE_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Trace 回调类型。
 * client_core 每到一个协议关键点（明文生成、加密完成、密钥提取等）就调用此函数。
 * 注意：该回调可能从工作线程调用，UI 实现须线程安全（例如 PostMessage）。
 */
typedef void (*ClientTraceFunc)(const char *msg);

typedef struct {
    int tgt_valid;
    unsigned int tgt_remaining_sec;
    int service_ticket_valid;
    unsigned int service_ticket_remaining_sec;
} ClientCacheStatus;

typedef struct {
    int success;
    int stage;
    unsigned int server_error_code;
    unsigned int txn_result;
    char summary[128];
    char detail[192];
} ClientLastResult;

/** 注册 / 取消 trace 回调（传 NULL 则静默）。 */
void client_core_set_trace(ClientTraceFunc fn);

/** 查询当前客户端/服务的本地票据缓存状态。 */
void client_core_get_cache_status(const char *client_id,
                                  const char *service_id,
                                  ClientCacheStatus *status);

/** 查询最近一次转账执行结果详情。 */
void client_core_get_last_result(ClientLastResult *result);

/**
 * 执行完整三阶段 Kerberos+RSA 转账：AS → TGS → V。
 * 内部自行调用 WSAStartup / WSACleanup。
 * 返回 0 = 转账成功；非 0 = 协议失败或转账被拒绝。
 */
int client_run_transfer(const char *config_path,
                        const char *client_id,
                        const char *service_id,
                        const char *from_account,
                        const char *to_account,
                        const char *amount,
                        const char *purpose);

#ifdef __cplusplus
}
#endif

#endif /* CLIENT_CORE_H */
