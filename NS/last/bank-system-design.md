# 分布式 Kerberos+RSA 银行转账系统设计文档

**文档版本**：v1.0  
**编写阶段**：实现前设计阶段  
**适用范围**：全组开发人员  
**编写日期**：2026 年 4 月

---

## 目录

1. 系统概述与设计约束
2. 系统架构设计
3. 报文协议规范
4. 认证协议流程设计
5. 银行转账业务设计
6. 证书体系设计
7. 安全机制设计
8. 客户端 UI 设计规范
9. 模块划分与接口设计
10. 错误处理设计
11. 并发与线程模型设计
12. 部署规划
13. 测试用例设计
14. 实现优先级建议

---

## 第一章 系统概述与设计约束

### 1.1 系统目标

本系统面向分布式银行转账场景，设计目标是在多节点网络环境中实现以下四项安全属性的同时满足：

| 安全属性 | 说明 | 实现手段 |
| --- | --- | --- |
| 身份认证 | 确认通信双方身份真实性 | Kerberos 票据体系 |
| 机密性 | 保护业务数据不被窃听 | DES-CBC 对称加密（自实现） |
| 完整性 | 保护报文不被篡改 | HMAC-SHA256 完整性标签 |
| 不可否认性 | 确保交易主体事后无法否认 | RSA PKCS#1 v1.5 私钥签名（自实现） |

上述四项属性在银行转账场景中缺一不可。仅有加密而无签名，则无法事后追溯交易发起方；仅有签名而无认证，则无法确认网络另一端是声称的主体。本系统的核心设计思路是将 Kerberos 认证体系与 RSA 签名体系深度整合，通过六步协议完成端到端的安全保障。

### 1.2 系统节点与物理部署

本系统共 7 个角色进程，由 4 台电脑承载。

| 电脑 | 运行进程 | 端口分配 |
| --- | --- | --- |
| Computer A | Client-A + AS | Client-A: 9001，AS: 8001 |
| Computer B | Client-B + TGS | Client-B: 9002，TGS: 8002 |
| Computer C | Client-C + V | Client-C: 9003，V: 8003 |
| Computer D | Client-D（仅客户端） | Client-D: 9004 |

**重要约束**：同一台电脑上的 Client 与服务进程拥有相同 IP 但不同端口号，彼此依然通过 Socket 报文通信，不共享任何内存。这与跨机器部署在协议层面完全等价，满足 Kerberos 分布式通信要求。

各角色职责如下：

- **Client（×4）**：发起登录、票据申请、转账指令签名、业务数据加密、Kerberos 六步进度展示。
- **AS（认证服务器）**：负责初始身份认证、发放 TGT、签发客户端身份证书。
- **TGS（票据授权服务器）**：为目标服务 V 签发 Service Ticket，并分发 C-V 会话密钥 Kcv。
- **V（银行业务服务器）**：独立校验 Ticket、校验 Authenticator、解密业务密文、验证 RSA 签名、执行记账、生成审计日志。

### 1.3 技术选型与约束

| 项目 | 选型 | 约束说明 |
| --- | --- | --- |
| 对称加密 | DES-CBC | 课设强制要求，全部自实现，不依赖外部库 |
| 非对称签名 | RSA PKCS#1 v1.5 | 自实现，仅用于签名与证书，不承载大块业务数据加密 |
| 完整性保护 | HMAC-SHA256 | 计算覆盖 Header + Body 全包 |
| 哈希算法 | SHA-256 | 用于签名摘要与密钥派生 |
| 字节序 | 大端序（Network Byte Order） | 全协议统一 |
| 代码管理 | Gitee 仓库 | 全组统一使用同一编程语言 |
| 公共模块 | common 源文件 | 结构体定义、枚举常量、编解码模块必须全组共用，禁止各节点维护副本 |

**AES 扩展**：AES 作为可选扩展，仅在所有核心功能完成后，作为算法切换演示项实现，不进入主开发路径。

**随机源要求**：所有安全敏感随机值，包括 `Kctgs`、`Kcv`、Header `Nonce`、`Nonce_C1/C3/C5`、`Nonce_Biz`、DES-CBC 的 `IV`，都必须来自**密码学安全随机数生成器**。禁止使用基于时间种子、线性同余、普通 `rand()` 或可预测 PRNG 的方案代替。

### 1.4 核心设计原则

**V 端独立验票原则**：V 不得依赖"请求 TGS 在线回查"才能判断票据是否有效。V 必须依赖本地长期密钥 Kv、本地时钟、重放缓存、证书缓存，独立完成 Ticket 有效性判断。这是本系统的硬性架构约束，保障服务自治能力。

**单一完整性保护原则**：报文完整性统一由 Header 中的 Integrity_Tag 字段（HMAC-SHA256）提供。禁止再额外定义"业务专用 HMAC"，避免实现出两套互不兼容的完整性保护，增加联调复杂度。

**公共模块原则**：所有节点必须共用 `common` 目录下的结构体、枚举、编解码、签名、加密模块。联调阶段禁止各节点自行修改共用数据结构定义。

**配置文件原则**：所有节点 IP 与端口配置通过统一的 `nodes.conf` 文件管理，禁止在代码中硬编码 IP 地址。

---

## 第二章 系统架构设计

### 2.1 节点信任边界

系统中各节点之间的信任关系通过预分发密钥建立，不存在运行时的信任协商。信任关系如下：

- C 与 AS 共享 **Kc**（口令派生密钥或预共享主密钥）。
- AS 与 TGS 共享 **Ktgs**（TGS 长期密钥）。
- TGS 与 V 共享 **Kv**（V 的长期服务密钥）。
- C 与 V 的会话密钥 **Kcv** 由 TGS 生成，通过 Kctgs 分发给 C，通过 Kv 封装在 Ticket_v 中分发给 V。
- AS_ROOT 掌握根私钥 **SKroot**，负责签发所有客户端证书。V 持有 AS_ROOT 公钥 **PKroot** 用于证书验签。

### 2.2 核心密钥材料一览

| 密钥 | 掌握方 | 类型 | 用途 |
| --- | --- | --- | --- |
| Kc | C 和 AS | 对称密钥 | 保护 AS_REP、派生 Kctgs |
| Ktgs | AS 和 TGS | 对称密钥 | 保护 TGT（Ticket_tgs） |
| Kv | TGS 和 V | 对称密钥 | 保护 Service Ticket（Ticket_v） |
| Kctgs | C（从 AS_REP 获取）和 TGS（从 TGT 解出） | 对称会话密钥 | 保护 TGS_REQ/TGS_REP 阶段 |
| Kcv | C（从 TGS_REP 获取）和 V（从 Ticket_v 解出） | 对称会话密钥 | 保护 V_REQ/V_REP 业务阶段 |
| SKc / PKc | C 独占私钥 / 全组可知公钥 | RSA 密钥对 | 转账指令签名与验签 |
| SKroot / PKroot | AS_ROOT 独占私钥 / V 持有公钥 | RSA 密钥对 | 签发与验证客户端证书 |

**密钥分层原则**：长期密钥（Ktgs、Kv）不用于业务数据加密，只用于票据封装。会话密钥（Kcv）仅在单次会话生命周期内有效。RSA 私钥（SKc）不离开 C 节点，不在任何报文中传输。

**AD_C 定义**：`AD_C` 表示客户端网络地址绑定值，用于把 Ticket 与发起认证的客户端部署位置绑定，降低票据被跨主机盗用的风险。全系统统一采用 **nodes.conf 中为该 Client 配置的 `IP:Port` 字符串** 作为 `AD_C` 的规范化值，而不是运行时从 socket 动态观测到的源地址。

- AS 在签发 `Ticket_tgs` 时，必须根据 `ID_C` 从 `nodes.conf` 查得对应 `AD_C` 并写入 Ticket。
- C 在构造 `Authenticator_ctgs` 和 `Authenticator` 时，必须复用同一个规范化 `AD_C` 值。
- TGS 和 V 在验票时，只做 **Ticket 中 AD_C 与 Authenticator 中 AD_C 的字符串相等性比较**，不直接使用运行时对端 IP 参与判定。
- 当内外网切换导致客户端地址变化时，必须统一更新 `nodes.conf` 后重启全部节点，使新签发的 Ticket 使用新的 `AD_C`。旧 Ticket 视为自然失效，不要求兼容跨地址迁移。

### 2.3 全组共享配置文件 nodes.conf

所有节点必须使用统一的 `nodes.conf` 文件，切换内外网时只改这一个文件，所有进程重启即生效。

| 配置项 | 值（示例） |
| --- | --- |
| CONFIG_VERSION | 1 |
| C001 | 192.168.1.101:9001 |
| C002 | 192.168.1.102:9002 |
| C003 | 192.168.1.103:9003 |
| C004 | 192.168.1.104:9004 |
| AS | 192.168.1.101:8001 |
| TGS | 192.168.1.102:8002 |
| V | 192.168.1.103:8003 |
| DEBUG_MODE | 0（调试时改为 1） |
| TICKET_LIFETIME | 3600（单位秒） |
| REPLAY_WINDOW | 300（允许时钟偏差，单位秒） |
| AUDIT_LOG_PATH | logs/audit.log |
| SECURITY_LOG_PATH | logs/security_events.log |

内外网切换时将 IP 段整体替换，端口号不变。禁止在任何源代码文件中出现硬编码的 IP 地址字符串。

**配置契约要求**：

- `CONFIG_VERSION` 为强制字段，用于标识 `nodes.conf` 的结构版本。当前文档定义的版本固定为 `1`，实现端若读取到未知版本必须拒绝启动。
- `C001..C004`、`AS`、`TGS`、`V`、`DEBUG_MODE`、`TICKET_LIFETIME`、`REPLAY_WINDOW`、`AUDIT_LOG_PATH`、`SECURITY_LOG_PATH` 均为必填项，禁止缺省推断。
- 所有 `IP:Port` 项必须可解析，端口范围必须在 `1..65535` 内，且 `AS/TGS/V` 之间端口不得冲突。
- `TICKET_LIFETIME` 必须为正整数，且严格大于 `REPLAY_WINDOW`；若配置不满足该关系，节点必须拒绝启动。
- `DEBUG_MODE` 仅允许取值 `0` 或 `1`；任何其他值均视为配置非法。

**一致性原则**：全组节点必须加载**同一份逻辑内容一致**的 `nodes.conf`。不允许某台机器单独修改 `TICKET_LIFETIME`、地址映射或日志路径而其他节点保持旧值，否则会造成票据校验、AD_C 绑定和日志定位的不一致。

### 2.4 系统数据流总览

系统运行过程中，数据流划分为两个阶段：

**认证阶段（Step 1–4）**：C 先向 AS 获取 TGT 和 Kctgs，再向 TGS 获取 Ticket_v 和 Kcv。此阶段完成后 C 持有 Kcv 和 Ticket_v，V 的长期密钥 Kv 已将 Kcv 封装在 Ticket_v 内。

**业务阶段（Step 5–6）**：C 向 V 发送携带 Ticket_v、Authenticator、加密业务块的 V_REQ。V 解密 Ticket_v 得到 Kcv，解密 Authenticator，验证身份与时效，解密业务块，验 RSA 签名，执行记账，回复 V_REP 完成相互认证。

两阶段的关键数据流向如下：

| 数据 | 从哪里来 | 到哪里去 | 保护方式 |
| --- | --- | --- | --- |
| Kctgs | AS 生成，放入 TGT 和 AS_REP | C（解密 AS_REP）和 TGS（解密 TGT） | AS_REP 外层用 Kc 保护，TGT 用 Ktgs 保护 |
| Kcv | TGS 生成，放入 TGS_REP 和 Ticket_v | C（解密 TGS_REP）和 V（解密 Ticket_v） | TGS_REP 外层用 Kctgs 保护，Ticket_v 用 Kv 保护 |
| Session_ID | TGS 生成 | 同时出现在 TGS_REP 外层和 Ticket_v 内部 | 确保 C 和 V 使用同一会话标识 |
| 转账签名 | C 用 SKc 签名 | V 用证书中的 PKc 验签 | RSA PKCS#1 v1.5 |

---

## 第三章 报文协议规范

### 3.1 Header 总体设计

所有报文采用统一固定长度首部，固定为 **64 Byte**。Body 长度由 `Total_Length - 64` 推导，不设独立 Body_Length 字段（该字段为纯冗余，已去除）。

固定首部的必要性：
- 接收方可一次性读取 64 字节定位整包边界，消除粘包处理歧义。
- 字段偏移固定，各端可直接按偏移解析，无需动态定位头部结束位置。
- Integrity_Tag 覆盖 Header+Body 全部字节，若首部可变则 HMAC 校验逻辑复杂度极高。

### 3.2 Header 字段定义

| 字段名 | 偏移 (Byte) | 长度 (Byte) | 说明 |
| --- | ---: | ---: | --- |
| Magic | 0–1 | 2 | 固定魔数 0x4B 0x52（KR），快速识别非法协议包 |
| Version | 2 | 1 | 协议版本，初始值 0x01 |
| Header_Length | 3 | 1 | 固定值 64，用于兼容未来扩展头检测 |
| Message_Type | 4 | 1 | 报文类型枚举，见 3.4 |
| Crypto_Suite | 5 | 1 | 加密套件编号，见 3.5 |
| Flags | 6–7 | 2 | 高 4 位为认证模式，低 12 位为功能标志位，见 3.6 |
| Sequence_No | 8–11 | 4 | 调试序号，用于联调日志对照。当前短连接模型下不作为安全判据，发送方可按本地发送顺序递增，接收方仅记录不拒绝 |
| Session_ID | 12–15 | 4 | 会话标识，由 TGS 生成。**Step 1–3 报文中统一填 0x00000000**；Step 4 起填 TGS 分配的实际值，C 与 V 后续报文均须携带 |
| Timestamp_ms | 16–23 | 8 | Unix 毫秒时间戳，与 Nonce 联合限制重放时间窗 |
| Nonce | 24–31 | 8 | 明文随机数，用于解密前第一道重放过滤 |
| Src_Node_ID | 32–33 | 2 | 源节点编号（uint16） |
| Dst_Node_ID | 34–35 | 2 | 目标节点编号（uint16） |
| Total_Length | 36–39 | 4 | 整包字节数（Header 64B + Body），Body 长度 = Total_Length - 64 |
| Reserved | 40–47 | 8 | 预留扩展区，可承载两个 TLV 扩展单元，发送方全部置零 |
| Integrity_Tag | 48–63 | 16 | HMAC-SHA256 前 128 Bit，计算时此字段置零后覆盖全包 |

**Integrity_Tag 计算规则**：将 Byte 48–63 清零，对 `Header[0:63] ‖ Body` 执行 HMAC-SHA256，取前 128 Bit 写入此字段。

### 3.3 各报文类型的 HMAC 密钥

| 报文类型 | HMAC 密钥 | 说明 |
| --- | --- | --- |
| AS_REQ | Kc | C 发给 AS，双方共享 Kc |
| AS_REP | Kc | AS 回给 C，仍用 Kc |
| TGS_REQ | Kctgs | C 用 Kctgs 保护请求完整性 |
| TGS_REP | Kctgs | TGS 用 Kctgs 保护回复完整性 |
| V_REQ | Kcv | C 与 V 的会话密钥 |
| V_REP | Kcv | V 回给 C 的响应 |
| ERR_REP（AS 发出） | Kc | AS 始终持有 Kc，可正常签名 |
| ERR_REP（TGS 发出，Ticket_tgs 解密成功） | Kctgs | TGS 已从 Ticket_tgs 中获得 Kctgs |
| ERR_REP（TGS 发出，Ticket_tgs 解密失败） | — | Integrity_Tag 填全零，C 端仅作参考，不可信任 |
| ERR_REP（V 发出，Ticket_v 解密成功） | Kcv | V 已从 Ticket_v 中获得 Kcv |
| ERR_REP（V 发出，Ticket_v 解密失败） | — | Integrity_Tag 填全零，C 端仅作参考，不可信任 |

> **ERR_REP 安全说明**：当服务端无法获得 HMAC 密钥时（Ticket 解密失败），ERR_REP 的 Integrity_Tag 填全零。C 端收到此类 ERR_REP 应仅作为调试参考，不得基于其内容做安全决策。攻击者可伪造此类无签名的 ERR_REP。

建议在 `common/hmac_util` 中封装统一的 `compute_integrity_tag(key, header_bytes, body_bytes)` 函数，调用方只需传入对应密钥，防止各端选错密钥。

### 3.4 Message_Type 枚举

| 名称 | 值 | 语义 |
| --- | ---: | --- |
| AS_REQ | 0x01 | 客户端请求 TGT |
| AS_REP | 0x02 | AS 返回 TGT 与 Kctgs |
| TGS_REQ | 0x03 | 客户端请求 Service Ticket |
| TGS_REP | 0x04 | TGS 返回 Ticket_v 与 Kcv |
| V_REQ | 0x05 | 客户端向 V 发起转账请求 |
| V_REP | 0x06 | V 返回相互认证结果与转账结果 |
| ERR_REP | 0x7F | 错误响应 |

### 3.5 Crypto_Suite 枚举

| 值 | 语义 |
| ---: | --- |
| 0x01 | RSA-1024/2048 + DES-CBC + HMAC-SHA256（课设默认，全部自实现） |
| 0x11 | RSA-2048 + AES-256-CBC + HMAC-SHA256（可选扩展） |

### 3.6 Flags 字段位定义

| 位区间 | 字段名 | 语义 |
| --- | --- | --- |
| Bits[15:12] | Auth_Mode | 0x1=Kerberos，0x2=Kerberos+RSA 签名 |
| Bit[11] | Need_ACK | 1=要求服务端发送确认回执 |
| Bit[10] | Reserved_Cert | 保留位，当前版本发送方固定置 0；协议仅支持携带 Client_Cert_ID，由 V 从本地证书目录加载证书 |
| Bit[9] | Replay_Strict | 1=严格模式，时间戳偏差超 ±60s 立即拒绝 |
| Bits[8:0] | Reserved_bits | 保留，发送方置 0，接收方忽略未知位 |

### 3.7 Header 解析顺序规范

收到报文后，**必须按以下固定顺序**处理，不能跳步，不能改变顺序：

1. 读取固定 64 Byte Header。依 `Total_Length` 一次性读取剩余 Body（长度 = Total_Length - 64）。
2. 校验 Magic（0x4B52）、Version（0x01）、Header_Length（64），不合法立即丢弃并记录安全日志。
3. **预解密重放过滤**：读取 `Timestamp_ms` 与 `Nonce`，查询本地 Pre-Replay-Cache。命中则立即丢弃，不进入任何解密流程。
4. 按 `Message_Type` 路由到对应解析分支，先读 Body 首个 TLV 确定各段边界（见 3.8）。
5. **AS_REQ / AS_REP / V_REP**：此时已知 HMAC 密钥，直接先验 Integrity_Tag，再解密 Body。
6. **TGS_REQ**：必须先解密 Ticket_tgs 得到 Kctgs，再用 Kctgs 验 Integrity_Tag，再解密 Authenticator。
7. **V_REQ**：必须先解密 Ticket_v 得到 Kcv，再用 Kcv 验 Integrity_Tag，再解密 Authenticator 与业务块。
8. Integrity_Tag 校验通过后，后续业务字段才视为可信。任何失败立即返回 ERR_REP 并写审计日志。

> **死锁警告**：TGS_REQ 和 V_REQ 必须先解 Ticket 才能得到 HMAC 密钥，不能像 AS_REQ 那样先验 HMAC。若错误地对所有报文类型采用同一路径，将造成密钥获取死锁，无法完成校验。

### 3.8 Body TLV 结构规范

所有报文的 Body 采用 TLV 顺序切片格式。

**TLV 通用规则**：

| 项目 | 规定 |
| --- | --- |
| Type 长度 | 1 Byte |
| Length 长度 | 4 Byte，大端序，表示 Value 的字节数 |
| 顺序规则 | 同一 Message_Type 下 TLV 顺序固定，发送方不允许重排 |
| 解析规则 | 接收方按顺序读取，Length 驱动跳转，不允许依赖字符串分隔符 |
| 异常处理 | Type 不符预期、Length 越界、剩余字节不足时，立即返回 ERR_REP |

**全组统一 Type 号段**：

| Type | 含义 |
| ---: | --- |
| 0x01 | 标识类字段（ID_C、ID_tgs、ID_V 等） |
| 0x02 | 时间戳或生命周期字段 |
| 0x03 | Nonce 类字段 |
| 0x10 | Ticket_tgs |
| 0x11 | Ticket_v |
| 0x12 | Authenticator |
| 0x13 | 加密业务块 |
| 0x14 | 业务结果块 |
| 0x20 | 证书标识或证书文件名 |

### 3.9 各报文 Body 结构

> **统一密文编码规则**：凡文档中出现 `E_Kx[...]` 的字段，均表示采用统一的 DES-CBC 密文封装格式：`IV(8 Byte) || Ciphertext(n Byte)`。其中 `IV` 必须为随机生成的 8 Byte，明文在加密前必须先做 PKCS#7 风格分组填充（块长 8 Byte）；解密端必须先分离 `IV`，再解密并严格校验填充是否合法。若密文长度非法、缺少 `IV`、或填充校验失败，应视为解密失败并进入相应错误处理分支。

#### 3.9.1 AS_REQ Body

| 顺序 | TLV 名称 | Type | 内容 |
| --- | --- | ---: | --- |
| 1 | Client_ID | 0x01 | 客户端身份标识 |
| 2 | TGS_ID | 0x01 | 目标 TGS 标识 |
| 3 | Timestamp | 0x02 | TS_1（客户端时间戳） |
| 4 | Nonce | 0x03 | Nonce_C1（防重放随机数） |

#### 3.9.2 AS_REP Body

| 顺序 | TLV 名称 | Type | 内容 |
| --- | --- | ---: | --- |
| 1 | Encrypted_AS_Block | 0x10 | 用 Kc 保护的回复块，内部依次包含：Kctgs、ID_tgs、TS_2、Lifetime_2、Nonce_C1、Ticket_tgs |

> Ticket_tgs 内部字段顺序：Kctgs、ID_C、AD_C、ID_tgs、TS_2、Lifetime_2，整体由 Ktgs 保护。Nonce_C1 为 AS_REQ 中客户端随机数的回填，C 收到后必须校验其与发送值一致，防止 AS_REP 被重放。

#### 3.9.3 TGS_REQ Body

| 顺序 | TLV 名称 | Type | 内容 |
| --- | --- | ---: | --- |
| 1 | Service_ID | 0x01 | 目标服务 V 的标识 |
| 2 | Ticket_tgs | 0x10 | 从 AS_REP 取出的 TGT，C 无法解密，直接转发 |
| 3 | Authenticator_ctgs | 0x12 | E_Kctgs[ID_C \| AD_C \| TS_3 \| Nonce_C3] |

#### 3.9.4 TGS_REP Body

| 顺序 | TLV 名称 | Type | 内容 |
| --- | --- | ---: | --- |
| 1 | Encrypted_TGS_Block | 0x10 | 用 Kctgs 保护的回复块，内部依次包含：Kcv、Session_ID、ID_V、TS_4、Lifetime_4、Ticket_v |

> Ticket_v 内部字段顺序：Kcv、Session_ID、ID_C、AD_C、ID_V、TS_4、Lifetime_4，整体由 Kv 保护。Lifetime_4 同时出现在外层和 Ticket_v 内部，确保 C 能感知票据过期时间。

#### 3.9.5 V_REQ Body

| 顺序 | TLV 名称 | Type | 内容 |
| --- | --- | ---: | --- |
| 1 | Ticket_v | 0x11 | 由 TGS 签发、经 Kv 保护的服务票据 |
| 2 | Authenticator | 0x12 | E_Kcv[ID_C \| AD_C \| TS_5 \| Nonce_C5] |
| 3 | Encrypted_Biz_Block | 0x13 | E_Kcv[转账业务块] |
| 4 | Client_Cert_ID | 0x20 | 证书标识或证书文件名 |

> **证书携带约束**：当前协议版本 **不支持** 在 V_REQ 中直接附带完整证书文件，仅允许携带 `Client_Cert_ID`。V 必须根据该标识从本地 `certs/` 目录加载证书并校验。

#### 3.9.6 V_REP Body

| 顺序 | TLV 名称 | Type | 内容 |
| --- | --- | ---: | --- |
| 1 | Encrypted_V_Result | 0x14 | 用 Kcv 保护的结果块，内部依次包含：Txn_ID、TS_5+1（相互认证）、Transfer_Result |

> **必须明确**：`Txn_ID`、`Transfer_Result` 与相互认证值一并放入同一个 Kcv 保护块中，不允许将业务结果明文拼接在密文之后。加入 `Txn_ID` 的目的，是在同一 `Session_ID` 被连续复用时，为客户端提供稳定的请求-响应关联键。

---

## 第四章 认证协议流程设计

### 4.1 六步协议总览

| 步骤 | 方向 | 报文类型 | 核心目的 |
| --- | --- | --- | --- |
| Step 1 | C → AS | AS_REQ | C 申请 TGT |
| Step 2 | AS → C | AS_REP | AS 发放 TGT 和 Kctgs |
| Step 3 | C → TGS | TGS_REQ | C 用 TGT 换取 Service Ticket |
| Step 4 | TGS → C | TGS_REP | TGS 发放 Ticket_v 和 Kcv |
| Step 5 | C → V | V_REQ | C 发起转账请求，含 Ticket_v 和签名业务块 |
| Step 6 | V → C | V_REP | V 完成验证、记账，并通过相互认证证明自身持有 Kv |

### 4.2 Step 1 — C 请求 TGT（AS_REQ）

C 构造 AS_REQ，Body 包含：`ID_C`、`ID_tgs`、`TS_1`、`Nonce_C1`。

- `ID_C`：客户端身份标识，用于 AS 查找对应的 Kc。
- `ID_tgs`：告知 AS 本次需要一张去 TGS 的票，AS 据此生成对应 TGT，缺少此字段则 AS 无法确定票据目标。
- `TS_1`：发送时刻的 Unix 毫秒时间戳，AS 校验是否在可接受时间窗内。
- `Nonce_C1`：客户端生成的随机数，AS 必须将其回填入 AS_REP，C 验证 Nonce 防止 AS_REP 被重放。

Header 中 `Integrity_Tag` 使用 Kc 计算。

### 4.3 Step 2 — AS 发放 TGT（AS_REP）

AS 校验 AS_REQ 通过后，生成 Kctgs，构造 TGT，组装 AS_REP。

**AS 处理逻辑**：
1. 根据 `ID_C` 查找 Kc，验 `Integrity_Tag`。
2. 校验 `TS_1` 是否在 ±REPLAY_WINDOW 秒范围内。
3. 查询 Pre-Replay-Cache，防止 AS_REQ 重放。
4. 生成随机会话密钥 Kctgs（DES 密钥，8 Byte）。
5. 构造 TGT（Ticket_tgs）：`E_Ktgs[Kctgs | ID_C | AD_C | ID_tgs | TS_2 | Lifetime_2]`。
6. 构造 AS_REP 密文块：`E_Kc[Kctgs | ID_tgs | TS_2 | Lifetime_2 | Nonce_C1 | Ticket_tgs]`（Nonce_C1 回填 AS_REQ 中的值）。
7. 用 Kc 计算 `Integrity_Tag`，封装 Header，发送。

**C 处理逻辑**：
1. 验 `Integrity_Tag`（用 Kc）。
2. 解密外层得到 Kctgs、Ticket_tgs（不可解密，直接缓存）。
3. 验回填 Nonce_C1 是否与发送值一致，防止重放 AS_REP。
4. 保存 Kctgs 和 Ticket_tgs，进入 Step 3。

### 4.4 Step 3 — C 请求 Service Ticket（TGS_REQ）

C 构造 TGS_REQ，Body 包含：`ID_V`、`Ticket_tgs`、`Authenticator_ctgs`。

- `ID_V`：目标服务标识，TGS 据此生成对应 Ticket_v，缺少则 TGS 无法确定服务目标。
- `Ticket_tgs`：从 AS_REP 中取出，C 无法解密，原样转发。
- `Authenticator_ctgs = E_Kctgs[ID_C | AD_C | TS_3 | Nonce_C3]`：C 用 Kctgs 加密，证明 C 当前在线且持有 Kctgs，防止 TGT 被盗用转发。

Header 中 `Integrity_Tag` 使用 Kctgs 计算。

**注意**：TGS 必须先解密 Ticket_tgs 才能得到 Kctgs，才能验 Integrity_Tag，顺序不可颠倒（见 3.7 死锁警告）。

### 4.5 Step 4 — TGS 发放 Service Ticket（TGS_REP）

**TGS 处理逻辑**：
1. 解密 Ticket_tgs（用 Ktgs）得到 Kctgs。
2. 校验 `Ticket_tgs.ID_tgs == 当前 TGS 节点标识`，不一致立即返回 `ERR_REP(0x0A SERVICE_MISMATCH)`。
3. 校验当前时间位于 `TS_2 ~ TS_2 + Lifetime_2` 有效区间内；若 TGT 已过期或尚未生效，立即返回 `ERR_REP(0x06 TICKET_EXPIRED)`。
4. 用 Kctgs 验 `Integrity_Tag`。
5. 解密 Authenticator_ctgs，校验 ID_C 与 Ticket 一致、TS_3 在时间窗内、Nonce_C3 未在 Replay_Cache 中出现。
6. 生成随机会话密钥 Kcv（DES 密钥，8 Byte）和 Session_ID（uint32）。
7. 构造 Ticket_v：`E_Kv[Kcv | Session_ID | ID_C | AD_C | ID_V | TS_4 | Lifetime_4]`。
8. 构造 TGS_REP 密文块：`E_Kctgs[Kcv | Session_ID | ID_V | TS_4 | Lifetime_4 | Ticket_v]`。
9. 用 Kctgs 计算 `Integrity_Tag`，封装 Header（含 Session_ID），发送。

**C 处理逻辑**：
1. 验 `Integrity_Tag`（用 Kctgs）。
2. 解密外层得到 Kcv、Session_ID、Lifetime_4、Ticket_v（不可解密，直接缓存）。
3. 保存 Kcv、Session_ID、Lifetime_4（用于判断票据是否过期）、Ticket_v，进入 Step 5。

> **Session_ID 关键约定**：Session_ID 同时写入 TGS_REP 外层密文和 Ticket_v 内部，确保 C（从外层解密）和 V（从 Ticket_v 解密）读取到同一个 Session_ID，用于 Header、Sign_Base 和 Replay_Cache 的一致性绑定。

### 4.6 Step 5 — C 发起转账请求（V_REQ）

C 构造 V_REQ，Body 固定四段：Ticket_v、Authenticator、Encrypted_Biz_Block、Client_Cert_ID。

- `Ticket_v`：从 TGS_REP 中取出，原样转发给 V。
- `Authenticator = E_Kcv[ID_C | AD_C | TS_5 | Nonce_C5]`：证明 C 当前持有 Kcv，防止 Ticket_v 被盗用。
- `Encrypted_Biz_Block = E_Kcv[业务块]`：包含转账明文、RSA 签名、证书标识，见第五章。
- `Client_Cert_ID`：V 用此标识定位本地证书目录中的对应证书文件。

Header 中 `Session_ID` 字段填入 TGS_REP 给出的 Session_ID，`Integrity_Tag` 使用 Kcv 计算。

### 4.7 Step 6 — V 验证并回复（V_REP）

**V 处理逻辑（顺序严格不可调换）**：
1. 读取 Header.Nonce + Header.Timestamp_ms，查询 Pre-Replay-Cache，命中则丢弃。
2. 解密 Ticket_v（用 Kv），得到 Kcv、Session_ID、ID_C、AD_C、ID_V、TS_4、Lifetime_4。
3. 校验 `Ticket_v.ID_V == 当前 V 节点标识`，不一致立即返回 `ERR_REP(0x0A SERVICE_MISMATCH)`。
4. 校验当前时间位于 `TS_4 ~ TS_4 + Lifetime_4` 有效区间内；若 Service Ticket 已过期或尚未生效，立即返回 `ERR_REP(0x06 TICKET_EXPIRED)`。
5. 验 `Integrity_Tag`（用 Kcv）。
6. 解密 Authenticator，验 ID_C 一致性、AD_C 匹配、TS_5 时效。
7. 查询 Post-Replay-Cache，若 `Client_ID + Session_ID + TS_5 + Nonce_C5` 已命中，则返回 `ERR_REP(0x07 REPLAY_DETECTED)`；否则写入缓存并继续。
8. 校验 Header.Session_ID == Ticket.Session_ID。
9. 解密 Encrypted_Biz_Block，取出 TransferPlain、Sign_Base_Hex、Signature_Blob、Client_Cert_ID（内层）。
10. **校验 Client_Cert_ID 一致性**：比对 Body 第 4 段 TLV 中的外层 Client_Cert_ID 与 Biz_Block 内层 Client_Cert_ID，不一致则返回 ERR_REP。外层用于快速定位证书文件，内层在密文保护下不可篡改，两者必须相同。
11. 验证证书（见第六章）、验 RSA 签名（见第五章）。
12. **执行幂等检查**：以 `Txn_ID` 为键查询 V 本地 `Txn_Idempotency_Index`。若不存在，则进入记账阶段；若已存在且 `Client_ID + Sign_Base_Hex + Signature_Blob` 全部一致，则视为同一笔交易的重复提交，直接返回已缓存的 `Transfer_Result`，不得再次记账；若 `Txn_ID` 相同但业务内容或签名不同，则返回 ERR_REP（0x0D DUPLICATE_TXN_CONFLICT）。
13. 对首次出现的 `Txn_ID` 执行记账，将 `Transfer_Result` 连同 `Txn_ID`、`Sign_Base_Hex`、`Signature_Blob` 一并写入幂等索引和审计日志。
14. 构造 V_REP：`E_Kcv[Txn_ID | TS_5 + 1 | Transfer_Result]`，用 Kcv 计算 Integrity_Tag，发送。

**C 验证 V_REP**：
1. 验 `Integrity_Tag`（用 Kcv）。
2. 解密得到 `Txn_ID`、`TS_5 + 1`、`Transfer_Result`。
3. 校验返回的 `Txn_ID` 与当前待确认交易一致，防止同一会话内的响应错配。
4. 若 `TS_5 + 1` 等于发送时的 `TS_5 + 1`，则证明 V 能解密 Ticket_v，即 V 持有 Kv，完成**双向身份认证**。
5. 读取 Transfer_Result，UI 更新最终状态。

---

## 第五章 银行转账业务设计

### 5.1 转账明文字段定义（TransferPlain）

签名必须建立在"确定性编码"的业务对象上，禁止对 UI 展示文本直接签名。TransferPlain 字段定义如下：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| Txn_ID | String(32) | 全局交易流水号，全局唯一 |
| Client_ID | String(16) | 发起人节点编号 |
| From_Account | String(32) | 转出账户 |
| To_Account | String(32) | 转入账户 |
| Amount | Decimal(18,2) | 转账金额，必须保留两位小数 |
| Currency | String(3) | 货币代码，默认 CNY |
| Purpose | String(64) | 转账备注（可选） |
| Timestamp_ms | UInt64 | 客户端发起时间，Unix 毫秒 |
| Nonce_Biz | UInt64 | 业务随机数，与 Timestamp_ms 联合防重放 |
| UI_Operator_ID | String(16) | 操作员编号，写入审计日志 |

**Txn_ID 幂等约束**：`Txn_ID` 不仅是展示性流水号，也是业务幂等键。V 节点必须维护全局 `Txn_Idempotency_Index`：

- 若某个 `Txn_ID` 首次出现，则按正常流程执行记账并缓存最终 `Transfer_Result`。
- 若同一 `Txn_ID` 再次出现，且对应的 `Client_ID`、`Sign_Base_Hex`、`Signature_Blob` 完全一致，则视为网络重发或客户端超时重试，直接返回第一次处理得到的 `Transfer_Result`，不得再次记账。
- 若同一 `Txn_ID` 对应的业务字段或签名不同，则视为冲突请求，必须拒绝并返回错误码 `0x0D DUPLICATE_TXN_CONFLICT`。

重放缓存负责拦截短时间窗口内的报文复用；`Txn_ID` 幂等索引负责拦截跨连接、跨会话的重复业务提交，两者不可相互替代。

**序列化规范**：采用 UTF-8，固定字段顺序，不允许字段名大小写漂移，金额统一保留两位小数，时间戳统一使用 Unix 毫秒十进制字符串。

### 5.1.1 V 端业务数据模型

为保证不同实现者对“执行记账”有一致理解，V 节点至少维护以下本地业务状态：

| 数据结构 | 主键 | 最小字段 | 用途 |
| --- | --- | --- | --- |
| Account_Master | Account_ID | Account_ID、Owner_ID、Currency、Balance、Status | 记录账户基础信息与当前余额 |
| Txn_Idempotency_Index | Txn_ID | Txn_ID、Client_ID、Sign_Base_Hex、Signature_Blob、Transfer_Result、First_Seen_Time | 保证同一交易不会重复记账 |
| Txn_Journal | Journal_Seq 或 Txn_ID | Txn_ID、From_Account、To_Account、Amount、Before_Balance、After_Balance、Result_Code、Commit_Time | 记账流水与恢复依据 |

**最小账户约束**：

- `From_Account` 和 `To_Account` 必须在 `Account_Master` 中存在。
- 两个账户的 `Currency` 必须与本次 `TransferPlain.Currency` 一致；当前版本不支持自动换汇。
- 账户 `Status` 至少支持 `ACTIVE` / `FROZEN` 两种状态；非 `ACTIVE` 账户不得参与转账。
- 当前课设默认**不允许透支**。若 `From_Account.Balance < Amount`，则返回业务失败结果 `INSUFFICIENT_FUNDS`，不得修改任何余额。

### 5.1.2 记账规则与一致性要求

V 在通过认证、验签和幂等检查后，执行记账时必须满足以下规则：

1. **先校验、后变更**：先检查账户存在性、账户状态、币种一致性、余额是否充足；任一失败立即生成失败的 `Transfer_Result`，不得改动余额。
2. **单笔原子记账**：成功转账必须表现为一个不可分割的状态变更：`From_Account.Balance -= Amount` 与 `To_Account.Balance += Amount` 要么同时成功，要么同时不生效。
3. **禁止半成功**：不允许出现“转出已扣减但转入未增加”的中间状态对外可见。
4. **失败可复现**：业务失败时，`Transfer_Result` 中必须包含稳定的失败原因码，例如 `ACCOUNT_NOT_FOUND`、`ACCOUNT_FROZEN`、`CURRENCY_MISMATCH`、`INSUFFICIENT_FUNDS`。
5. **幂等返回一致**：同一 `Txn_ID` 的重复请求若命中幂等索引，必须返回第一次处理得到的完整 `Transfer_Result`，不得重新计算新的失败原因或新的时间戳文本。

### 5.2 Sign_Base 规范化定义

不可否认性的基础是"只有持有私钥的主体才能生成该签名"，因此签名对象必须是一个稳定、可重算、可审计的规范化字节串。

**Sign_Base** 是按以下固定顺序用管道符 `|` 拼接各字段后转为 UTF-8 的规范化字节串：

```
Version | Message_Type | Session_ID | Client_ID | Service_ID | Txn_ID | From_Account | To_Account | Amount | Currency | Timestamp_ms | Nonce_Biz
```

**序列化细则（联调关键，全组必须严格一致）**：

| 规则 | 规定 |
| --- | --- |
| 字符编码 | UTF-8 |
| 字段分隔符 | 管道符 `\|`（0x7C），字段之间各加一个 |
| 数值字段 | Version、Message_Type 取十进制字符串 |
| Session_ID、Nonce_Biz | 十进制字符串 |
| Amount | 必须保留两位小数，如 `1000.00`，禁止写 `1000` 或 `1000.0` |
| Timestamp_ms | Unix 毫秒十进制字符串，如 `1713200000000` |
| 大小写 | 所有字段值保持原始大小写 |
| 首尾 | 无末尾分隔符，无换行符 |

全组在 `common/sign_utils` 中统一封装 `build_sign_base(fields)` 函数，禁止各端自行拼接，否则会因格式不一致导致 C 端签名与 V 端重算摘要不匹配。

**Sign_Base 的绑定语义**：
- Version + Message_Type：防止签名跨报文类型复用。
- Session_ID：绑定本次 Kcv 会话，防止历史签名被跨会话嫁接。
- Service_ID：绑定目标服务 V，防止签名被转用于其他服务。
- Timestamp_ms + Nonce_Biz：联合防重放。

### 5.3 RSA 签名算法规范

采用 **PKCS#1 v1.5 签名方案**，全部自实现，步骤如下：

1. 对 Sign_Base 原始 UTF-8 字节串执行**一次 SHA-256**，得到摘要 H（32 Byte）。
2. 按 PKCS#1 v1.5 格式组装填充块：`EM = 0x00 || 0x01 || [PS] || 0x00 || [DigestInfo(H)]`，其中 PS 为 0xFF 字节填充。
3. 用客户端私钥 SKc 做模幂运算：`S = EM^d mod n`，得到签名值。

**重要约束**：
- Sign_Base 是 UTF-8 字节串本身，不是其哈希值。在执行 SHA-256 之前，Sign_Base 必须是原始字节串，禁止对已经是哈希摘要的对象再次做 SHA-256（避免二次哈希）。
- RSA 私钥长度建议 1024 Bit（课设可接受）或 2048 Bit（更严谨）。
- 签名输出 Signature_Blob 使用 Base64 编码传输，便于日志记录和调试。

**严格验签要求**：V 端验签时必须对 PKCS#1 v1.5 编码块做**完整结构校验**，不能只“从某处提取摘要后比较”就判定成功。至少必须同时满足以下条件：

- `Signature_Blob` Base64 解码后的长度必须等于 RSA 模数字节长度 `k`。
- 计算得到的 `EM` 必须严格匹配 `0x00 || 0x01 || PS || 0x00 || DigestInfo(SHA-256, H)` 结构。
- `PS` 必须全部由 `0xFF` 组成，且长度不少于 8 Byte。
- `DigestInfo` 必须是 SHA-256 的固定 ASN.1 前缀加 32 Byte 摘要，不能接受算法标识缺失、摘要截断或前缀不一致的变体。
- 任一结构条件不满足，均按 `SIGNATURE_INVALID` 处理。

### 5.4 业务块（Biz_Block）字段构成

| 字段 | 说明 |
| --- | --- |
| TransferPlain | TransferPlain 各字段的序列化表示 |
| Sign_Base_Hex | Sign_Base 字节串的十六进制表示，便于答辩展示和审计复核 |
| Signature_Blob | RSA PKCS#1 v1.5 签名值，Base64 编码 |
| Client_Cert_ID | 客户端证书文件名或标识符 |
| Sign_Alg | 固定值 `RSA-PKCS1v15-SHA256` |

业务块整体用 Kcv 进行 DES-CBC 加密传输：
- DES 密钥 Kcv 长度 8 Byte（56 Bit 有效）。
- IV 随机生成（8 Byte），与密文一同传输，放在密文前缀。
- 加密使用 CBC 模式，自实现，不依赖外部库。
- 所有 DES-CBC 明文在加密前统一使用 PKCS#7 风格填充到 8 Byte 的整数倍；解密后必须先校验并移除填充，再交给上层解析。
- `Biz_Block` 的编码格式固定为 `IV || Ciphertext`。同一规则也适用于 Ticket、Authenticator、AS_REP/TGS_REP 外层和 V_REP 结果块，禁止不同密文对象各自定义不同的 IV 承载方式。

**密钥分离建议**：Kcv 同时用于 DES-CBC 加密和 HMAC-SHA256 完整性计算。同一密钥用于两种不同密码学操作在理论上存在风险。建议通过一次密钥派生分离用途：`K_enc = SHA256("ENC" || Kcv)[:8]`（取前 8 Byte 作为 DES 密钥），`K_mac = SHA256("MAC" || Kcv)[:32]`（取前 32 Byte 作为 HMAC 密钥）。若课设时间紧张，此项为可选优化。

### 5.5 V 端签名验证流程

V 完成票据验证（见 4.7）后，执行以下签名验证：

1. 从 Biz_Block 中读取 Client_Cert_ID，定位本地 `certs/` 目录下的对应证书文件。
2. 解析证书，验证证书签发链（用 AS_ROOT 公钥验 ISSUER_SIGNATURE），确认证书有效性（见第六章）。
3. 从证书中提取 RSA 公钥 PKc（模数 n 和指数 e）。
4. 按 5.2 中相同规则重新构造 Sign_Base（字段来自 Biz_Block.TransferPlain）。
5. 对重构的 Sign_Base 执行一次 SHA-256，得到摘要 H1。
6. 对 Signature_Blob 做 Base64 解码，得到签名字节串 S。
7. 先校验 `len(S) == k`（RSA 模数字节长度）；不满足立即返回 `SIGNATURE_INVALID`。
8. 用公钥做模幂运算：`EM = S^e mod n`，严格校验 `EM` 是否满足 PKCS#1 v1.5 的完整结构要求，并从合法的 `DigestInfo` 中提取摘要 H2。
9. 比对 H1 == H2，相同则验签通过；不同则返回 ERR_REP（错误码 0x09 SIGNATURE_INVALID）。

> **验签顺序警告**：必须先验证证书签发链与证书状态，再用证书中的公钥做验签。若在证书状态未确认前先信任公钥，理论上会放大伪造证书带来的风险。

### 5.6 业务状态落盘与崩溃恢复顺序

V 端在 Step 6 中执行“记账 + 幂等索引更新 + 审计落盘”时，必须遵循固定顺序，避免崩溃后出现重复记账或假成功：

1. 先在内存中计算本次 `Transfer_Result` 和账户新余额。
2. 将待提交事务写入 `Txn_Journal` 的**预提交记录**，至少包含 `Txn_ID`、账户变更前后值、`Transfer_Result`、`Sign_Base_Hex`、`Signature_Blob`。
3. 将账户余额变更持久化到 `Account_Master`。
4. 将 `Txn_Idempotency_Index[Txn_ID]` 持久化，确保后续重复请求可命中。
5. 追加写入审计日志与安全日志（若有）。
6. 将 `Txn_Journal` 中该事务状态标记为 `COMMITTED`，然后才允许对外发送成功的 `V_REP`。

**恢复原则**：

- 若节点重启时发现某笔 `Txn_Journal` 只有预提交记录但无 `COMMITTED` 标记，则必须按预提交记录重建一致状态：若账户余额尚未落盘则回滚该事务；若账户余额已落盘但幂等索引缺失，则补写幂等索引与审计记录。
- 恢复完成前，不得对同一 `Txn_ID` 接受新的业务提交。
- 审计日志允许晚于业务状态补写，但最终补写后的 `Txn_ID`、`Transfer_Result` 和摘要字段必须与已提交事务一致。

> **最小工程化要求**：课设实现不强制引入数据库，但至少应保证 `Account_Master`、`Txn_Idempotency_Index`、`Txn_Journal` 三类状态在文件级别可恢复，不能只存在于进程内存。

---
## 第六章 证书体系设计

### 6.1 证书格式选择

本系统不采用 X.509 标准格式，而采用易于课程代码解析的**自定义定序文本证书格式**。理由如下：

- X.509 依赖 ASN.1/DER 编解码，自实现复杂度远超课设范围。
- 定序文本格式逐行 Key=Value，签名覆盖范围明确，任何语言均可 20 行内实现解析器。
- 字段顺序固定，签名验证依赖"按确定顺序重组文本串后验签"，与课设自实现 RSA 签名方案完全匹配。

### 6.2 证书字段定义

证书文件为 UTF-8 文本，逐行 Key=Value，字段顺序必须固定如下：

| 字段名 | 类型 | 是否必填 | 是否纳入签名 | 说明 |
| --- | --- | --- | --- | --- |
| CERT_VERSION | UInt32 | 是 | 是 | 自定义证书版本号 |
| SERIAL_NO | String | 是 | 是 | 证书序列号，全局唯一 |
| NODE_ID | String | 是 | 是 | 节点身份标识，如 C001 |
| ROLE | Enum | 是 | 是 | CLIENT / AS / TGS / SERVER |
| RSA_ALG | String | 是 | 是 | 签名算法，如 RSA-1024 |
| RSA_PUB_E | UInt32 | 是 | 是 | RSA 公钥指数 e |
| RSA_PUB_N_B64 | Base64 | 是 | 是 | RSA 模数 n，Base64 编码 |
| ISSUER_ID | String | 是 | 是 | 签发者标识，如 AS_ROOT |
| ISSUED_AT | ISO8601 | 是 | 是 | 签发时间 |
| NOT_BEFORE | ISO8601 | 是 | 是 | 证书生效时间 |
| NOT_AFTER | ISO8601 | 是 | 是 | 证书失效时间 |
| KEY_USAGE | CSV | 是 | 是 | 用途约束，如 SIGN,AUTH |
| STATUS | Enum | 是 | 是 | ACTIVE / REVOKED / SUSPENDED |
| EXTENSION | String | 否 | **否** | 预留扩展，仅用于展示，不纳入签名 |
| ISSUER_SIG_ALG | String | 是 | 否 | 签发者签名算法标识 |
| ISSUER_SIGNATURE_B64 | Base64 | 是 | 否 | 对前 13 个字段的签名值 |

> **EXTENSION 字段说明**：EXTENSION 不纳入 ISSUER_SIGNATURE_B64 的签名覆盖范围，因此其内容不具有法律效力，只能作为展示性元数据使用。

### 6.3 证书签名覆盖范围与序列化规范

ISSUER_SIGNATURE_B64 覆盖从 `CERT_VERSION` 到 `STATUS` 共 **13 个字段**行。序列化方式：

1. 按文件中的字段顺序，取每行 `Key=Value` 原始字符串（含等号，不含行尾换行符）。
2. 所有字段行用 `\n`（0x0A）连接，末尾不加换行符，得到待签字节串 `TBS_bytes`。
3. 对 `TBS_bytes` 执行 SHA-256，得到摘要。
4. 用 AS_ROOT 私钥以 PKCS#1 v1.5 方案签名，结果 Base64 编码写入 `ISSUER_SIGNATURE_B64`。

**全组必须共用同一份证书重组逻辑**。禁止不同节点自行决定字段顺序或省略空值字段，否则会导致验签失败。

### 6.4 证书存储目录约定

各节点维护以下本地证书目录（路径在 nodes.conf 中配置）：

| 目录 | 内容 |
| --- | --- |
| `certs/C001.cert` | C001 的客户端证书 |
| `certs/C002.cert` | C002 的客户端证书 |
| `certs/C003.cert` | C003 的客户端证书 |
| `certs/C004.cert` | C004 的客户端证书 |
| `certs/AS_ROOT.cert` | 根证书（含 AS_ROOT 公钥，用于验证客户端证书签名） |

V 节点在初始化时从 `certs/AS_ROOT.cert` 加载 PKroot 并缓存，后续验证所有客户端证书均使用此缓存值。

### 6.5 V 端证书验证流程

1. 先校验 `Biz_Block.Client_Cert_ID` 的格式合法性：仅允许证书文件基名，不允许包含 `/`、`\\`、`..` 等路径成分；推荐格式固定为 `C[0-9]{3}.cert`。格式不合法立即返回 `CERT_INVALID`。
2. 从 Biz_Block.Client_Cert_ID 定位证书文件路径。
3. 加载并解析证书文件，提取全部 Key=Value 字段。
4. 按 6.3 规范重组前 13 个字段，得到 TBS_bytes。
5. 对 TBS_bytes 执行 SHA-256，得到摘要。
6. 用缓存的 PKroot 对 ISSUER_SIGNATURE_B64（Base64 解码后）做 PKCS#1 v1.5 验签，确认证书由受信任签发者颁发。
7. 校验 NODE_ID == Biz_Block.Client_ID，防止证书张冠李戴。
8. 校验当前时间位于 NOT_BEFORE 与 NOT_AFTER 之间。
9. 校验 STATUS == ACTIVE。
10. 校验 KEY_USAGE 包含 SIGN。
11. 从证书提取 RSA 公钥 PKc（e 和 n），用于后续 RSA 验签（见 5.5）。

### 6.6 证书生命周期与更新策略

本系统采用**简化的静态信任链 + 手工更新**策略，不引入在线证书状态协议，但必须明确生命周期规则：

1. 客户端证书由 AS_ROOT 离线签发，签发后分发到 V 节点本地 `certs/` 目录。
2. 证书进入 `REVOKED` 或 `SUSPENDED` 状态后，必须重新下发更新后的证书文件到所有 V 节点，并重启相关进程使缓存失效。
3. V 节点不得永久缓存旧证书内容。启动时必须全量重载 `certs/` 目录；运行中若检测到证书文件修改时间变化，可选择重新加载，但课设最小要求是“修改证书后重启节点”。
4. `AS_ROOT.cert` 更新时，必须与客户端证书一并更新；不允许出现“新根公钥已上线、旧客户端证书仍按旧根签发”的混搭状态。
5. 文档演示版本不要求实现 CRL/OCSP，但必须通过 `STATUS` 字段与重启重载机制实现最小可控的吊销效果。

> **运维边界**：当前课设版本的证书治理是“离线更新 + 进程重启生效”，不追求在线热更新；但任何证书状态变更都必须可追踪、可复核、可通过文件分发完成一致更新。

---

## 第七章 安全机制设计

### 7.1 威胁模型

本系统面临的主要威胁类型及对应防御设计如下：

| 威胁类型 | 攻击手段 | 防御机制 |
| --- | --- | --- |
| 重放攻击 | 攻击者截获合法报文，延迟重发 | 双层 Replay_Cache + Nonce + Timestamp 时间窗 |
| 身份伪造 | 攻击者伪装成合法 Client | Kerberos Ticket + Authenticator + 证书验签联合认证 |
| 报文篡改 | 攻击者修改传输中的报文内容 | HMAC-SHA256 Integrity_Tag 覆盖全包 |
| 票据盗用 | 攻击者窃取 Ticket，以他人身份请求服务 | Authenticator 绑定当前时间戳和 Nonce，Ticket 无法被独立使用 |
| 中间人攻击 | 攻击者在 C 和 V 之间拦截并篡改 | 所有敏感字段均在加密层内，HMAC 保护完整性，RSA 签名绑定原始内容 |
| 签名伪造 | 攻击者伪造转账签名 | RSA 私钥唯一控制在 C 端，签名绑定 Session_ID 和 Txn_ID，无法跨会话复用 |
| 证书伪造 | 攻击者自签一张伪造的客户端证书 | V 必须用 AS_ROOT 公钥验证证书签名链，自签证书无法通过验证 |

### 7.2 双层重放防御设计

本系统采用两层独立的重放缓存：

| 层级 | 缓存 Key | 检测时机 | 目的 |
| --- | --- | --- | --- |
| 第一层 Pre-Replay-Cache | `Timestamp_ms + Nonce`（均来自 Header） | 解密 Body 之前 | 无需消耗解密资源，直接丢弃重放报文，抵御大规模重放洪泛 |
| 第二层 Post-Replay-Cache | `Client_ID + Session_ID + Timestamp_C5 + Nonce_C5`（来自 Authenticator） | Authenticator 解密之后 | 防止攻击者构造合法 Header 但重用历史 Authenticator |

**TTL 要求**：两层 Cache 的条目生存时间（TTL）均不小于 Ticket 有效期窗口（TICKET_LIFETIME）。超出 TTL 的条目可被清除以节省内存，但清除前不得接受该时间段内的重复报文。

**两层 Cache 的作用域不同**：

- **Pre-Replay-Cache**：**全局作用域**（per-node），key = `Timestamp_ms || Nonce`，在解密 Body 之前运行。此时尚未验证 Session_ID 归属，无法按 session 分隔，因此必须是节点级全局缓存。
- **Post-Replay-Cache**：**per-session 作用域**，key = `Client_ID + Session_ID + Timestamp_C5 + Nonce_C5`，在 Authenticator 解密后运行。此层必须以 Session_ID 为主键隔离存储，不允许多个 Client 的会话共享同一个 Cache set，否则会引发误判。

**容量治理与抗洪泛要求**：

- Pre-Replay-Cache 必须设置节点级最大容量 `PRE_REPLAY_MAX_ENTRIES`；Post-Replay-Cache 必须设置会话级最大容量 `POST_REPLAY_MAX_ENTRIES_PER_SESSION`。建议默认值分别不低于 10000 和 512。
- 当 Cache 达到容量上限时，优先淘汰**超过 TTL 的旧条目**；若仍超限，则按“最早插入优先淘汰”处理，不得无界增长。
- Pre-Replay-Cache 在单位时间内若新增键数异常升高，节点应写入 `security_events.log` 中的洪泛告警摘要，但不因告警而阻塞正常请求线程。
- Post-Replay-Cache 的条目数量应随 Session 过期一起清理；已过期 `Session_ID` 的缓存集合不得继续保留在内存中。
- `replay_cache` 模块必须提供当前条目数与淘汰次数的可观测统计，便于联调和压测时判断是否出现异常增长。

> **边界说明**：Replay_Cache 解决的是“报文级重放”问题，不能替代 `Txn_ID` 幂等索引。即便攻击者未重放原始报文，而是通过新连接重新提交同一 `Txn_ID` 的业务请求，V 仍必须依赖幂等索引阻止重复记账。

### 7.3 不可否认性技术设计

银行转账场景的"不可否认性"需要以下三个条件**同时**成立：

1. **私钥专有控制**：SKc 仅保存在 C 端，受口令或本地加密保护，不离开 C 节点。
2. **确定性签名对象**：签名绑定到 Sign_Base（可复算的规范化字节串），而非易变的显示文本，任何一方均可重算同一个摘要。
3. **公钥身份绑定**：PKc 经 AS_ROOT 私钥签发的证书与 Client_ID 绑定，证明"这把公钥属于 C001"。

三个条件缺一不可：无证书则无法证明公钥归属；无私钥专有控制则签名主体不唯一；无确定性签名对象则摘要不可复算，无法事后核实。

### 7.4 审计落盘字段规范

V 端对每笔交易必须落盘以下审计字段，存入本地审计日志文件，格式为 JSON 或分隔符文本：

| 字段 | 作用 |
| --- | --- |
| Txn_ID | 唯一标识一笔交易 |
| Header_Hex | 保留原始 64 Byte Header 十六进制，便于抓包对照 |
| Session_ID | 绑定本次 C-V 会话 |
| Client_ID | 绑定交易发起主体 |
| Sign_Base_Hex | 保留待签名原文串的规范化表达，供事后复核 |
| Sign_Digest_Hex | 保留 SHA-256 摘要值，供快速比对 |
| Signature_Blob | 保留原始签名值（Base64），完整证据链不可缺少 |
| Client_Cert_ID | 绑定所用证书标识 |
| Cert_Serial_No | 绑定证书序列号，用于追溯 |
| Verify_Result | PASS / FAIL，记录验签结论 |
| Server_Receive_Time | V 端接收时间（Unix 毫秒） |
| Business_Result | 记账结果（SUCCESS / FAIL + 原因码） |

审计日志文件路径在 `nodes.conf` 中配置，V 端启动时创建，追加写入，不覆盖。

### 7.5 安全事件日志规范

除审计日志外，各节点还需维护独立的安全事件日志文件 `security_events.log`，以下事件发生时写入：

| 事件类型 | 触发条件 |
| --- | --- |
| REPLAY_DETECTED | Pre-Replay-Cache 或 Post-Replay-Cache 命中 |
| HMAC_FAIL | Integrity_Tag 校验失败 |
| TICKET_INVALID | Ticket 解密失败、过期或 Service_ID 不匹配 |
| CERT_INVALID | 证书签发链验证失败、证书过期或状态非 ACTIVE |
| SIGNATURE_INVALID | RSA 验签失败 |
| BAD_MAGIC | Header 魔数不匹配 |

日志格式：`[时间戳][事件类型][节点ID][源节点ID][详情摘要]`

---

## 第八章 客户端 UI 设计规范

### 8.1 总体布局

UI 整体分为三个主区域和两个辅助组件：

| 区域 | 位置 | 功能 |
| --- | --- | --- |
| 区域一：Kerberos 六步进度条 | 主窗口顶部 | 实时展示协议六步状态（硬性要求） |
| 区域二：转账操作主界面 | 主窗口中部 | 转账表单与确认操作 |
| 区域三：密码学可视化三栏面板 | 主窗口底部 | 明文→签名→密文流水线（硬性要求） |
| 辅助组件一：服务端校验结果面板 | 区域二内嵌 | V_REP 到达后展示校验摘要 |
| 辅助组件二：安全事件告警条 | 进度条上方 | 异常事件红色告警横幅 |

推荐使用 **tkinter**（Python 内置）或 **PyQt5**。密码学计算与网络 I/O 必须放到后台线程执行，禁止在 UI 主线程阻塞等待网络响应。

### 8.2 区域一：Kerberos 六步进度条

位于主窗口顶部，显示一行 6 个状态格，从左到右对应六步报文。

| 步骤 | 报文 | 方向 | 变绿触发条件 |
| --- | --- | --- | --- |
| Step 1 | AS_REQ | C → AS | C 调用 send() 成功 |
| Step 2 | AS_REP | AS → C | C 解密得到 Kctgs 成功 |
| Step 3 | TGS_REQ | C → TGS | C 调用 send() 成功 |
| Step 4 | TGS_REP | TGS → C | C 解密得到 Kcv 成功 |
| Step 5 | V_REQ | C → V | C 调用 send() 成功 |
| Step 6 | V_REP | V → C | C 验证 E_Kcv[TS_5+1] 通过（相互认证完成） |

**颜色规范**：灰色=未开始，黄色=进行中，绿色=成功，红色=失败。

点击任意已完成步骤的格子，下方展开该报文的 Header 字段解析详情（字段名 + 值 + 字节偏移）。

### 8.3 区域二：转账操作主界面

标准表单，包含以下输入项：

| 输入项 | 类型 | 约束 |
| --- | --- | --- |
| 收款账户 | 文本框 | 非空，最长 32 字符 |
| 转账金额 | 数值框 | 正数，保留两位小数 |
| 货币 | 下拉选择 | 默认 CNY |
| 转账备注 | 文本框 | 可选，最长 64 字符 |
| 操作员 ID | 只读文本 | 自动填入登录账号 |

"**确认转账**"按钮触发完整流水线：Sign_Base 生成 → RSA 签名 → DES-CBC 加密 → 发送 V_REQ。每步完成后实时刷新区域三。

### 8.4 区域三：密码学可视化三栏面板

三栏必须在同一屏内同时可见，不能分页展示。

| 面板 | 展示内容 | 刷新时机 |
| --- | --- | --- |
| 明文指令面板（左） | TransferPlain 全部字段：Txn_ID、账号、金额、时间戳 | 点击"确认转账"时 |
| 签名摘要面板（中） | SHA-256(Sign_Base) Hex 截断、Signature Base64 截断、CertID、算法名 | RSA 签名完成后 |
| 密文面板（右） | DES-CBC 密文 Hex 截断、IV Hex、HMAC 截断值（即 Integrity_Tag 截断）、套件名 | DES 加密完成后 |

底部附**数据格式切换按钮**：UTF-8 文本 / Hex / Base64，答辩时按需切换展示视角。

### 8.5 辅助组件一：服务端校验结果面板

Step 6 V_REP 到达后，在转账区域内嵌展示：

| 校验项 | 状态 |
| --- | --- |
| Ticket_V 有效性 | ✅ / ❌ |
| Authenticator 时效 | ✅ / ❌ |
| RSA 签名验证 | ✅ / ❌ |
| 相互认证 E_Kcv[TS+1] | ✅ / ❌ |
| 记账状态 | 成功 / 失败原因 |

全部通过时显示绿色"转账成功"横幅；任一失败时显示红色错误码与失败原因。

### 8.6 辅助组件二：安全事件告警条

进度条上方保留一条告警横幅，正常时隐藏，以下任意条件触发时显示红色告警文字：

- Nonce 重复（重放攻击检测命中）
- Header.Timestamp_ms 超出 ±300 秒时间窗
- Integrity_Tag（HMAC）校验失败
- 证书状态非 ACTIVE 或已过期

告警条不弹窗、不打断操作，同步写入本地 `security_events.log`。

### 8.7 普通模式 vs 调试模式

出于安全设计原则，UI 采用两级信息展示：

| 内容 | 普通模式 | 调试模式 |
| --- | --- | --- |
| 明文业务字段、摘要截断、签名截断、密文截断 | 显示 | 显示 |
| Sign_Base 完整拼接串 | 隐藏 | 显示 |
| Header 完整 64 Byte Hex | 隐藏 | 显示 |
| 会话密钥 Kcv | 隐藏 | 显示（红色标注"仅用于课设调试"） |
| RSA 私钥 SKc | 永不显示 | 永不显示 |
| 长期密钥 Kc / Ktgs / Kv | 永不显示 | 永不显示 |

调试模式通过 `nodes.conf` 中 `DEBUG_MODE=1` 开启，不提供 UI 内切换按钮，避免演示中误触。

---

## 第九章 模块划分与接口设计

### 9.1 公共模块（common/）

所有节点共用，版本必须统一，禁止各节点私自修改：

| 模块 | 职责 | 核心接口 |
| --- | --- | --- |
| `header_codec` | Header 序列化 / 反序列化 | `encode_header(fields) → bytes`；`decode_header(bytes) → fields` |
| `tlv_codec` | TLV Body 编解码 | `encode_tlv(type, value) → bytes`；`decode_body(bytes) → list[TLV]` |
| `hmac_util` | Integrity_Tag 计算与校验 | `compute_tag(key, header_bytes, body_bytes) → bytes`；`verify_tag(key, header_bytes, body_bytes, tag) → bool` |
| `des_cbc` | DES-CBC 加解密（自实现） | `encrypt(key, plaintext) → iv||ciphertext`；`decrypt(key, iv||ciphertext) → plaintext` |
| `rsa_pkcs1` | RSA PKCS#1 v1.5 签名与验签（自实现） | `sign(sk, data) → signature`；`verify(pk, data, signature) → bool` |
| `sha256` | SHA-256 哈希 | `hash(data) → digest` |
| `sign_utils` | Sign_Base 构造 | `build_sign_base(fields_dict) → bytes` |
| `cert_parser` | 证书文件解析与验证 | `parse_cert(path) → cert_dict`；`verify_cert(cert_dict, root_pk) → bool` |
| `replay_cache` | 双层重放缓存管理 | `check_and_add_pre(ts, nonce) → bool`；`check_and_add_post(cid, sid, ts, nonce) → bool`；`evict_expired(now_ms)`；`stats() → CacheStats` |
| `config_loader` | nodes.conf 读取与校验 | `load_config(path) → dict`；`validate_config(cfg) → ValidationResult` |
| `recovery_store` | 持久化状态读写与恢复 | `load_accounts() → dict`；`append_journal(entry)`；`commit_txn(txn_id)`；`recover_state() → RecoveryReport` |

### 9.2 AS 模块

| 模块 | 职责 |
| --- | --- |
| `as_server` | 主监听线程，接受连接，分派工作线程 |
| `as_handler` | 处理 AS_REQ，生成 Kctgs、TGT，构造并发送 AS_REP |
| `key_store` | 加载并只读缓存 Kc 映射表（Node_ID → Kc）和 Ktgs |

### 9.3 TGS 模块

| 模块 | 职责 |
| --- | --- |
| `tgs_server` | 主监听线程，接受连接，分派工作线程 |
| `tgs_handler` | 处理 TGS_REQ，生成 Kcv、Session_ID、Ticket_v，构造并发送 TGS_REP |
| `key_store` | 加载并只读缓存 Ktgs 和 Kv |

### 9.4 V 模块

| 模块 | 职责 |
| --- | --- |
| `v_server` | 主监听线程，接受连接，分派工作线程 |
| `v_handler` | 按 4.7 顺序完成全部校验、验签、记账、构造 V_REP |
| `key_store` | 加载并只读缓存 Kv |
| `cert_cache` | 缓存已加载的证书，避免每次重复磁盘 IO |
| `account_store` | 维护 `Account_Master`，执行余额读写与账户状态检查 |
| `idempotency_store` | 维护 `Txn_Idempotency_Index`，提供重复请求命中与结果复用 |
| `journal_store` | 维护 `Txn_Journal` 预提交/提交记录，支撑崩溃恢复 |
| `audit_logger` | 写入审计日志 |
| `session_store` | 以 Session_ID 为键管理 per-session 状态 |

### 9.5 Client 模块

| 模块 | 职责 |
| --- | --- |
| `client_core` | 驱动六步协议状态机 |
| `ui_controller` | 控制 UI 各区域更新，连接后台线程与 UI 主线程 |
| `transfer_builder` | 构造 TransferPlain、Sign_Base、签名、业务块 |
| `key_store` | 管理 Kc、Kctgs（认证后获取）、Kcv（Step 4 后获取）、SKc |

---

## 第十章 错误处理设计

### 10.1 统一错误码表

全组共用以下错误码，ERR_REP 的 Body 中必须携带错误码字段：

| 错误码 | 名称 | 触发场景 |
| ---: | --- | --- |
| 0x01 | BAD_MAGIC | Header 魔数 0x4B52 不匹配 |
| 0x02 | BAD_VERSION | 协议版本不支持 |
| 0x03 | BAD_LENGTH | Total_Length 非法或 TLV Length 越界 |
| 0x04 | HMAC_FAIL | Integrity_Tag 校验失败 |
| 0x05 | TICKET_DECRYPT_FAIL | Ticket 无法解密（密钥错误或密文损坏） |
| 0x06 | TICKET_EXPIRED | Ticket 已过期或尚未生效 |
| 0x07 | REPLAY_DETECTED | Timestamp/Nonce 命中重放缓存 |
| 0x08 | CERT_INVALID | 证书签发链验证失败、过期或状态非 ACTIVE |
| 0x09 | SIGNATURE_INVALID | RSA 签名验证失败 |
| 0x0A | SERVICE_MISMATCH | Ticket 中 Service_ID 与当前服务节点不一致 |
| 0x0B | AUTH_MISMATCH | Authenticator 中 Client_ID 与 Ticket 不一致 |
| 0x0C | SESSION_MISMATCH | Header.Session_ID 与 Ticket.Session_ID 不一致 |
| 0x0D | DUPLICATE_TXN_CONFLICT | 相同 Txn_ID 对应不同业务内容或不同签名 |

### 10.2 ERR_REP Body 结构

ERR_REP 的 Body 建议包含以下字段：

| 字段 | 说明 |
| --- | --- |
| Error_Code | 1 Byte，来自 10.1 错误码表 |
| Node_ID | 发生错误的节点标识 |
| Server_Time | 节点本地时间（Unix 毫秒） |
| Fail_Stage | 枚举值：PRE_REPLAY / POST_REPLAY / HMAC / TICKET / AUTHENTICATOR / CERT / SIGNATURE / IDEMPOTENCY / BUSINESS |
| Description | 可选的人类可读摘要（调试用，长度限制 64 字符） |

### 10.3 各节点错误处理原则

- **前置协议错误允许静默丢弃**：`BAD_MAGIC`、`BAD_VERSION`、Header 级 `BAD_LENGTH`、以及 Pre-Replay-Cache 命中的报文，允许直接丢弃并仅写安全日志，不强制返回 `ERR_REP`。这些场景下节点尚未可靠识别对端身份，返回错误包的收益低于暴露行为特征的风险。
- **后置重放必须显式回错**：若 Ticket 与 HMAC 已通过，且在 Authenticator 解密后命中 Post-Replay-Cache，则必须返回 `ERR_REP(0x07 REPLAY_DETECTED)`。此时双方已完成身份关联，显式回错更有利于联调与攻击归因。
- **具备返回条件的业务/认证错误必须返回 ERR_REP**：一旦已成功识别 `Message_Type` 且已获得正确的完整性密钥或明确的失败语义（如 `HMAC_FAIL`、`TICKET_EXPIRED`、`CERT_INVALID`、`SIGNATURE_INVALID`、`DUPLICATE_TXN_CONFLICT`），接收方必须返回 `ERR_REP`，便于调用方区分协议拒绝与网络故障。
- 安全类错误（REPLAY_DETECTED、HMAC_FAIL、CERT_INVALID、SIGNATURE_INVALID）必须同时写入 `security_events.log`。
- 客户端收到 ERR_REP 后，读取 Error_Code，更新 UI 对应步骤状态为红色，展示错误原因，不自动重试。

---

## 第十一章 并发与线程模型设计

### 11.1 服务端线程模型

系统有 4 个 Client 可能同时发送请求，AS/TGS/V 必须支持并发处理：

| 服务节点 | 推荐模型 | 说明 |
| --- | --- | --- |
| AS | Thread-per-Connection | 每个客户端连接分配独立工作线程，处理 AS_REQ → AS_REP 完毕后销毁 |
| TGS | Thread-per-Connection | 同上 |
| V | Thread-per-Connection | 每次转账请求为独立线程；同一 Client 可在 **同一 C-V 认证会话（同一 Ticket_v / Session_ID）** 内连续发起多次转账，直至 Ticket_v 过期 |

主监听线程负责 accept 新连接，请求到达后分配工作线程，禁止主线程阻塞处理业务逻辑。

> **会话语义说明**：`Session_ID` 的生命周期与 `Ticket_v` 绑定，而不是与 TCP 连接绑定。客户端在 Ticket_v 未过期前复用同一 Ticket_v 发起多笔业务请求，仍视为同一认证会话；若重新向 TGS 申请新的 Ticket_v，则进入新的 `Session_ID`。

### 11.2 Session 状态隔离

以下状态必须以 `Session_ID` 为主键隔离存储，绝对不允许两个 Client 的会话状态相互干扰：

| 状态项 | 说明 |
| --- | --- |
| Client_ID | 会话所属客户端 |
| Kcv | 当前会话密钥 |
| Ticket_Expire | 票据到期时间 |
| Replay_Cache | 当前会话已使用的随机数/时间戳组合 |

Replay_Cache 必须 per-session 独立维护，禁止全局共享同一个 set 或 dict。

**补充说明**：`Txn_Idempotency_Index` 不属于 Session 状态，而属于 V 节点的**全局业务状态**。其键为 `Txn_ID`，值至少包含 `Client_ID`、`Sign_Base_Hex`、`Signature_Blob`、`Transfer_Result` 和首次处理时间。该索引必须持久化或在进程生命周期内保持全局可见，用于阻止跨连接、跨会话的重复记账。

**进一步补充**：`Account_Master` 与 `Txn_Journal` 同样属于 V 节点的**全局持久化状态**，不能放入 `session_store`。其中：

- `Account_Master` 保存账户余额和账户状态，是业务正确性的最终来源。
- `Txn_Journal` 保存预提交和提交记录，是崩溃恢复时判断事务是否真正完成的依据。
- 节点启动时必须先恢复 `Account_Master / Txn_Idempotency_Index / Txn_Journal` 的一致性，再开始监听外部请求。

### 11.3 长期密钥访问

AS 持有的 Kc 映射表（Node_ID → Kc）和 Ktgs，TGS 持有的 Ktgs 与 Kv，V 持有的 Kv，均属于**长期共享只读密钥**：

- 启动时从配置文件（或密钥文件）加载到内存只读结构。
- 多线程并发读取无需加锁。
- 禁止在多线程环境中将长期密钥存入可变容器后再并发修改。

### 11.4 客户端线程模型

Client 的 UI 主线程不执行网络 I/O 和密码学运算，所有网络请求和计算通过后台线程（或异步任务）执行，完成后通过回调通知 UI 主线程更新状态，保证界面不卡顿。

---

## 第十二章 部署规划

### 12.1 端口分配规划

| 节点 | 端口 | 监听地址 |
| --- | ---: | --- |
| AS | 8001 | 0.0.0.0（接受来自任意 C 的连接） |
| TGS | 8002 | 0.0.0.0 |
| V | 8003 | 0.0.0.0 |
| Client-A | 9001 | 本地（不需要监听，主动发起连接） |
| Client-B | 9002 | 本地 |
| Client-C | 9003 | 本地 |
| Client-D | 9004 | 本地 |

Client 端口号仅用于 nodes.conf 中的身份标识（Src_Node_ID 映射），Client 本身不需要开启监听端口。

### 12.2 密钥文件目录约定

各节点本地密钥文件建议按以下目录结构存放：

| 文件 | 存放节点 | 说明 |
| --- | --- | --- |
| `keys/kc_map.json` | AS | 各 Client 的 Kc，JSON 格式 `{"C001": "hex_key", ...}` |
| `keys/ktgs.key` | AS、TGS | Ktgs 二进制密钥文件 |
| `keys/kv.key` | TGS、V | Kv 二进制密钥文件 |
| `keys/skc.pem` | Client | 客户端 RSA 私钥，PEM 或自定义二进制格式 |
| `keys/pkroot.pem` | V | AS_ROOT RSA 公钥，用于证书验签 |
| `certs/` | V、AS | 客户端证书目录 |

密钥文件权限：仅允许运行进程的操作系统用户读取，其他用户无权限（Unix 模式 0600 或 Windows NTFS 权限）。

### 12.3 启动顺序建议

联调时推荐按以下顺序启动节点：

1. 启动 AS（所有 Client 登录依赖 AS）
2. 启动 TGS（Step 3/4 依赖 TGS）
3. 启动 V（Step 5/6 依赖 V）
4. 启动各 Client

停止时顺序相反：先停 Client，再停 V，再停 TGS，最后停 AS。

### 12.4 启动前自检清单

每个节点在开始监听端口前，必须执行启动自检；任一关键检查失败时，进程应打印明确错误并**拒绝进入监听态**。

| 自检项 | AS | TGS | V | Client | 失败处理 |
| --- | --- | --- | --- | --- | --- |
| `nodes.conf` 可读取且 `CONFIG_VERSION=1` | 是 | 是 | 是 | 是 | 立即退出 |
| 本节点 `Node_ID` 在配置中存在 | 是 | 是 | 是 | 是 | 立即退出 |
| `IP:Port` 格式与端口范围合法 | 是 | 是 | 是 | 是 | 立即退出 |
| `TICKET_LIFETIME > REPLAY_WINDOW > 0` | 是 | 是 | 是 | 是 | 立即退出 |
| 所需密钥文件存在且可读 | 是 | 是 | 是 | 是 | 立即退出 |
| 根证书/客户端证书目录可读 | 否 | 否 | 是 | 否 | 立即退出 |
| `AUDIT_LOG_PATH` / `SECURITY_LOG_PATH` 可创建父目录 | 否 | 否 | 是 | 是 | 立即退出 |
| 持久化状态恢复成功 | 否 | 否 | 是 | 否 | 立即退出 |

**启动失败原则**：

- 配置非法、密钥缺失、证书目录不可读、恢复失败，均属于**硬失败**，必须直接退出，不允许带病启动。
- 日志目录不可写同样视为硬失败，因为这会破坏审计与安全追踪能力。
- V 在完成 `Account_Master / Txn_Idempotency_Index / Txn_Journal` 恢复前，不得打开监听端口，避免恢复期间接收外部请求。
- Client 若本地私钥或目标节点映射缺失，不得允许用户点击“开始认证/转账”。

---

## 第十三章 测试用例设计

### 13.1 单元测试矩阵

| 模块 | 测试用例 | 预期结果 |
| --- | --- | --- |
| `des_cbc` | 加密后解密，明文一致 | plaintext == decrypt(encrypt(key, plaintext)) |
| `des_cbc` | 明文长度非 8 Byte 倍数 | 自动填充后可正确解密还原 |
| `des_cbc` | 篡改末尾填充字节后解密 | 触发填充非法错误 |
| `des_cbc` | 错误 key 解密 | 输出乱码，不等于原文 |
| `rsa_pkcs1` | 签名后用同一公钥验签 | 验签通过 |
| `rsa_pkcs1` | 签名后修改一字节再验签 | 验签失败 |
| `rsa_pkcs1` | 篡改 PKCS#1 v1.5 前缀后验签 | 验签失败 |
| `rsa_pkcs1` | 签名字节长度不等于模数字节长度 | 验签失败 |
| `hmac_util` | 计算后校验 | 校验通过 |
| `hmac_util` | 修改 Body 一字节后校验 | 校验失败 |
| `header_codec` | 编码后解码，字段值一致 | 所有字段值匹配 |
| `tlv_codec` | 多段 TLV 编码后解码 | 段数、Type、Length、Value 全部匹配 |
| `config_loader` | 缺少 `CONFIG_VERSION` 或版本未知 | 返回校验失败，不允许启动 |
| `config_loader` | `TICKET_LIFETIME <= REPLAY_WINDOW` | 返回校验失败，不允许启动 |
| `sign_utils` | 相同输入产生相同 Sign_Base | 两次调用结果相同 |
| `sign_utils` | 修改 Amount 格式（1000 vs 1000.00） | 两次结果不同 |
| `cert_parser` | 正常证书解析 | 所有字段正确提取 |
| `cert_parser` | 篡改证书某字段后验签 | 验签失败 |
| `cert_parser` | Client_Cert_ID 含路径穿越字符 | 立即拒绝，返回 CERT_INVALID |
| `replay_cache` | 同一 Nonce 第二次插入 | 返回命中（重放检测） |
| `idempotency_index` | 相同 Txn_ID + 相同签名重复提交 | 返回首次结果，不重复记账 |
| `idempotency_index` | 相同 Txn_ID + 不同业务内容 | 返回 DUPLICATE_TXN_CONFLICT |

### 13.2 集成测试用例

| 测试场景 | 操作步骤 | 预期结果 |
| --- | --- | --- |
| 正常完整六步流程 | 启动全部节点，C001 发起一次正常转账 | 六步全绿，V_REP 返回携带 `Txn_ID` 的转账成功结果 |
| Pre-Replay 攻击 | 截获完整 V_REQ 原包，延迟 1 秒原样重发 | V 直接静默丢弃，无 ERR_REP，并写安全日志 |
| Post-Replay 攻击 | 合法客户端使用新 Header 但复用旧 `TS_5 + Nonce_C5` 再次发送 | V 返回 ERR_REP(0x07 REPLAY_DETECTED) |
| 过期票据 | 将系统时间调快超过 TICKET_LIFETIME | V 返回 ERR_REP(0x06 TICKET_EXPIRED) |
| 错投服务票据 | 将发往 V1 的 Ticket_v 转发给 V2 | V2 返回 ERR_REP(0x0A SERVICE_MISMATCH) |
| 错误证书 | 将 C001.cert 中 RSA_PUB_N_B64 改为其他值 | V 返回 ERR_REP(0x08 CERT_INVALID) |
| 签名篡改 | 修改 Biz_Block 中 Amount 后不重新签名 | V 返回 ERR_REP(0x09 SIGNATURE_INVALID) |
| 网络重试重复提交 | C001 发送 V_REQ 后在收到 V_REP 前主动重发同一 Txn_ID、同一签名请求 | V 只记账一次，第二次直接返回第一次缓存的 Transfer_Result |
| 冲突流水号 | 使用相同 Txn_ID 但修改 Amount 或 Signature_Blob 后再次发送 | V 返回 ERR_REP(0x0D DUPLICATE_TXN_CONFLICT) |
| 四个 Client 并发 | 四台电脑同时发起登录和转账 | 各自独立成功，无会话状态干扰 |
| HMAC 篡改 | 修改报文 Body 一字节后发送 | 接收方返回 ERR_REP(0x04 HMAC_FAIL) |
| 内外网切换 | 修改 nodes.conf IP 段，重启全部节点 | 所有节点重新建立连接，正常运行 |
| 时钟偏差 | 将某台机器时间偏差设为 400 秒 | 收到 REPLAY_DETECTED 或 TICKET_EXPIRED 错误 |
| 配置版本错误 | 将 `CONFIG_VERSION` 改为未知值后启动任一节点 | 节点拒绝启动并输出配置版本错误 |

### 13.3 联调日志规范

每条收发报文必须输出一行标准格式日志，双方同时开日志便于比对定位问题：

```
[时间戳] [方向:SEND/RECV] [Message_Type] [Src→Dst] [Total_Length 字节] [Sequence_No]
```

示例：
```
[1713200001234] [SEND] [AS_REQ] [C001→AS] [96B] [seq=1]
[1713200001456] [RECV] [AS_REP] [AS→C001] [256B] [seq=1]
```

---

## 第十四章 实现优先级建议

### 14.1 实现阶段划分

**第一阶段：基础框架（优先级最高，全组必须先完成）**

1. 统一 `common/` 公共模块：`header_codec`、`tlv_codec`、`hmac_util`、`config_loader`。
2. 实现 Socket 收发框架（基于 Total_Length 的完整包读取）。
3. 实现 DES-CBC 加解密（`common/des_cbc`），确保 AS_REP/TGS_REP/V_REQ/V_REP 所需密文结构有统一基础实现。
4. 实现 Header 前置校验与分层错误处理：`BAD_MAGIC`、`BAD_VERSION`、Header 级 `BAD_LENGTH`、Pre-Replay-Cache 命中时允许静默丢弃，其余具备返回条件的错误走 `ERR_REP`。

**第二阶段：Kerberos 认证链**

5. 实现 AS 侧的 AS_REQ / AS_REP 流程（Step 1 & 2），验证 Header 编解码、HMAC 计算和 `Nonce_C1` 回填。
6. 实现 TGS 侧的 TGS_REQ / TGS_REP 流程（Step 3 & 4），包括 Ticket_tgs 解密、Kctgs 获取、Session_ID 分配。
7. 客户端驱动六步状态机（Step 1–4），UI 进度条联动。

**第三阶段：业务安全层**

8. 实现 RSA PKCS#1 v1.5 签名与验签（`common/rsa_pkcs1`）。
9. 实现 `sign_utils` 的 Sign_Base 构建函数，并固定金额、时间戳、Session_ID 的规范化格式。
10. 实现证书解析与验证（`common/cert_parser`），同时加入 `Client_Cert_ID` 基名校验，禁止路径穿越字符。
11. 实现 V 侧的完整 V_REQ 处理（Step 5 & 6），包括 Ticket_v 解密、证书验证、RSA 验签、审计落盘。
12. 实现 `Txn_Idempotency_Index`，将其接入 V 侧业务执行路径，确保同一 `Txn_ID` 的重试请求不会重复记账，冲突请求返回 `0x0D DUPLICATE_TXN_CONFLICT`。

**第四阶段：UI 与联调**

13. 接入 UI 三栏密码学可视化面板。
14. 多机联调：内网测试 → 外网切换测试。
15. 运行 13.2 集成测试用例，重点覆盖重放、重复提交、冲突流水号、错误证书、HMAC 篡改等场景。

### 14.2 联调优先检查点

多机联调时，以下是最常见的失败点，务必优先排查：

| 检查点 | 排查方法 |
| --- | --- |
| Sign_Base 格式不一致 | C 和 V 各自打印 Sign_Base 的 Hex，比对是否完全一致 |
| DES 密钥或 IV 传递错误 | 打印 Kcv 和 IV 的 Hex，双方对照 |
| 字节序错误 | 用 Wireshark 抓包，按 Header Offset 表逐字段核对 |
| 时钟不同步 | 各机运行时间同步命令，偏差控制在 ±60 秒内 |
| IP 硬编码残留 | 全代码搜索 IP 字符串，确保全部来自 `nodes.conf` |
| Session_ID 未从 Ticket_v 中读取 | V 端打印从 Ticket_v 解密得到的 Session_ID，与 Header.Session_ID 比对 |
| 幂等索引未生效 | 对同一 `Txn_ID` 连续发送两次完全相同的 V_REQ，确认只记账一次 |
| 证书路径校验缺失 | 人工构造含 `..` 或路径分隔符的 `Client_Cert_ID`，确认 V 端直接拒绝 |

---

*文档结束*

