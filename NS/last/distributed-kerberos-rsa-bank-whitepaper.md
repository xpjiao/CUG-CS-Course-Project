# 分布式 Kerberos+RSA 银行转账系统技术白皮书

## 1. 文档定位

本文档以资深网络安全首席架构师视角，为“分布式 Kerberos+RSA 银行转账系统”提供一套可直接落地、可指导编码、可支撑 40 页课程设计文档写作的底层技术规约。系统节点包括 Client（C）、认证服务器 AS、票据授权服务器 TGS、业务服务端 V（银行系统），各节点独立部署，经 Socket 通信完成身份认证、会话密钥协商、票据签发、转账处理与审计留痕。

本文默认采用如下安全原则：

- 控制面使用 Kerberos 票据体系完成分布式身份认证。
- 信任根使用银行内部根证书或课程设计中的 Root-CA/AS_ROOT 节点。
- RSA 仅用于证书、公钥分发、签名与不可否认性证明，不直接承载大块业务数据加密。RSA 签名采用 **PKCS#1 v1.5** 方案（`Hash → PKCS1填充 → 模幂`），全部自实现，不依赖任何外部库。
- **业务数据对称加密使用 DES-CBC（课设强制要求，全部自实现）**；AES 作为可选扩展，仅在有余力时作为算法切换演示项。
- 所有报文统一采用大端序（Network Byte Order）。
- 全组统一使用同一编程语言，代码通过 Gitee 仓库管理，结构体定义、枚举常量、编解码模块必须共用同一份 `common` 源文件，禁止各节点自行维护副本。

---

## 2. 总体架构与信任边界

### 2.1 节点职责与物理部署拓扑

本系统共 7 个角色进程，由 4 台电脑承载，具体共存关系如下：

| 电脑 | 运行进程 | 端口示例 |
| --- | --- | --- |
| Computer A | Client-A + **AS** | Client-A:9001，AS:8001 |
| Computer B | Client-B + **TGS** | Client-B:9002，TGS:8002 |
| Computer C | Client-C + **V** | Client-C:9003，V:8003 |
| Computer D | Client-D（仅客户端） | Client-D:9004 |

**同一台电脑上的 Client 与服务进程拥有相同 IP 但不同端口号，彼此之间依然通过 Socket 报文通信，不共享任何内存。** 这与跨机器部署在协议层面完全等价，满足 Kerberos 分布式通信要求。

各角色职责：

- **C（×4）**：发起登录、票据申请、转账指令签名、业务数据对称加密、UI 展示（含 Kerberos 六步报文状态面板）。
- **AS**：负责初始身份认证、发放 TGT、签发或同步客户端身份证书。
- **TGS**：负责为目标服务 V 签发 Service Ticket，并分发 C-V 会话密钥 Kcv。
- **V**：独立校验 Ticket、校验 Authenticator、解密业务密文、执行业务处理、验签客户签名、生成审计日志。

### 2.1.1 nodes.conf 全组共享配置文件

**所有节点必须使用统一的 `nodes.conf` 文件**，切换内外网时只改这一个文件，所有进程重启即生效。禁止各节点在代码里硬编码 IP。配置项建议至少包含如下映射：

| 节点 | 地址示例 |
| --- | --- |
| C001 | 192.168.1.101:9001 |
| C002 | 192.168.1.102:9002 |
| C003 | 192.168.1.103:9003 |
| C004 | 192.168.1.104:9004 |
| AS | 192.168.1.101:8001 |
| TGS | 192.168.1.102:8002 |
| V | 192.168.1.103:8003 |

内外网切换时将 IP 段整体替换即可，端口号不变。

### 2.2 核心密钥材料

- Kc：C 与 AS 预共享口令派生密钥，或登录阶段形成的用户主密钥。
- Ktgs：TGS 长期密钥，仅 AS 与 TGS 掌握，用于保护 TGT。
- Kv：V 的长期服务密钥，仅 TGS 与 V 掌握，用于保护 Service Ticket。
- Kcv：TGS 生成的 C-V 会话密钥，用于 C 与 V 的业务报文加密与 HMAC。
- SKc / PKc：客户端 RSA 私钥 / 公钥，用于转账指令签名与验签。
- SKroot / PKroot：银行根节点或 AS_ROOT 的 RSA 私钥 / 公钥，用于签发 .cert 文件。

### 2.3 独立验证原则

V 在分布式系统中不得依赖“请求 TGS 在线回查”才能判断票据是否有效，否则系统会被中央节点在线状态绑定，破坏服务自治能力。因此，V 必须依赖本地长期密钥 Kv、本地时钟、重放缓存、证书缓存、票据字段校验规则，独立完成 Ticket 有效性判断。这一点也是本方案的硬性架构约束。

---

## 3. Task 1: 协议报文首部规约

## 3.1 首部设计原则

- 首部固定长度，避免粘包拆包处理时出现动态头解析分歧。
- 首部必须包含协议版本、消息类型、加密套件、源目标节点、时间戳、负载长度、Reserved、完整性标签。
- 所有模块共享同一份 Header 结构体定义与常量枚举，禁止各模块自行猜测字段位置。
- Header 固定为 64 Byte，Body 长度统一由 `Total_Length - 64` 推导，禁止再维护独立 Body_Length 字段。

## 3.2 固定长度 Header 定义

### 3.2.1 Header 总长度

- Header_Length = 64 Byte = 512 Bit

### 3.2.2 Bit-level Table

> 相较初版，本表做了四项调整：① `Auth_Type`（1B）并入 `Flags`，Flags 扩为 2B，高 4 位编码认证模式；② 新增 Header 级明文 `Nonce`（8B），支持解密前重放过滤；③ `Ticket_Length` 迁入 Body TLV，原位置改为 `Total_Length`（4B），方便 Socket 一次性读包；④ 去掉冗余的 `Body_Length`（其值永远等于 Total_Length-64，无额外信息量），省出 4B 将 **Reserved 从 4B 扩展到 8B**，可承载两个独立 TLV 扩展单元。上述调整在 **64B 总长不变** 的约束内完成。

| 字段名 | 偏移地址 Offset(Byte) | 位范围 Bit Range | 长度(Byte) | 长度(Bit) | 说明 |
| --- | ---: | --- | ---: | ---: | --- |
| Magic | 0-1 | 0-15 | 2 | 16 | 固定魔数 0x4B 0x52（KR），用于快速识别非法协议包 |
| Version | 2 | 16-23 | 1 | 8 | 协议版本，初始值 0x01 |
| Header_Length | 3 | 24-31 | 1 | 8 | 固定值 64，兼容未来扩展头检测 |
| Message_Type | 4 | 32-39 | 1 | 8 | 报文类型枚举，AS_REQ / AS_REP / TGS_REQ / TGS_REP / V_REQ / V_REP 等 |
| Crypto_Suite | 5 | 40-47 | 1 | 8 | 加密套件编号，**0x01=RSA+DES-CBC+HMAC-SHA256（课设默认）**，0x11/0x12 为 AES 可选扩展 |
| Flags | 6-7 | 48-63 | 2 | 16 | 扩展标志字段：Bits[15:12] 编码认证模式（原 Auth_Type），Bits[11:0] 为功能标志位 |
| Sequence_No | 8-11 | 64-95 | 4 | 32 | 报文序号，单连接内单调递增，用于检测乱序与重放 |
| Session_ID | 12-15 | 96-127 | 4 | 32 | 会话标识，TGS 发放 Kcv 时同步生成 |
| Timestamp_ms | 16-23 | 128-191 | 8 | 64 | Unix 毫秒时间戳，与 Nonce 联合限定重放时间窗 |
| Nonce | 24-31 | 192-255 | 8 | 64 | **明文随机数**，V 端在解密任何 Body 之前即可执行第一道重放过滤 |
| Src_Node_ID | 32-33 | 256-271 | 2 | 16 | 源节点编号 uint16 映射（课程系统节点数在 65535 内可完整表示） |
| Dst_Node_ID | 34-35 | 272-287 | 2 | 16 | 目标节点编号 uint16 映射 |
| Total_Length | 36-39 | 288-319 | 4 | 32 | 整包总字节数（Header 64B + Body），Body 长度 = Total_Length - 64 |
| Reserved | 40-47 | 320-383 | 8 | 64 | **预留扩展区（8B）**，可承载两个 TLV 单元 [1B Type][1B Len][2B Val]×2，发送方全部置零 |
| Integrity_Tag | 48-63 | 384-511 | 16 | 128 | HMAC-SHA256 前 128 Bit，计算时此字段清零后覆盖整个 Header+Body |

### 3.2.3 字段编码规则

- Magic 用于快速过滤非法连接和错端口接入报文，解析入口第一步校验。
- Message_Type 定义为 1 Byte 枚举，禁止字符串比较；解析器以此路由到对应报文处理器。
- **Flags**：高 4 位（Bits[15:12]）编码认证模式，取代原独立 Auth_Type 字段；低 12 位为功能标志（加密/签名/压缩/回执等 bit mask）。详见 3.2.4 Flags 位定义表。
- Sequence_No 在单连接内单调递增，用于检测乱序、重复包和滑动窗口重放。
- Session_ID 由 TGS 生成，C 与 V 后续所有业务报文必须携带同一值。
- Timestamp_ms 限制可重放时间窗口，Nonce 保证单次报文唯一性，二者联合防重放。
- **Nonce（Header 级明文字段）**：V 端收到报文后最先读取 `Header.Timestamp_ms + Header.Nonce`，与本地 Pre-Replay-Cache 比对。若命中则直接丢弃，**无需消耗解密资源**，是应对低成本大规模重放洪泛的第一道防线；Authenticator 内部的 `Nonce_C3 / Nonce_C5` 是第二道防线（Post-decryption）。
- Total_Length 覆盖整个网络包（64B Header + Body），Socket 服务端实现：`read(fd, buf, total_length)` 即可一次收齐，无需两阶段 read。Body 长度直接由 `Total_Length - 64` 计算，**不再有独立 Body_Length 字段**（原字段为纯冗余，已移除，省出的 4B 并入 Reserved）。
- Src_Node_ID 与 Dst_Node_ID 压缩为 uint16，节省出的 4B 用于承载 Nonce 字段。
- **Reserved（8B，Byte 40-47）**：接替原 Body_Length 位置并扩展为 8B。可承载两个独立 TLV 扩展单元 `[1B Type][1B Len][2B Val]`，联调时如需新增字段直接写入 TLV，旧节点忽略未知 Type，新节点正常读取，无需修改任何 Header 结构。Integrity_Tag 位置（Byte 48-63）完全不受影响。
- Integrity_Tag 计算规则：将 Bytes 48-63 置零，对 `Header[0:63] ‖ Body` 执行 HMAC-SHA256，取前 128 Bit 写入此字段。公式：`HMAC = HMAC_SHA256(Key, Header_with_zeros ‖ Body)`。**各步骤 HMAC 密钥对照如下**（Kcv 在 TGS_REP 之后才存在，因此前四步必须明确使用各自可用的密钥）：

  | 报文类型 | HMAC 密钥 | 说明 |
  | --- | --- | --- |
  | AS_REQ | Kc（Hash派生或口令直接派生） | C 发给 AS，双方共享 Kc |
  | AS_REP | Kc | AS 回复 C，仍用 Kc 保护 |
  | TGS_REQ | Kctgs | C 用 Kctgs 保护请求完整性 |
  | TGS_REP | Kctgs | TGS 用 Kctgs 保护回复完整性 |
  | V_REQ | Kcv | C 与 V 的会话密钥 |
  | V_REP | Kcv | V 回给 C 的响应 |

  > 实现建议：`common/hmac_util.py` 中封装统一的 `compute_integrity_tag(key, header_bytes, body_bytes)` 函数，调用方只需传入对应密钥，防止各端选错密钥。

### 3.2.4 推荐枚举值

| Message_Type | 值 | 语义 |
| --- | ---: | --- |
| AS_REQ | 0x01 | 客户端请求 TGT |
| AS_REP | 0x02 | AS 返回 TGT 与 Kctgs |
| TGS_REQ | 0x03 | 客户端请求 Service Ticket |
| TGS_REP | 0x04 | TGS 返回 Ticket_v 与 Kcv |
| V_REQ | 0x05 | 客户端向银行业务服务发起转账请求 |
| V_REP | 0x06 | 银行业务服务返回结果，含相互认证 E_Kcv[TS_5+1] 与转账结果 |
| ERR_REP | 0x7F | 错误响应 |

| Crypto_Suite | 值 | 语义 |
| --- | ---: | --- |
| 0x01 | 1 | **RSA-1024/2048 + DES-CBC + HMAC-SHA256（课设默认套件，全部自实现）** |
| 0x11 | 17 | RSA-2048 + AES-256-CBC + HMAC-SHA256，可选扩展 |
| 0x12 | 18 | RSA-2048 + AES-128-CBC + HMAC-SHA256，可选扩展 |

**Flags 位定义表**

| 位区间 | 字段名 | 语义 |
| --- | --- | --- |
| Bits[15:12] | Auth_Mode | 0x1=Kerberos，0x2=Kerberos+RSA-Signature |
| Bit[11] | Need_ACK | 1=要求服务端发送确认回执 |
| Bit[10] | Has_Cert | 1=Body 中附带完整 .cert 文件，0=仅含 Cert_ID 索引 |
| Bit[9] | Replay_Strict | 1=严格模式，时间戳偏差超 ±60s 立即拒绝 |
| Bit[8] | Compress | 1=Body 已经过压缩 |
| Bits[7:0] | Reserved_bits | 保留，发送方必须置 0，接收方忽略未知位 |

## 3.3 Reserved 8 Byte 的前向兼容论证

Reserved 字段固定占用 **8 Byte**（Byte 40-47），不允许被删除，也不允许在首版实现中随意占用。8B 来自两部分叠加：去掉纯冗余字段 `Body_Length`（其值永远等于 Total_Length-64，无额外信息量）省出 4B，叠加原有 4B Reserved，合计 8B，Header 总长度仍然严格保持 **64B 不变**。

8B Reserved 可承载**两个独立 TLV 扩展单元**：`[1B Type][1B Len][2B Val]` × 2，覆盖课程联调中绝大多数的单次扩展场景。Reserved 的本质是"协议内合法缓冲层"：在不改变 Header_Length=64 的前提下承载新语义，避免任何一方因新增字段而被迫修改 Header 总长度。在分布式联调阶段，C、AS、TGS、V 由不同小组并行开发，一旦某方希望增加"交易优先级"或"风控等级"字段，直接修改 Header 结构会导致所有模块的字节偏移全部错位，进而引发 Socket 读包错误、结构体映射失效、HMAC 校验失败。通过 Reserved TLV 机制，未升级节点根据已知 Offset 正常解析，忽略未识别 Type；升级节点提取扩展值实现灰度能力。这就是典型的前向兼容机制：旧节点不崩溃，新节点不依赖全链路同版本升级。对于课程多人联调，这 8 Byte 是"协议冲突缓冲器"，显著降低接口变更引发的联调成本。

## 3.4 Header 解析实现要求

建议统一定义如下解析顺序。**注意：不能把所有 Message_Type 都写成“先验 HMAC 再解 Ticket”的单一路径，否则在 TGS_REQ / V_REQ 上会出现密钥获取死锁。**

1. 读取固定 64 Byte Header。依 `Total_Length` 一次性读取整包，Body 长度 = `Total_Length - 64`（直接计算，不再有 Body_Length 字段）。
2. 校验 Magic、Version、Header_Length，拒绝非法版本或异常长度包。
3. **预解密重放过滤**：读取 `Header.Timestamp_ms` 与 `Header.Nonce`，查询本地 Pre-Replay-Cache。命中则立即丢弃，不进入任何解密流程，有效应对重放洪泛攻击。
4. 按 `Message_Type` 进入对应解析分支，先依据 Body 首个 TLV 获取各段边界（详见 3.5），再决定 HMAC 与 Ticket 的处理先后顺序。
5. 对 **AS_REQ / AS_REP / V_REP**：接收方在进入该分支时已知 HMAC 密钥（分别为 Kc / Kc / Kcv），可直接先验 `Integrity_Tag`，再解密 Body。
6. 对 **TGS_REQ**：TGS 必须先解析并解密 `Ticket_tgs` 得到 `Kctgs`，再用 `Kctgs` 验 `Integrity_Tag`，之后解密 `Authenticator_c`。
7. 对 **V_REQ**：V 必须先解析并解密 `Ticket_v` 得到 `Kcv`，再用 `Kcv` 验 `Integrity_Tag`，之后解密 `Authenticator_c` 与 `Encrypted_Biz_Block`。
8. 只有 `Integrity_Tag` 校验通过后，后续业务字段才视为可信；若 Ticket 解密失败或 HMAC 失败，立即返回 `ERR_REP` 并写审计日志。

## 3.5 Body 切片建议

所有报文的 Body 都建议采用 TLV 顺序切片，至少保证“第一段长度可被确定，后续段按 Length 递推解析”。为避免联调时出现“我以为第二段是 Ticket、你以为第二段是认证器”的争议，**每一种 Message_Type 都应固定段顺序、固定 Type 编号、固定长度来源**。

### 3.5.1 TLV 通用规则

| 项目 | 统一要求 |
| --- | --- |
| TLV 头部 | 每个 TLV 对象统一使用 Type + Length + Value 三段式 |
| Type 长度 | 1 Byte |
| Length 长度 | 4 Byte，大端序，表示 Value 的字节数 |
| Value | 按对应报文语义填充，允许是明文字段、密文块或证书标识 |
| 顺序规则 | 同一 Message_Type 下 TLV 顺序固定，不允许发送方重排 |
| 解析规则 | 接收方必须按顺序读取，Length 驱动跳转，不允许依赖字符串分隔 |
| 异常处理 | Type 不符合当前 Message_Type 预期、Length 越界、剩余字节不足时，立即返回 ERR_REP |

建议保留如下通用 Type 号段，便于全组统一：

| Type | 含义 |
| --- | --- |
| 0x01 | 标识类字段（如 ID_C、ID_tgs、ID_V） |
| 0x02 | 时间戳或生命周期字段 |
| 0x03 | Nonce 类字段 |
| 0x10 | Ticket_tgs |
| 0x11 | Ticket_v |
| 0x12 | Authenticator |
| 0x13 | 加密业务块 |
| 0x14 | 业务结果块 |
| 0x20 | 证书标识或证书文件名 |

### 3.5.2 AS_REQ Body 结构

| 顺序 | TLV 名称 | Type | Length 来源 | 内容 |
| --- | --- | --- | --- | --- |
| 1 | Client_ID | 0x01 | 固定或显式声明 | 客户端身份标识 |
| 2 | TGS_ID | 0x01 | 固定或显式声明 | 目标 TGS 标识 |
| 3 | Timestamp | 0x02 | 固定 8 Byte | `TS_1` |
| 4 | Nonce | 0x03 | 固定 8 Byte | `Nonce_C1` |

该报文结构简单，适合作为第一阶段封包拆组的首个联调对象。

### 3.5.3 AS_REP Body 结构

| 顺序 | TLV 名称 | Type | Length 来源 | 内容 |
| --- | --- | --- | --- | --- |
| 1 | Encrypted_AS_Block | 0x10 | 显式声明 | 使用 Kc 保护的 AS 回复块，内部包含 Kctgs、TGS_ID、TS_2、Lifetime_2、Ticket_tgs |

AS_REP 的外层建议只保留一个密文块 TLV，避免客户端在外层再次拆分多个字段，降低实现复杂度。

### 3.5.4 TGS_REQ Body 结构

| 顺序 | TLV 名称 | Type | Length 来源 | 内容 |
| --- | --- | --- | --- | --- |
| 1 | Service_ID | 0x01 | 固定或显式声明 | 目标服务 V 的标识 |
| 2 | Ticket_tgs | 0x10 | 显式声明 | 从 AS_REP 取出的 TGT |
| 3 | Authenticator_ctgs | 0x12 | 显式声明 | 使用 Kctgs 保护的认证器 |

该结构要求 TGS 先拿到第二段 Ticket_tgs，解出 Kctgs 后，才能继续验证第三段认证器与整包完整性。

### 3.5.5 TGS_REP Body 结构

| 顺序 | TLV 名称 | Type | Length 来源 | 内容 |
| --- | --- | --- | --- | --- |
| 1 | Encrypted_TGS_Block | 0x10 | 显式声明 | 使用 Kctgs 保护的回复块，内部包含 Kcv、Session_ID、ID_V、TS_4、Ticket_v |

TGS_REP 建议与 AS_REP 保持同一设计原则，即外层一个回复块 TLV，减少客户端拆包歧义。

### 3.5.6 V_REQ Body 结构

| 顺序 | TLV 名称 | Type | Length 来源 | 内容 |
| --- | --- | --- | --- | --- |
| 1 | Ticket_v | 0x11 | 显式声明 | 由 TGS 签发、经 Kv 保护的服务票据 |
| 2 | Authenticator | 0x12 | 显式声明 | 由 Kcv 保护的认证器 |
| 3 | Encrypted_Biz_Block | 0x13 | 显式声明 | 由 Kcv 保护的转账业务块 |
| 4 | Client_Cert_ID | 0x20 | 固定或显式声明 | 证书标识或证书文件名 |

V_REQ 是老师最关注的“封包拆组”重点对象。建议抓包时优先展示其四段切片结果，并打印每一段的 Type、Length、起始偏移和结束偏移。

### 3.5.7 V_REP Body 结构

| 顺序 | TLV 名称 | Type | Length 来源 | 内容 |
| --- | --- | --- | --- | --- |
| 1 | Encrypted_V_Result | 0x14 | 显式声明 | 使用 Kcv 保护的服务回复块，内部包含 `TS_5 + 1` 与 `Transfer_Result` |

**这里必须明确：Transfer_Result 与相互认证结果一并放入同一个 Kcv 保护块中，不允许把业务结果明文拼接在后面。** 否则会违反“全过程对称加密”的总体要求，并在联调时出现两种不兼容实现。

---

## 4. Task 2: 银行转账业务逻辑与不可否认性深度设计

## 4.1 认证阶段完整链路

### 4.1.1 C -> AS（Step 1 & 2）

**Step 1 — C → AS（AS_REQ）：**

报文内容：`ID_C || ID_tgs || TS_1 || Nonce_C1`

- `ID_C`：客户端身份标识。
- `ID_tgs`：**必须携带**，告知 AS 本次需要一张去 TGS 的票，AS 据此生成对应 TGT。
- `TS_1`：客户端时间戳，用于防重放。
- `Nonce_C1`：客户端随机数，防止重放 AS_REP。

**Step 2 — AS → C（AS_REP）：**

AS_REP 的外层建议设计为“一个经 Kc 保护的回复密文块”，其内部字段顺序固定为：Kctgs、ID_tgs、TS_2、Lifetime_2、Ticket_tgs。

其中 Ticket_tgs 的内部字段顺序固定为：Kctgs、ID_C、AD_C、ID_tgs、TS_2、Lifetime_2；该部分由 Ktgs 保护，因此客户端只能转发，不能解密。

- 整个 AS_REP 外层用 **Kc 加密**，C 用自己的 Kc 解密后同时获得 Kctgs 和 TGT（Ticket_tgs）。
- TGT 内嵌在外层密文中，不单独传输；C 取出 TGT 直接转发给 TGS，无法解密其内容。
- C 解密得到 Kctgs 后，后续所有与 TGS 的通信（Authenticator）及 TGS_REQ 的 HMAC 均用 Kctgs 保护。
- TGT 的典型内容：Kctgs、ID_C（Client_ID）、AD_C（Client_Addr）、ID_tgs、TS_2、Lifetime_2。

### 4.1.2 C -> TGS（Step 3 & 4）

**Step 3 — C → TGS（TGS_REQ）：**

报文内容：`ID_V || Ticket_tgs || Authenticator_c`

- `ID_V`：目标服务 V 的标识，TGS 据此生成对应 Ticket_V。
- `Ticket_tgs`：从 AS_REP 中取出，直接转发，C 不能解密。
- `Authenticator_c = E_Kctgs[ ID_C || AD_C || TS_3 || Nonce_C3 ]`：C 用 Kctgs 加密，证明 C 持有 Kctgs，防止票据被他人盗用转发；其中 `Nonce_C3` 用于 TGS 端重放检测。

TGS 收到后：解密 Ticket_tgs 得到 Kctgs；用 Kctgs 解密 Authenticator，校验 ID_C 一致性、时间戳有效性、重放 Cache。

**Step 4 — TGS → C（TGS_REP）：**

TGS_REP 的外层建议设计为“一个经 Kctgs 保护的回复密文块”，其内部字段顺序固定为：Kcv、Session_ID、ID_V、TS_4、Ticket_v。

其中 Ticket_v 的内部字段顺序固定为：Kcv、Session_ID、ID_C、AD_C、ID_V、TS_4、Lifetime_4；该部分由 Kv 保护，因此客户端只能转发，不能解密。

- 整个 TGS_REP 外层用 **Kctgs 加密**，C 解密后同时获得 Kcv、`Session_ID` 和 Ticket_V。
- Ticket_V 内嵌在外层密文中；C 取出 Ticket_V 转发给 V，无法解密其内容。
- 至此，C 与 V 拥有共享会话密钥 Kcv，但只有 V 能用 Kv 解出 Ticket_V。`Session_ID` 由 TGS 在此步生成，并**同时写入 TGS_REP 外层密文和 Ticket_V**，这样 C 与 V 才能在后续 Header、Sign_Base、Replay_Cache 中使用同一个会话标识。

### 4.1.3 C -> V（Step 5 & 6）

**Step 5 — C → V（V_REQ）：**

V_REQ 的 Body 固定由四段组成：Ticket_v、Authenticator_c、Encrypted_Biz_Block、Client_Cert_ID。

其中：

- Ticket_v 由 TGS 签发，内部字段顺序固定为 Kcv、Session_ID、ID_C、AD_C、ID_V、TS_4、Lifetime_4。
- Authenticator_c 由 Kcv 保护，内部字段顺序固定为 ID_C、AD_C、TS_5、Nonce_C5。
- Encrypted_Biz_Block 由 Kcv 保护，内部承载 TransferPlain、签名值、证书标识、签名算法标识等业务材料。

- C 用 Kcv 加密 Authenticator，证明 C 持有 Kcv（即 C 是合法的 TGT 持有者）。
- C 用 Kcv 加密业务块，保证转账内容保密性与完整性。
- TS_5 = 当前时间戳，`Nonce_C5` 为客户端业务认证随机数；二者共同用于 V 端时效校验与重放 Cache。

**Step 6 — V → C（V_REP）：相互认证 + 业务结果**

V_REP 的 Body 建议固定为一个“经 Kcv 保护的服务结果块”，内部字段顺序固定为：`TS_5 + 1`、Transfer_Result。

- **`E_Kcv[TS_5 + 1]`（相互认证，必须实现）**：V 将 C 发来的 TS_5 加 1 后，用 Kcv 加密返回给 C。C 收到后解密，若值等于 `TS_5 + 1`，则证明 V 能解密 Ticket_V（即 V 持有 Kv），从而完成**双向身份认证**。这是 Kerberos 区别于单向认证的核心特性，UI 六步面板 Step 6 "等待中→已收到" 对应此包。
- `Transfer_Result`：转账结果（成功/失败、流水号、记账时间戳等），与相互认证值一起放入同一个 Kcv 保护块中，避免明文业务结果泄露。

> V 端处理顺序：① 用 Kv 解密 Ticket_V → ② 用 Kcv 解密 Authenticator_c → ③ 校验时效与重放 Cache → ④ 用 Kcv 解密 Biz_Block → ⑤ 验 RSA 签名 → ⑥ 执行记账 → ⑦ 返回 `E_Kcv[TS_5+1]` + 业务结果。

## 4.2 转账业务完整加密链

### 4.2.1 明文业务指令定义

转账明文必须使用“确定性编码”，禁止直接对 UI 展示文本签名。建议定义规范化业务对象 TransferPlain：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| Txn_ID | String(32) | 全局交易流水号 |
| Client_ID | String(16) | 发起人节点或用户编号 |
| From_Account | String(32) | 转出账户 |
| To_Account | String(32) | 转入账户 |
| Amount | Decimal(18,2) | 转账金额 |
| Currency | String(3) | 货币代码，如 CNY |
| Purpose | String(64) | 转账备注 |
| Timestamp_ms | UInt64 | 客户端发起时间 |
| Nonce_Biz | UInt64 | 业务随机数 |
| UI_Operator_ID | String(16) | 操作员编号，可用于审计 |

规范化序列化建议：

- 采用 UTF-8。
- 采用固定字段顺序。
- 不允许字段名大小写漂移。
- 金额统一保留两位小数。
- 时间戳统一使用 Unix 毫秒。

### 4.2.2 RSA 签名精确定义

不可否认性不应建立在“我加密过这个消息”之上，而必须建立在“只有我掌握的私钥对确定性消息字节串做过签名”之上。因此签名对象不是整个网络报文的原始字节流，而是一个稳定、可重算、可审计的**规范化字节串输入** Sign_Base。

建议定义：Sign_Base 是按固定顺序拼接后再转为 UTF-8 的规范化字节串，其字段顺序依次为 Version、Message_Type、Session_ID、Client_ID、Service_ID、Txn_ID、From_Account、To_Account、Amount、Currency、Timestamp_ms、Nonce_Biz。

其中：

- Version 与 Message_Type 绑定协议语义，防止签名跨报文类型复用。
- Session_ID 绑定本次 Kcv 会话，防止历史业务签名被跨会话嫁接。
- Service_ID 绑定目标银行节点 V，防止同一签名被转用于其他服务。
- Timestamp_ms 与 Nonce_Biz 联合防重放。

**Sign_Base 序列化规范（联调关键，必须严格遵守）：**

Sign_Base 因字段顺序、编码格式任何一处不一致就会导致 C 端签名与 V 端重算摘要不匹配，是分布式联调中最常见的静默故障。为此，全组必须使用同一规范：

| 规则 | 规定 |
| --- | --- |
| 字符编码 | 全部字段转 UTF-8 字节 |
| 字段分隔符 | 管道符 `\|`（0x7C），每个字段之间加一个 `\|` |
| 字段顺序 | 严格按 Sign_Base 定义顺序：Version\|Message_Type\|Session_ID\|Client_ID\|Service_ID\|Txn_ID\|From_Account\|To_Account\|Amount\|Currency\|Timestamp_ms\|Nonce_Biz |
| 数值字段 | Version、Message_Type 取十进制字符串；Session_ID、Nonce_Biz 取十进制字符串 |
| Amount 字段 | 必须保留两位小数，如 `1000.00`，禁止 `1000` 或 `1000.0` |
| Timestamp_ms | Unix 毫秒时间戳，十进制字符串，如 `1713200000000` |
| 大小写 | 所有字段值保持原始大小写，禁止 normalize |
| 末尾 | 无末尾分隔符，无换行符 |

全组在 `common/sign_utils.py`（或对应语言实现）中统一封装 `build_sign_base(fields)` 函数，禁止各端自行拼接。签名前必须先得到 `Sign_Base` 原始字节串，再执行一次 SHA-256，**不得对已经是摘要值的对象再次做 SHA-256**。

为避免联调时金额格式、时间戳格式、分隔符编码不一致，建议在设计文档和实现文档中同时固定一个示例样式：版本号与报文类型使用十进制字符串；金额字段统一为两位小数；时间戳统一为十进制毫秒值；所有字段之间只允许使用单个竖线字符作为分隔符；首尾不得补空格或换行。

RSA 签名算法要求：

- **采用 PKCS#1 v1.5 签名方案**，自实现步骤为：① 对 `Sign_Base` 原始字节串做一次 SHA-256 得到摘要 H；② 按 PKCS#1 v1.5 格式组装 EM = `0x00 0x01 [PS] 0x00 [DigestInfo(H)]`；③ 用私钥模幂运算 `S = EM^d mod n` 得到签名值。
- 不采用 PSS 方案，原因是 PSS 需要额外自实现 MGF1 掩码生成函数和盐值处理，PKCS#1 v1.5 自实现难度更低、步骤更透明，适合课设答辩逐步解释。
- 私钥长度建议 1024 Bit（课设可接受）或 2048 Bit（更严谨）。
- 输出 Signature_Blob 使用 Base64 或二进制字节数组传输。

### 4.2.3 业务密文构造

签名完成后，C 构造业务块。业务块建议至少包含以下五类信息：

| 字段 | 说明 |
| --- | --- |
| TransferPlain | 规范化后的原始业务字段 |
| Sign_Base_Hex | Sign_Base 字节串的十六进制表示，便于调试和答辩展示 |
| Signature_Blob | RSA 签名值 |
| Client_Cert_ID | 客户端证书标识 |
| Sign_Alg | 固定标识为 RSA-PKCS1v15-SHA256 |

然后使用 Kcv 对整个业务块进行对称加密：

- **使用 DES-CBC 加密（课设强制要求，自实现）**，IV 随机生成，随密文一同传输。
- DES 密钥 Kcv 长度为 8 Byte（64 Bit，56 Bit 有效），由 TGS 生成后通过 Ticket 分发给 V，通过 Kctgs 加密分发给 C。
- 传输层完整性统一由 Header 中的 `Integrity_Tag` 提供，不再额外定义第二套“业务密文专用 HMAC 字段”，避免实现出两套互不兼容的 HMAC。UI 中展示的 HMAC 截断值即当前报文 `Integrity_Tag` 的十六进制表示。
- AES 加密作为可选扩展，Crypto_Suite=0x11 时启用，不作为默认实现路径。

最终 C -> V 的业务请求由四层组成：

1. Header
2. Ticket_V
3. Authenticator = Enc_Kcv(Client_ID, Client_Addr, Timestamp_C5, Nonce_C5)
4. Encrypted_Biz_Block = Enc_Kcv(Biz_Block)

## 4.3 V 端如何独立验证 Ticket 的有效性

这是全系统最关键的分布式设计点之一，必须单独写清楚。

V 不需要在线询问 AS 或 TGS，就能独立验证 Ticket_V，过程如下：

1. V 从本地安全存储中读取自己的长期密钥 Kv。
2. V 用 Kv 解密 Ticket_V，得到 Ticket 明文：Kcv、Session_ID、Client_ID、Client_Addr、Issue_Time、Expire_Time、Service_ID、Ticket_Flags。
3. V 校验 Service_ID 是否等于本节点编号 V001，防止票据被错投或跨服务复用。
4. V 校验当前时间是否落在 Issue_Time 与 Expire_Time 区间内，并设置允许时钟偏差，例如 ±300 秒。
5. V 使用 Ticket 中的 Kcv 解密 Authenticator，读取 Client_ID、Timestamp_C5、Nonce_C5、Client_Addr。
6. V 校验 Ticket 中的 Client_ID 是否与 Authenticator 中的 Client_ID 一致，校验 Client_Addr 是否匹配。
7. V 查询本地 Replay_Cache，若相同 Client_ID + Session_ID + Timestamp_C5 + Nonce_C5 已出现，则判定为重放攻击。
8. V 校验 Header.Session_ID 与 Ticket.Session_ID 一致，避免报文头和票据主体被拼接篡改。
9. 以上全部通过后，V 才接受该 Ticket_V 为有效票据，并进入业务密文解密与签名验签阶段。

这套机制的本质是：TGS 通过 Kv 为 V 预先封装了可信断言，V 使用自己独占的长期密钥就能离线验证断言真实性。因此 V 具备“自治验票能力”，这是 Kerberos 能在分布式多服务环境中高效工作的根本原因。

## 4.4 V 端验签链路与 .cert 文件调用方式

### 4.4.1 本地 .cert 文件组织方式

建议在 V 节点维护本地证书目录：

- certs/C001.cert
- certs/C002.cert
- certs/AS_ROOT.cert

文件命名规则：

- 默认以 Node_ID.cert 命名。
- V 根据 Biz_Block 中的 Client_Cert_ID 或 Client_ID 定位证书文件。

### 4.4.2 自定义 .cert 文件结构

本项目不采用 X.509，而采用易于课程代码解析的“定序文本证书”格式。证书文件建议为 UTF-8 文本，整体遵循“逐行 Key=Value，最后追加签发者签名”的规则。字段顺序必须固定，推荐顺序如下：CERT_VERSION、SERIAL_NO、NODE_ID、ROLE、RSA_ALG、RSA_PUB_E、RSA_PUB_N_B64、ISSUER_ID、ISSUED_AT、NOT_BEFORE、NOT_AFTER、KEY_USAGE、STATUS、EXTENSION、ISSUER_SIG_ALG、ISSUER_SIGNATURE_B64。

之所以强调顺序固定，是因为本项目证书签名验证不是依赖 ASN.1 或 X.509 解析器，而是依赖“按确定顺序重组文本串后再验签”的机制。只要字段顺序被不同小组自由调整，即便语义相同，也会造成验签失败。

**ISSUER_SIGNATURE_B64 覆盖范围与序列化规范（联调关键）：**

签名覆盖从 `CERT_VERSION` 到 `STATUS` 共 13 个字段行（不含 `EXTENSION`、`ISSUER_SIG_ALG`、`ISSUER_SIGNATURE_B64` 本身），序列化方式如下：

1. 按文件中的字段顺序，取每行 `Key=Value` 原始字符串（含等号，不含行尾换行符）。
2. 所有字段用 `\n`（0x0A）连接，末尾不加换行符，得到待签名字节串 `TBS_bytes`。
3. 对 `TBS_bytes` 执行 SHA-256 得到摘要，再用 AS_ROOT 私钥以 PKCS#1 v1.5 方案签名，结果 Base64 编码写入 `ISSUER_SIGNATURE_B64`。

验证时：V 重新按同一顺序拼接前 13 个 Key=Value，执行 SHA-256，再用 AS_ROOT 公钥做 PKCS#1 v1.5 验签。全组必须共用同一份证书重组逻辑，禁止不同节点自行决定字段顺序或是否省略空值。

### 4.4.3 .cert 字段定义表

| 字段名 | 类型 | 是否必填 | 说明 |
| --- | --- | --- | --- |
| CERT_VERSION | UInt32 | 是 | 自定义证书版本 |
| SERIAL_NO | String | 是 | 证书序列号 |
| NODE_ID | String | 是 | 节点身份标识 |
| ROLE | Enum | 是 | CLIENT / AS / TGS / SERVER |
| RSA_ALG | String | 是 | RSA-2048 等 |
| RSA_PUB_E | UInt32 | 是 | RSA 公钥指数 |
| RSA_PUB_N_B64 | Base64 | 是 | RSA 模数 |
| ISSUER_ID | String | 是 | 签发者节点标识 |
| ISSUED_AT | ISO8601 | 是 | 签发时间 |
| NOT_BEFORE | ISO8601 | 是 | 生效时间 |
| NOT_AFTER | ISO8601 | 是 | 失效时间 |
| KEY_USAGE | CSV | 是 | 用途约束，例如 SIGN,AUTH |
| STATUS | Enum | 是 | ACTIVE / REVOKED / SUSPENDED |
| EXTENSION | String | 否 | 预留扩展文本 |
| ISSUER_SIG_ALG | String | 是 | 签发者签名算法 |
| ISSUER_SIGNATURE_B64 | Base64 | 是 | 对证书主体字段的签名 |

### 4.4.4 V 端验签流程

V 接收转账请求后，验签顺序必须如下：

1. 从 Biz_Block 中读取 Client_Cert_ID。
2. 从本地 certs 目录加载对应 .cert 文件。
3. 解析 .cert 的 Key=Value 内容，组装证书主体串 Cert_TBS。
4. 使用本地缓存的 AS_ROOT 公钥验证 ISSUER_SIGNATURE_B64，确认该证书确由受信任签发者颁发。
5. 校验 NODE_ID 是否等于 Biz_Block.Client_ID。
6. 校验当前时间位于 NOT_BEFORE 与 NOT_AFTER 之间。
7. 校验 STATUS=ACTIVE，KEY_USAGE 包含 SIGN。
8. 从证书中恢复 RSA 公钥 PKc。
9. 重新按规范生成 Sign_Base，并对其做 SHA-256 得到摘要 H1。
10. 使用 PKc 对 Signature_Blob 做模幂运算 `EM = S^e mod n`，从 EM 中提取摘要 H2，比对 H1 == H2，即 PKCS#1 v1.5 验签。
11. 通过后才执行业务处理、记账、回执生成。

V 端验签过程的关键不在于代码写法，而在于顺序不能错。推荐的技术顺序是：先验证证书签发链，再验证证书状态与用途，再重算业务 Sign_Base 摘要，最后再用证书中的公钥验证签名值。若顺序颠倒，例如在证书状态未确认前先信任公钥，理论上会放大伪造证书带来的风险。

### 4.4.5 ERR_REP 错误码建议

为避免联调时只返回“失败”两个字，建议定义统一错误码表，所有节点共用：

| 错误码 | 名称 | 触发场景 |
| --- | --- | --- |
| 0x01 | BAD_MAGIC | Header 魔数不匹配 |
| 0x02 | BAD_VERSION | 协议版本不支持 |
| 0x03 | BAD_LENGTH | Total_Length 非法或 TLV 长度越界 |
| 0x04 | HMAC_FAIL | Integrity_Tag 校验失败 |
| 0x05 | TICKET_DECRYPT_FAIL | Ticket 无法解密 |
| 0x06 | TICKET_EXPIRED | Ticket 已过期或尚未生效 |
| 0x07 | REPLAY_DETECTED | 时间戳/Nonce 命中重放缓存 |
| 0x08 | CERT_INVALID | 证书签发链或状态无效 |
| 0x09 | SIGNATURE_INVALID | RSA 签名验证失败 |
| 0x0A | SERVICE_MISMATCH | Ticket 中 Service_ID 与当前服务不一致 |

ERR_REP 的 Body 建议至少包含错误码、节点本地时间、失败阶段、摘要说明四部分，便于联调时定位责任边界。

## 4.5 不可否认性的法理与技术闭环

银行转账场景中的“不可否认性”不是一句抽象口号，而是一条可以落到证据链上的技术断言：某个交易指令确由某个主体在某个时刻发出，且发出后其内容未被篡改。要满足这一点，至少需要三个条件同时成立。

第一，签名私钥必须由发起方独占控制。只要私钥仅保存在客户端安全区域、受口令或本地加密保护，那么签名动作就天然具有“主体唯一性”。第二，签名必须绑定到确定性的交易摘要，而不是绑定到易变的显示文本或传输噪声，这样服务端、审计端、复核端都能复算同一个 Sign_Base。第三，验签所需公钥必须经受信任签发者绑定到主体身份，也就是通过 .cert 证明“这把公钥属于 C001”。

从法理逻辑上，这与可靠电子签名的核心判断标准一致：签名制作数据具有专有性、签名过程可归属于特定主体、签名后数据变更可被发现、签名对象与签名人身份可建立稳定关联。课程设计中虽然不需要展开真实司法程序，但在文档中应明确写出：一笔转账一旦满足“受信证书 + 私钥签名 + 可复算摘要 + 审计日志固化”四个条件，发起方事后否认“这不是我发起的”将缺乏技术依据。这正是 RSA 私钥签名在银行业务里承担不可否认性职责的根本原因。

### 4.5.1 审计落盘字段建议

为了让“不可否认性”不只停留在论述层，而能落到答辩可展示的证据链，建议 V 端对每笔交易至少落盘以下字段：

| 字段 | 作用 |
| --- | --- |
| Txn_ID | 唯一标识一笔交易 |
| Header_Hex | 保留原始首部，便于抓包对照 |
| Session_ID | 绑定本次 C-V 会话 |
| Client_ID | 绑定交易主体 |
| Sign_Base_Hex | 保留待签名原文串的规范化表达 |
| Sign_Digest_Hex | 保留 SHA-256 摘要值 |
| Signature_Blob | 保留签名原值 |
| Client_Cert_ID | 绑定所用证书 |
| Cert_Serial_No | 绑定证书序列号 |
| Verify_Result | 记录验签通过或失败 |
| Server_Receive_Time | 记录服务端接收时间 |
| Business_Result | 记录记账结果 |

这些字段共同构成完整证据链。没有 Header 原始值、摘要值、签名值和证书标识，就很难在答辩中证明“业务内容未篡改且确由该主体发起”。

## 4.6 业务 UI 实时展示设计

UI 整体划分为**三个主区域 + 两个辅助组件**，并支持**普通模式 / 调试模式**切换。

### 4.6.1 区域一：Kerberos 六步进度条（硬性要求）

位于主窗口顶部，显示一行 6 个节点状态格，从左到右依次对应六步报文。界面布局要求是“步骤名称 + 箭头方向 + 状态颜色”三要素同时存在，使答辩时无需切换日志也能直观看到当前认证推进到哪一步。

| 步骤 | 报文 | 方向 | 变绿触发条件 |
| --- | --- | --- | --- |
| Step 1 | AS_REQ | C → AS | C 调用 send() 成功 |
| Step 2 | AS_REP | AS → C | C 解密得到 Kctgs 成功 |
| Step 3 | TGS_REQ | C → TGS | C 调用 send() 成功 |
| Step 4 | TGS_REP | TGS → C | C 解密得到 Kcv 成功 |
| Step 5 | V_REQ | C → V | C 调用 send() 成功 |
| Step 6 | V_REP | V → C | C 验证 `E_Kcv[TS+1]` 通过（相互认证完成） |

颜色规范：**灰色=未开始，黄色=进行中，绿色=成功，红色=失败**。点击任意已完成步骤的格子，下方展开该报文的 Header 字段解析详情（字段名 + 值 + 字节偏移）。

### 4.6.2 区域二：转账操作主界面（中部）

标准表单，包含：收款账户、转账金额（保留两位小数）、货币（默认 CNY）、转账备注（可选）、操作员 ID（自动填入登录账号）。

"**确认转账**"按钮触发完整流水线：Sign_Base 生成 → RSA 签名 → DES-CBC 加密 → 发送 V_REQ，每步完成后实时刷新区域三的三栏内容。

### 4.6.3 区域三：密码学可视化三栏面板（硬性要求）

位于主窗口底部，从左到右对应“明文 → 签名 → 加密”流水线。三栏布局要求如下：左栏展示原始业务字段，中栏展示签名相关信息，右栏展示密文相关信息；三栏必须在同一屏内可见，不能切页分散展示，否则答辩时难以形成清晰的密码学过程演示链。

| 面板 | 普通模式展示内容 | 刷新时机 |
| --- | --- | --- |
| 明文指令面板 | TransferPlain 全部字段：Txn_ID、账号、金额、时间戳 | 用户点击"确认转账"时 |
| 签名摘要面板 | SHA-256(Sign_Base) Hex、Signature Base64 截断、CertID、算法名 | RSA 签名完成后 |
| 密文面板 | DES-CBC 密文 Hex、IV Hex、HMAC 截断值、套件名 | DES 加密完成后 |

底部附**数据格式切换按钮**：UTF-8 文本 / Hex / Base64，答辩时按需切换展示视角。

### 4.6.4 辅助组件一：服务端校验结果面板

Step 6 V_REP 到达后，在转账操作区域内嵌展示校验摘要：

| 校验项 | 结果 |
| --- | --- |
| Ticket_V 有效性 | ✅ / ❌ |
| Authenticator 时效 | ✅ / ❌ |
| RSA 签名验证 | ✅ / ❌ |
| 相互认证 E_Kcv[TS+1] | ✅ / ❌ |
| 记账状态 | 成功 / 失败原因 |

全部通过时显示绿色"**转账成功**"横幅；任一失败时显示红色错误码与失败原因。

### 4.6.5 辅助组件二：安全事件告警条

进度条上方保留一条告警横幅，正常时隐藏，以下任意条件触发时显示红色告警文字：

- Nonce 重复（重放攻击检测命中）
- Header.Timestamp_ms 超出 ±300 秒时间窗
- Integrity_Tag（HMAC）校验失败
- 证书状态非 ACTIVE 或已过期

告警条**不弹窗、不打断操作**，日志同步写入本地 `security_events.log`，格式：`[时间戳][事件类型][节点ID][详情]`。

### 4.6.6 普通模式 vs 调试模式（信息分级展示）

**出于安全设计原则，UI 采用两级信息展示**：

| 内容 | 普通模式 | 调试模式 |
| --- | --- | --- |
| 明文业务字段、摘要、签名值、密文 | ✅ 显示 | ✅ 显示 |
| Sign_Base 完整拼接串 | ❌ 隐藏 | ✅ 显示 |
| Header 完整 64B Hex | ❌ 隐藏 | ✅ 显示 |
| **会话密钥 Kcv** | ❌ 隐藏 | ✅ 显示（红色标注"⚠️ 仅用于课设调试"） |
| **RSA 私钥 SKc** | ❌ 永不显示 | ❌ 永不显示 |
| **长期密钥 Kc / Ktgs / Kv** | ❌ 永不显示 | ❌ 永不显示 |

**设计原则**：私钥和长期共享密钥**永不在 UI 暴露**——私钥一旦显示，RSA 签名的主体唯一性前提崩塌，不可否认性论证即告失效。会话密钥 Kcv 仅在调试模式下展示，并附加告警标注。答辩时主动说明此设计体现了"最小权限原则"。

调试模式通过 `nodes.conf` 中 `DEBUG_MODE=1` 开启，不提供 UI 内切换按钮，避免演示过程中误触。

### 4.6.7 技术实现建议

- 推荐使用 **tkinter**（Python 内置）或 **PyQt5**，无需额外安装依赖。
- 三栏布局采用横向分栏容器，确保明文、签名、密文三部分同时可见。
- 六步进度条采用可变色状态组件，要求支持未开始、进行中、成功、失败四种视觉状态。
- 密码学计算与网络 I/O 必须放到后台执行单元中，完成后再通知 UI 主线程刷新，**禁止在 UI 主线程阻塞等待网络 I/O**。

---

## 5. 实现级数据结构建议

## 5.1 Header 结构体建议

Header 的实现级数据结构应严格对应以下字段表：

| 字段 | 字节范围 | 类型语义 | 实现约束 |
| --- | --- | --- | --- |
| magic | 0-1 | 协议魔数 | 固定为 0x4B52 |
| version | 2 | 协议版本 | 首版固定 0x01 |
| header_length | 3 | 首部长度 | 固定 64 |
| message_type | 4 | 报文类型 | 使用统一枚举 |
| crypto_suite | 5 | 加密套件编号 | 首版默认 0x01 |
| flags | 6-7 | 认证模式与功能位 | 高 4 位为 Auth_Mode，低 12 位为功能位 |
| sequence_no | 8-11 | 报文序号 | 按连接单调递增 |
| session_id | 12-15 | 会话标识 | 由 TGS 分配 |
| timestamp_ms | 16-23 | 时间戳 | Unix 毫秒值 |
| nonce | 24-31 | 首部随机数 | 用于预解密重放过滤 |
| src_node_id | 32-33 | 源节点编号 | uint16 映射 |
| dst_node_id | 34-35 | 目标节点编号 | uint16 映射 |
| total_length | 36-39 | 整包长度 | Header + Body 总长度 |
| reserved | 40-47 | 扩展区 | 8 Byte，可承载两个 TLV 单元 |
| integrity_tag | 48-63 | 完整性标签 | HMAC-SHA256 前 128 Bit |

## 5.2 Ticket 明文建议

Ticket_v 解密后的明文字段建议固定如下：

| 顺序 | 字段 | 说明 |
| --- | --- | --- |
| 1 | Kcv | C 与 V 的会话密钥 |
| 2 | Session_ID | 本次会话标识 |
| 3 | Client_ID | 客户端身份 |
| 4 | Client_Addr | 客户端地址 |
| 5 | Service_ID | 目标服务标识 |
| 6 | Issue_Time | 签发时间 |
| 7 | Expire_Time | 失效时间 |
| 8 | Ticket_Flags | 票据功能位 |

## 5.3 Replay Cache 键建议

本系统设计两层重放防御，对应两套 Cache Key：

| 层级 | 键组成 | 用途 |
| --- | --- | --- |
| 第一层 Pre-Replay-Cache | Timestamp_ms + Nonce | 解密前过滤 Header 级重放 |
| 第二层 Post-Replay-Cache | Client_ID + Session_ID + Timestamp_C5 + Nonce_C5 | 解密后过滤 Authenticator 级重放 |

第一层命中即丢弃报文，不消耗解密资源；第二层在 Ticket 和 Authenticator 解密通过后执行，防止攻击者构造合法 Header 但重用历史 Authenticator。两层 Cache 的 TTL 均不小于 Ticket 有效期窗口。

## 5.4 AS / TGS / V 并发处理模型

本系统有 4 个 Client 可能同时登录，AS/TGS/V 必须支持并发处理，否则单线程阻塞会导致后续请求超时。并发设计遵循以下约束：

### 5.4.1 线程模型

| 服务节点 | 推荐模型 | 说明 |
| --- | --- | --- |
| AS | 每连接独立线程（Thread-per-Connection） | 每个客户端连接分配一个工作线程，处理 AS_REQ → AS_REP 生命周期后销毁 |
| TGS | 每连接独立线程 | 同上，处理 TGS_REQ → TGS_REP |
| V | 每连接独立线程 | 理论上同一 Client 可复用 Ticket 发起多次转账，V 端每次连接为独立线程 |

实现建议：主监听线程负责接受连接，请求到达后分配独立工作线程或线程池任务执行，避免单个慢请求阻塞其他客户端。

### 5.4.2 Session 状态隔离

**绝对不能让两个 Client 的 Session 状态相互干扰**。以下状态必须以 `session_id` 为主键隔离存储：

| 状态项 | 说明 |
| --- | --- |
| client_id | 会话所属客户端 |
| kcv | 当前会话密钥 |
| ticket_expire | 票据到期时间 |
| replay_cache | 当前会话已使用的随机数/时间戳组合 |
| seq_recv | 当前会话期望接收的下一个序号 |

Replay_Cache 和 Sequence_No 都必须 per-session 独立维护，禁止全局共享同一个 `set`。

### 5.4.3 长期密钥保护

AS 使用的 Kc 派生参数与 Ktgs，TGS 使用 Ktgs 与 Kv，V 使用 Kv，均属于长期共享只读密钥，**无需加锁**（只读无竞争）。  
禁止在多线程环境中将长期密钥存入可变容器后再并发修改，正确做法是启动时从配置文件加载到 `dict`，之后只读访问。

---

## 6. 40 页设计文档内容填充大纲（三级标题）

## 6.1 绪论与课题背景

### 核心技术论点

- 论证为什么银行转账场景必须同时满足认证、保密性、完整性、不可否认性。
- 对比单体认证与分布式 Kerberos 认证在多服务系统中的差异。
- 说明为什么"RSA 做签名，DES 做业务加密"的混合方案比 RSA 全程加密业务数据效率更高、更适合课设自实现。

### 图表建议清单

- 系统目标总览图。
- 安全属性映射图：认证、机密性、完整性、不可否认性。
- 课程设计范围边界图。

### 设计模式映射

- 门面模式：为上层 UI 提供统一安全服务入口。
- 配置模式：集中管理协议参数、端口、密钥路径。

## 6.2 需求分析与威胁模型

### 核心技术论点

- 从身份伪造、重放攻击、中间人攻击、报文篡改、票据盗用五类威胁切入。
- 明确 Nonce 与时间戳联合防御重放攻击的机制：Nonce 保证唯一性，时间戳限制可重放时间窗。
- 区分教学系统中的“可接受风险”和“必须实现的安全闭环”。

### 图表建议清单

- STRIDE 威胁分类表。
- 攻击面矩阵图。
- 重放攻击时序图。

### 设计模式映射

- 策略模式：不同威胁对应不同防护策略。
- 责任链模式：请求进入系统后的多阶段安全检查。

## 6.3 系统总体架构设计

### 核心技术论点

- 说明 C、AS、TGS、V 的职责分离与安全边界分离。
- 分析为什么 TGS 负责分发 Kcv，而不是让 C 与 V 直接协商。
- 说明 V 独立验票机制如何提升系统自治性与可扩展性。

### 图表建议清单

- 四节点部署拓扑图。
- 信任边界图。
- 控制流与数据流分离图。

### 设计模式映射

- 单例模式：各节点密钥管理器、配置管理器。
- 代理模式：客户端通过安全代理封装认证请求。

## 6.4 Kerberos 认证流程设计

### 核心技术论点

- 展开 AS_REQ/AS_REP、TGS_REQ/TGS_REP、V_REQ/V_REP 的完整流程。
- 解释 TGT 与 Service Ticket 的区别及各自保护密钥。
- 强调 Authenticator 在证明“当前在线请求者就是票据持有者”中的作用。

### 图表建议清单

- Kerberos 完整时序图。
- TGT 结构图。
- Ticket_V 与 Authenticator 对照图。

### 设计模式映射

- 状态模式：客户端认证状态机。
- 工厂模式：不同 Message_Type 的报文对象创建。

## 6.5 报文协议与编码规范

### 核心技术论点

- 逐字段解释固定 64 Byte Header 的设计原因。
- 强调 Total_Length 与 Header_Length 两个长度字段的边界保护作用，说明 Ticket_Length 迁入 Body TLV、Body 长度由 `Total_Length - 64` 推导的原因。
- 说明 Reserved 8 Byte TLV 机制如何支持前向兼容与灰度升级，以及 Header 级 Nonce 带来的解密前重放过滤能力。

### 图表建议清单

- Header Bit-level 表。
- Header Hex 抓包对照图。
- TLV Body 结构分解图。

### 设计模式映射

- 工厂模式：报文解析器工厂。
- 模板方法模式：统一的 encode/decode 骨架。

## 6.6 密钥体系与证书机制

### 核心技术论点

- 说明长期密钥 Kv、Ktgs 与会话密钥 Kcv 的职责分层。
- 解释自定义 .cert 为什么比直接硬编码公钥更适合审计与替换。
- 论证证书签发、证书有效期、证书吊销状态字段的必要性。

### 图表建议清单

- 密钥生命周期图。
- 自定义 .cert 字段结构图。
- 证书签发与验证流程图。

### 设计模式映射

- 单例模式：根证书缓存、密钥管理器。
- 建造者模式：证书对象构建。

## 6.7 银行转账业务流程设计

### 核心技术论点

- 说明 TransferPlain 的确定性编码为何是签名可靠性的前提。
- 明确 Sign_Base 由哪些字段构成，为什么必须绑定 Session_ID、Service_ID、Txn_ID。
- 说明先签名后加密的顺序优于先加密后签名，便于服务端解密后留存可验签证据。

### 图表建议清单

- 转账业务时序图。
- 明文 -> 摘要 -> 签名 -> 密文 流程图。
- 转账对象类图。

### 设计模式映射

- 命令模式：转账指令对象化。
- 组合模式：复杂业务字段打包为统一签名对象。

## 6.8 不可否认性与审计设计

### 核心技术论点

- 论证私钥唯一控制、公钥身份证书、可复算摘要三者缺一不可。
- 说明为什么服务端必须持久化原始摘要、签名值、证书序列号、验签结果。
- 将“技术不可否认性”映射到电子签名法理逻辑：身份可归属、内容可发现变更、签名控制专属性。

### 图表建议清单

- 签名证据链图。
- 审计日志字段示意图。
- 验签成功与失败分支图。

### 设计模式映射

- 观察者模式：交易完成后同步通知审计、日志、UI。
- 装饰器模式：在业务处理器外叠加审计能力。

## 6.9 客户端 UI 与可视化设计

### 核心技术论点

- UI 应展示密码学中间态，而不是只显示业务结果。
- 明文、摘要、密文三栏联动可显著提升系统可解释性。
- 本地预验签与重放告警能提升可观测性与调试效率。

### 图表建议清单

- 客户端主界面原型图。
- 三栏密码学可视化示意图。
- 错误提示交互流程图。

### 设计模式映射

- 观察者模式：UI 自动响应签名和加密状态变化。
- MVC 或 MVVM：界面层与安全逻辑解耦。

## 6.10 服务端校验与风控逻辑

### 核心技术论点

- V 端必须先验 Header/HMAC，再验 Ticket，再验 Authenticator，再解业务密文，再验签。
- 将 Replay_Cache、时间窗、账户状态检查纳入同一安全网关流程。
- 解释为什么票据有效不等于交易合法，还需通过签名与业务规则双重校验。

### 图表建议清单

- 服务端校验流水线图。
- Replay Cache 结构图。
- 错误码状态机图。

### 设计模式映射

- 责任链模式：多阶段校验管线。
- 策略模式：不同错误码与失败策略处理。

## 6.11 安全性分析

### 核心技术论点

- 重放攻击防御：Nonce + Timestamp + Replay_Cache + Session_ID 绑定。
- 篡改攻击防御：Header.Integrity_Tag + 业务 HMAC + RSA 签名三层保护。
- 冒充攻击防御：Kerberos Ticket、Authenticator、证书验签联合完成身份绑定。
- 中间人攻击防御：攻击者即便截获 Ticket 也无法伪造 Authenticator 与客户端签名。

### 图表建议清单

- 攻击类型与防护措施对照表。
- 安全闭环矩阵图。
- 典型攻击失败路径图。

### 设计模式映射

- 策略模式：安全策略切换。
- 享元模式：复用安全规则对象，减少重复实例开销。

## 6.12 性能、扩展性与兼容性设计

### 核心技术论点

- 分析固定头 + TLV 体如何兼顾快速解析与可扩展性。
- 解释为什么 Reserved 4 Byte TLV 与 Version 字段能支持平滑演进。
- 评估 RSA、AES、HMAC 的性能开销，强调 RSA 只用于小数据签名和密钥分发。

### 图表建议清单

- 报文长度与处理时延曲线图。
- 版本兼容策略图。
- 算法性能对比表。

### 设计模式映射

- 适配器模式：兼容旧版报文。
- 桥接模式：协议层与算法层解耦。

## 6.13 测试方案与联调策略

### 核心技术论点

- 单元测试覆盖编码解码、Ticket 生成、签名验签（PKCS#1 v1.5）、DES 加解密、HMAC 计算，每个算法模块独立可测。
- **多机联调阶段 AI 帮不上忙，必须靠双边打 Log + 抓包定位错误**：每条收发报文打一行标准格式日志 `[时间][方向][Message_Type][Src→Dst][报文总长]`，双方同时开日志，比对日志找不一致点。
- 抓包工具（Wireshark）：过滤目标端口，将抓到的 Hex 数据与 Header Offset 表逐字段对照，任何字段错位立即可见。
- **内外网切换专项测试**：切换前修改 `nodes.conf`，所有节点重启，验证 Socket 连接能正常建立；重点检查 IP 绑定是否有硬编码残留。
- 联调测试用例必须覆盖：分节点启动顺序、时钟偏差（各机时间不一致）、重复报文（重放检测）、错误证书、过期票据、四个 Client 同时登录。

### 图表建议清单

- 测试矩阵表（用例 × 节点）。
- 联调阶段时序图（含四个 Client 并发认证）。
- Wireshark 抓包截图与 Header Offset 表对照图。
- nodes.conf 内外网切换流程图。

### 设计模式映射

- 工厂模式：测试报文样本构造器。
- 模板方法模式：统一的测试执行框架。

## 6.14 部署、运维与日志审计

### 核心技术论点

- 说明各节点端口规划、密钥目录规划、证书目录规划。
- 规定审计日志必须包含 Txn_ID、Client_ID、Session_ID、Sign_Base、Cert_Serial、Verify_Result。
- 强调敏感日志脱敏与密钥文件访问控制。

### 图表建议清单

- 节点部署图。
- 日志字段样例表。
- 审计查询流程图。

### 设计模式映射

- 单例模式：日志管理器。
- 外观模式：统一运维接口。

## 6.15 总结与后续演进

### 核心技术论点

- 总结本方案如何把 Kerberos、RSA 签名、对称加密、证书体系和审计体系串成闭环。
- 提出后续可演进方向：AES-GCM、证书吊销列表、硬件密钥保护、双向 TLS。
- 指出课程设计与生产系统的边界，避免答辩时夸大安全等级。

### 图表建议清单

- 方案能力收敛图。
- 后续演进路线图。
- 课程版与生产版对比表。

### 设计模式映射

- 策略模式：逐步切换算法与策略。
- 抽象工厂模式：支持多类安全组件演进。

---

## 7. 结论性落地建议

若你后续需要把本文档直接转成代码实现，建议遵循以下优先级：

1. 先统一 Header 结构体、Message_Type 枚举、TLV 编码器。
2. 再实现 AS/TGS/V 三段 Kerberos 认证流。
3. 然后实现 .cert 解析器与 RSA PKCS#1 v1.5 验签器。
4. 最后接入银行转账 UI 三栏展示与审计日志。

在答辩层面，你的核心亮点不应只是“做了 Kerberos”，而应明确强调三件事：

- V 端可独立验票，体现分布式自治。
- 转账指令采用“确定性摘要 + 私钥签名 + 本地证书验签”，体现不可否认性。
- 协议头精确到 Byte，并预留 Reserved 前向兼容区，体现工程化联调思维。
