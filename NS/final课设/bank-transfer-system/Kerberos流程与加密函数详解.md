# Kerberos 流程与加密函数详解

> 本文档以实际代码为准，逐步说明 AS / TGS / V 三个服务器在 Kerberos 六步握手中，
> 分别调用了哪些文件的哪些函数，以及是否为调库实现。

---

## 前置说明：common/ 四个文件的分工

| 文件 | 职责 |
|------|------|
| `crypto.py` | **加密工具箱**：DES-CBC、RSA、HMAC-SHA256、随机数生成 |
| `protocol.py` | **报文骨架**：PacketHeader（64字节）、TLV编解码、Ticket结构体打包/解析 |
| `config.py` | **读取配置**：解析 system.cfg，提供 IP/端口/密钥路径 |
| `security.py` | **密码存储**：PBKDF2 密码哈希、AES-GCM 数据库字段加密（仅 V 服务器用） |

---

## Step 1-2：AS 认证服务器

### 客户端发送 AS_REQ

```
config.py   → 读取 AS 的 IP 和端口（get_node("AS")）
protocol.py → 把 client_id、tgs_id、nonce_c1 打包成 TLV 字段
protocol.py → 构建 PacketHeader（填写 magic、消息类型 MSG_AS_REQ 等）
crypto.py   → hmac_sha256_truncated(key, 报文) → 计算 integrity_tag 填入 Header
```

### AS 服务器处理请求并回复 AS_REP

```
protocol.py → PacketHeader.unpack(request)         ← 解析报文头，校验 magic
protocol.py → tlv_decode(body) + tlv_find(TLV_ID)  ← 拆出 client_id 和 nonce_c1
crypto.py   → load_kc_from_json(kc_map.json, client_id)  ← 从 JSON 文件加载客户端密钥 Kc
crypto.py   → load_des_key_file(ktgs.key)          ← 加载 TGS 密钥 Ktgs
crypto.py   → gen_des_key()                        ← 随机生成 Kctgs 会话密钥（8字节随机数）
crypto.py   → gen_nonce64()                        ← 生成随机 nonce
protocol.py → pack_ticket_tgs(Kctgs, client_id, ts, lifetime…) ← 把 TGT 字段打包成字节串
crypto.py   → rsa_sign(skroot.pem, TGT明文)        ← 用 AS 私钥对 TGT 签名（防伪造）【调库】
crypto.py   → des_cbc_encrypt(TGT明文+签名, Ktgs)  ← 用 Ktgs 加密整个 TGT【调库】
crypto.py   → des_cbc_encrypt(Kctgs+TGT密文+..., Kc) ← 用 Kc 加密整个回复（只有客户端能解）【调库】
protocol.py → tlv_encode + PacketHeader 打包回复报文
crypto.py   → hmac_sha256_truncated(Kc, 回复报文)  ← 计算回复 HMAC integrity_tag
```

> **核心安全设计**：客户端密码（Kc）从不在网络上传输，
> 客户端靠"能否解密 AS_REP"来证明自己的身份。

---

## Step 3-4：TGS 票据授予服务器

### 客户端发送 TGS_REQ

```
config.py   → 读取 TGS 的 IP 和端口
protocol.py → 把 service_id、TGT密文、Authenticator 打包成 TLV + PacketHeader
crypto.py   → des_cbc_encrypt(Authenticator明文, Kctgs)  ← 用会话密钥加密身份证明【调库】
crypto.py   → hmac_sha256_truncated(Kctgs, 报文)         ← 计算 HMAC
```

### TGS 服务器处理请求并回复 TGS_REP

```
protocol.py → tlv_decode(body)                          ← 拆出 TGT密文、Authenticator密文
crypto.py   → load_des_key_file(ktgs.key)               ← 加载 Ktgs
crypto.py   → des_cbc_decrypt(TGT密文, Ktgs)            ← 解密 TGT，取出 Kctgs 和 client_id【调库】
protocol.py → unpack_ticket_tgs(TGT明文)                ← 解析 TGT 结构体，检查有效期
crypto.py   → des_cbc_decrypt(Authenticator密文, Kctgs) ← 解密认证者，核对 client_id 是否一致【调库】
crypto.py   → gen_des_key()                             ← 随机生成 Kcv 会话密钥
protocol.py → pack_ticket_v(Kcv, session_id, client_id…) ← 把 Ticket_V 字段打包成字节串
crypto.py   → load_des_key_file(kv.key)                 ← 加载 V 服务器密钥 Kv
crypto.py   → des_cbc_encrypt(Ticket_V明文, Kv)         ← 用 Kv 加密 Ticket_V（客户端不可见）【调库】
crypto.py   → des_cbc_encrypt(Kcv + session_id + Ticket_V密文, Kctgs) ← 整体用 Kctgs 加密回复【调库】
protocol.py → tlv_encode + PacketHeader 打包回复
crypto.py   → hmac_sha256_truncated(Kctgs, 回复报文)    ← 计算回复 HMAC
```

> **核心安全设计**：Ticket_V 用 Kv 加密，TGS 把它交给客户端，
> 但客户端看不到里面的 Kcv——只有 V 服务器用 Kv 解开后才能拿到 Kcv。

---

## Step 5-6：V 验证 + 业务服务器

### 客户端发送 V_REQ

```
config.py   → 读取 V 服务器的 IP 和端口
crypto.py   → rsa_sign(客户端私钥 skc.pem, 转账数据明文)       ← 客户端对转账数据签名【调库】
crypto.py   → des_cbc_encrypt(转账数据明文 + RSA签名, Kcv)     ← 加密业务块【调库】
crypto.py   → des_cbc_encrypt(Authenticator明文, Kcv)          ← 加密身份证明【调库】
protocol.py → 把 Ticket_V密文、Authenticator密文、业务块密文 打包成 TLV + PacketHeader
crypto.py   → hmac_sha256_truncated(Kcv, 报文)                 ← 计算 HMAC
```

### V 服务器处理请求并回复 V_REP

```
protocol.py → tlv_decode(body)                               ← 拆出三个 TLV 字段
crypto.py   → load_des_key_file(kv.key)                      ← 加载 Kv
crypto.py   → des_cbc_decrypt(Ticket_V密文, Kv)              ← 解密 Ticket_V，取出 Kcv【调库】
protocol.py → unpack_ticket_v(Ticket_V明文)                  ← 解析结构体，检查有效期
crypto.py   → des_cbc_decrypt(Authenticator密文, Kcv)        ← 解密认证者【调库】
crypto.py   → des_cbc_decrypt(业务块密文, Kcv)               ← 解密转账数据+签名【调库】
protocol.py → unpack_transfer_plain(转账明文字节)             ← 解析转账字段（from/to/amount…）
              （nonce_c5 重放检测，内存缓存，纯逻辑不调库）    ← 防重放攻击
crypto.py   → rsa_verify(客户端公钥 cert.pem, 转账数据, 签名) ← 验签，防伪造【调库】
security.py → verify_secret_hash(支付密码, 数据库哈希)        ← 验证支付密码（PBKDF2）
              （执行数据库原子转账，写流水，幂等性检查）
crypto.py   → des_cbc_encrypt(ts+1 + 转账结果, Kcv)          ← 加密回复【调库】
protocol.py → tlv_encode + PacketHeader 打包回复
crypto.py   → hmac_sha256_truncated(Kcv, 回复报文)           ← 计算回复 HMAC
```

> **核心安全设计**：V 服务器用客户端的 RSA 公钥验签，
> 确保转账指令真的是该客户端发出的，而不是中间人伪造的。

---

## 三步流程中密钥的"传递链"

```
AS 掌握：  Kc（客户端密钥）、Ktgs
           ↓ 生成随机 Kctgs
           ↓ 用 Ktgs 把 Kctgs 锁进 TGT（给 TGS 用）
           ↓ 用 Kc 把 Kctgs 告诉客户端

TGS 掌握：Ktgs（打开 TGT 取出 Kctgs）、Kv
           ↓ 生成随机 Kcv
           ↓ 用 Kv 把 Kcv 锁进 Ticket_V（给 V 用）
           ↓ 用 Kctgs 把 Kcv 告诉客户端

V 掌握：  Kv（打开 Ticket_V 取出 Kcv）
           ↓ 用 Kcv 解密所有客户端发来的内容
           ↓ 执行转账，用 Kcv 加密结果返回
```

**客户端从头到尾只知道 Kc、Kctgs、Kcv 三个密钥，永远看不到 Ktgs 和 Kv。**

---

## 调库 vs 自实现 汇总

| 函数 | 是否调库 | 用的库 |
|------|---------|--------|
| `des_cbc_encrypt / decrypt` | **调库** | pycryptodome |
| `rsa_sign / rsa_verify` | **调库** | pycryptodome |
| `hmac_sha256_truncated` | 调标准库 | Python 内置 hmac / hashlib |
| `sha256` | 调标准库 | Python 内置 hashlib |
| `gen_des_key / gen_nonce64` | 调标准库 | Python 内置 os.urandom |
| `pack/unpack_ticket_*` | **自实现** | struct 模块（字节打包） |
| `tlv_encode / tlv_decode` | **自实现** | struct 模块 |
| `PacketHeader.pack / unpack` | **自实现** | struct 模块 |
| 重放检测（nonce缓存） | **自实现** | 纯 Python 列表 |

> C++ 版本（`cpp_version/common/crypto.cpp`）才是真正手写了
> DES 的 S盒、P盒、密钥扩展调度和 RSA 大数运算，Python 版全部调库。
