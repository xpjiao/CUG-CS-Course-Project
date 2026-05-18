# Kerberos+RSA 银行转账系统 — Python 版本

> 对应 `cpp_version/` 的 Python 重实现，架构完全对齐。

## 依赖安装

```bash
pip install -r requirements.txt
# 需要：pycryptodome >= 3.19  PyQt6 >= 6.4
```

## 目录结构

```
python_version/
├── common/              # 协议内核
│   ├── config.py        # 配置文件解析（对应 config.h/cpp）
│   ├── crypto.py        # SHA-256 / HMAC / DES-CBC / RSA（对应 crypto.h/cpp）
│   └── protocol.py      # PacketHeader / TLV / 报文构建（对应 protocol.h/cpp）
├── nodes/               # 服务端节点
│   ├── as_server.py     # 认证服务器 AS（Step 1-2）
│   ├── tgs_server.py    # 票据服务器 TGS（Step 3-4）
│   └── v_server.py      # 验证+业务服务器 V（Step 5-6）
├── client/
│   └── client_core.py   # 三阶段转账客户端核心
├── app/
│   ├── data/repositories/   # 数据访问层（SQLite）
│   └── transfer/            # 转账编排层
├── ui_qt/               # PyQt6 图形客户端
│   ├── main.py          # 程序入口
│   ├── login_dialog.py
│   ├── main_window.py
│   ├── account_page.py
│   ├── transaction_page.py
│   └── transfer_page.py
├── system.cfg           # 系统配置（端口、密钥路径等）
└── requirements.txt
```

## 启动方式

### 方式一：共用 C++ 版本的数据库和密钥（推荐）

Python 版服务器默认会自动找到 `../cpp_version/db/bank.db`，无需额外配置。

```powershell
# 终端 1：启动服务器
cd python_version
.\start_server.ps1

# 终端 2：启动客户端
.\start_client.ps1
```

### 方式二：单独启动各节点

```bash
python nodes/as_server.py  system.cfg
python nodes/tgs_server.py system.cfg
python nodes/v_server.py   system.cfg
python ui_qt/main.py
```

## 演示账号

| 账号     | 密码       |
|----------|----------|
| ACC_A001 | a001123  |
| ACC_B001 | b001123  |
| ACC_C001 | c001123  |
| ACC_D001 | d001123  |

## 与 C++ 版本的对应关系

| 层次 | C++ | Python |
|------|-----|--------|
| 协议内核 | `common/protocol.h` | `common/protocol.py` |
| 加密算法 | `common/crypto.h`（自实现） | `common/crypto.py`（pycryptodome） |
| 配置解析 | `common/config.h` | `common/config.py` |
| AS 服务器 | `nodes/as_server.cpp` | `nodes/as_server.py` |
| TGS 服务器 | `nodes/tgs_server.cpp` | `nodes/tgs_server.py` |
| V 服务器 | `nodes/v_server.cpp` | `nodes/v_server.py` |
| 客户端核心 | `nodes/client_core.cpp` | `client/client_core.py` |
| 数据层 | `app/data/repositories/*.cpp` | `app/data/repositories/*.py` |
| 转账编排 | `app/transfer/TransferOrchestrator.cpp` | `app/transfer/transfer_orchestrator.py` |
| GUI | `ui_qt/*.cpp` (Qt6 C++) | `ui_qt/*.py` (PyQt6) |
