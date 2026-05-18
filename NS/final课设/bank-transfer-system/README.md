# 分布式 Kerberos+RSA 银行转账系统

**作者**：焦熙鹏、李冰、李政麒、李政麟  
**班级**：191231  
**学院**：中国地质大学（武汉）计算机学院  
**指导教师**：姚宏

---

## 项目目录结构

```
Kerberos_Bank_System/
├── common/          # 全局共享模块（protocol / crypto / config）
├── nodes/           # 四大业务节点（AS / TGS / V / Client）
├── ui/              # Python 交互展示层
├── keys/            # 密钥与配置（nodes.conf, *.pem）
└── logs/            # 运行审计日志
```

## 技术规格

| 项目 | 选型 |
|------|------|
| 对称加密 | DES-CBC（自实现） |
| 完整性 | HMAC-SHA256 |
| 数字签名 | RSA PKCS#1 v1.5（自实现） |
| 哈希 | SHA-256 |
| 字节序 | 大端序 |
| 网络 | Windows WinSock2 |
