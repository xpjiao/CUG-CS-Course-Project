"""
common/config.py — 配置文件解析模块
对应 C++ common/config.h / config.cpp

解析格式：
  CONFIG_VERSION = 1
  [nodes]
  ID  TYPE  IP  PORT
  [keys]
  KEY = value
  ...
"""

from __future__ import annotations
import os
import re
from dataclasses import dataclass, field
from typing import Optional

# ---- 节点类型 ----
NODE_TYPE_UNKNOWN = 0
NODE_TYPE_AS      = 1
NODE_TYPE_TGS     = 2
NODE_TYPE_V       = 3
NODE_TYPE_CLIENT  = 4

_NODE_TYPE_MAP = {
    "AS": NODE_TYPE_AS,
    "TGS": NODE_TYPE_TGS,
    "V": NODE_TYPE_V,
    "CLIENT": NODE_TYPE_CLIENT,
}

SUPPORTED_CONFIG_VERSION = 1


@dataclass
class NodeEntry:
    id:   str
    type: int
    ip:   str
    port: int


@dataclass
class SysConfig:
    config_version: int = 0
    config_dir: str = ""

    nodes: list[NodeEntry] = field(default_factory=list)

    # [keys]
    ktgs_key: str = ""
    kv_key:   str = ""
    skroot:   str = ""
    pkroot:   str = ""
    skc_dir:  str = ""
    kc_map:   str = ""

    # [certs]
    cert_dir: str = ""

    # [timing]
    ticket_lifetime: int = 28800
    replay_window:   int = 300
    strict_window:   int = 60

    # [logs]
    audit_log:    str = ""
    security_log: str = ""

    # [crypto]
    default_suite: int = 0x01
    des_key_len:   int = 8
    hmac_tag_len:  int = 16

    def get_node(self, node_id: str) -> Optional[NodeEntry]:
        for n in self.nodes:
            if n.id == node_id:
                return n
        return None

    def node_wire_id(self, node_id: str) -> int:
        """返回节点在列表中的 1-based 索引（对应 C++ node_wire_id）"""
        for i, n in enumerate(self.nodes):
            if n.id == node_id:
                return i + 1
        return 0

    def resolve_path(self, rel_path: str) -> str:
        """将配置中的相对路径解析为绝对路径"""
        # 统一分隔符
        p = rel_path.replace("\\", "/")
        if os.path.isabs(p):
            return p
        return os.path.normpath(os.path.join(self.config_dir, p))


def config_load(config_path: str) -> SysConfig:
    """加载并解析系统配置文件，返回 SysConfig"""
    cfg = SysConfig()
    cfg.config_dir = os.path.dirname(os.path.abspath(config_path))

    with open(config_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    current_section = ""
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue

        # CONFIG_VERSION = 1  (全局键，不在节内)
        m = re.match(r'^CONFIG_VERSION\s*=\s*(\d+)', line, re.IGNORECASE)
        if m:
            cfg.config_version = int(m.group(1))
            continue

        # [section]
        m = re.match(r'^\[(\w+)\]$', line)
        if m:
            current_section = m.group(1).lower()
            continue

        if current_section == "nodes":
            parts = line.split()
            if len(parts) >= 4:
                node_type = _NODE_TYPE_MAP.get(parts[1].upper(), NODE_TYPE_UNKNOWN)
                cfg.nodes.append(NodeEntry(
                    id=parts[0],
                    type=node_type,
                    ip=parts[2],
                    port=int(parts[3]),
                ))
            continue

        # key = value
        m = re.match(r'^(\w+)\s*=\s*(.+)$', line)
        if not m:
            continue
        key, val = m.group(1).upper(), m.group(2).strip()

        if current_section == "keys":
            if key == "KTGS_KEY": cfg.ktgs_key = val
            elif key == "KV_KEY":  cfg.kv_key  = val
            elif key == "SKROOT":  cfg.skroot  = val
            elif key == "PKROOT":  cfg.pkroot  = val
            elif key == "SKC_DIR": cfg.skc_dir = val
            elif key == "KC_MAP":  cfg.kc_map  = val

        elif current_section == "certs":
            if key == "CERT_DIR": cfg.cert_dir = val

        elif current_section == "timing":
            if key == "TICKET_LIFETIME": cfg.ticket_lifetime = int(val)
            elif key == "REPLAY_WINDOW": cfg.replay_window   = int(val)
            elif key == "STRICT_WINDOW": cfg.strict_window   = int(val)

        elif current_section == "logs":
            if key == "AUDIT_LOG":    cfg.audit_log    = val
            elif key == "SECURITY_LOG": cfg.security_log = val

        elif current_section == "crypto":
            if key == "DEFAULT_SUITE": cfg.default_suite = int(val, 0)
            elif key == "DES_KEY_LEN": cfg.des_key_len   = int(val)
            elif key == "HMAC_TAG_LEN": cfg.hmac_tag_len = int(val)

    if cfg.config_version != SUPPORTED_CONFIG_VERSION:
        raise ValueError(
            f"配置文件版本 {cfg.config_version} 不支持，期望 {SUPPORTED_CONFIG_VERSION}"
        )

    return cfg
