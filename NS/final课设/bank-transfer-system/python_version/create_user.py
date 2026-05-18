"""为 Python 版系统新增用户并生成所需密钥材料。"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import getpass
import json
import sqlite3
import string
from pathlib import Path

from Crypto.PublicKey import RSA

from common.config import NODE_TYPE_CLIENT, config_load
from common.crypto import gen_des_key
from common.security import encrypt_text, hash_secret, validate_payment_password
from common.storage_security import ensure_secure_storage


ROOT = Path(__file__).resolve().parent


@dataclass
class ProvisionContext:
    config_path: Path
    db_path: Path
    kc_map_path: Path
    skc_dir: Path
    cert_dir: Path
    cfg: object


def _find_default_db_path() -> Path:
    candidates = [
        ROOT / "db" / "bank.db",
        ROOT.parent / "cpp_version" / "db" / "bank.db",
    ]
    for path in candidates:
        if path.exists():
            return path
    return candidates[0]


def resolve_provision_context(config_path: str | Path,
                              db_path: str | Path | None = None) -> ProvisionContext:
    config_path = Path(config_path).resolve()
    db_path = Path(db_path).resolve() if db_path else _find_default_db_path().resolve()
    cfg = config_load(str(config_path))
    return ProvisionContext(
        config_path=config_path,
        db_path=db_path,
        kc_map_path=Path(cfg.resolve_path(cfg.kc_map)),
        skc_dir=Path(cfg.resolve_path(cfg.skc_dir)),
        cert_dir=Path(cfg.resolve_path(cfg.cert_dir)),
        cfg=cfg,
    )


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="新增用户自动开户脚本")
    parser.add_argument("--account-id", required=True, help="账户号/登录用户名，例如 ACC_E001")
    parser.add_argument("--password", help="登录密码；不传则交互输入")
    parser.add_argument("--pay-password", help="6位数字转账密码；不传则交互输入")
    parser.add_argument("--default-to", default="", help="默认收款账户")
    parser.add_argument("--initial-balance", type=float, default=0.0, help="初始余额")
    parser.add_argument("--owner", help="账户 owner 字段；默认与 account-id 相同")
    parser.add_argument("--client-id", help="可选：显式指定 CLIENT_ID，例如 CLIENT_E")
    parser.add_argument("--client-port", type=int, help="可选：显式指定客户端端口")
    parser.add_argument("--config-path", default=str(ROOT / "system.cfg"), help="system.cfg 路径")
    parser.add_argument("--db-path", default=None, help="数据库路径；默认自动查找")
    return parser.parse_args(argv)


def _next_client_id(existing: set[str]) -> str:
    index = 1
    while True:
        candidate = f"CLIENT_{index:05d}"
        if candidate not in existing:
            return candidate
        index += 1


def _next_client_port(cfg) -> int:
    ports = [node.port for node in cfg.nodes if node.type == NODE_TYPE_CLIENT]
    return max(ports, default=8803) + 1


def _add_client_node_to_config(config_path: Path, client_id: str, client_port: int) -> str:
    original = config_path.read_text(encoding="utf-8")
    if client_id in original:
        raise ValueError(f"配置文件中已存在节点 {client_id}")

    lines = original.splitlines(keepends=True)
    insert_at = None
    in_nodes = False
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped == "[nodes]":
            in_nodes = True
            continue
        if in_nodes and stripped.startswith("[") and stripped.endswith("]"):
            insert_at = index
            break

    if not in_nodes:
        raise ValueError("system.cfg 中缺少 [nodes] 段")
    if insert_at is None:
        insert_at = len(lines)

    new_line = f"{client_id:<13} CLIENT  127.0.0.1  {client_port}\n"
    lines.insert(insert_at, new_line)
    updated = "".join(lines)
    config_path.write_text(updated, encoding="utf-8")
    return original


def _write_json(path: Path, data: dict[str, str]) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _remove_client_node_from_config(config_path: Path, client_id: str) -> str:
    original = config_path.read_text(encoding="utf-8")
    lines = original.splitlines(keepends=True)
    removed = False
    filtered: list[str] = []
    for line in lines:
        parts = line.split()
        if parts and parts[0] == client_id:
            removed = True
            continue
        filtered.append(line)

    if not removed:
        raise ValueError(f"system.cfg 中找不到节点 {client_id}")

    config_path.write_text("".join(filtered), encoding="utf-8")
    return original


def _insert_db_records(db_path: Path, config_path: Path,
                       account_id: str, password_hash: str,
                       pay_password_hash: str,
                       client_id: str, default_to: str,
                       owner: str, initial_balance: float) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")

        user_exists = conn.execute(
            "SELECT 1 FROM users WHERE username=? OR client_id=? LIMIT 1",
            (account_id, client_id),
        ).fetchone()
        if user_exists is not None:
            raise ValueError("users 表中已存在相同账户或 client_id")

        account_exists = conn.execute(
            "SELECT 1 FROM accounts WHERE account_id=? LIMIT 1",
            (account_id,),
        ).fetchone()
        if account_exists is not None:
            raise ValueError("accounts 表中已存在相同账户")

        conn.execute(
            "INSERT INTO users(username, password_hash, client_id, default_to, pay_password_hash) VALUES(?,?,?,?,?)",
            (
                account_id,
                password_hash,
                client_id,
                encrypt_text(default_to, str(config_path)),
                pay_password_hash,
            ),
        )
        conn.execute(
            "INSERT INTO accounts(account_id, owner, balance) VALUES(?,?,?)",
            (account_id, encrypt_text(owner, str(config_path)), initial_balance),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _delete_db_records(db_path: Path, account_id: str, client_id: str) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        txn_exists = conn.execute(
            "SELECT 1 FROM transactions WHERE account_id=? LIMIT 1",
            (account_id,),
        ).fetchone()
        if txn_exists is not None:
            raise ValueError("该账户已有交易记录，当前脚本不允许直接删除")

        conn.execute("DELETE FROM users WHERE username=? AND client_id=?", (account_id, client_id))
        conn.execute("DELETE FROM accounts WHERE account_id=?", (account_id,))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def create_user_account(account_id: str,
                        password: str,
                        pay_password: str,
                        default_to: str = "",
                        initial_balance: float = 0.0,
                        owner: str | None = None,
                        client_id: str | None = None,
                        client_port: int | None = None,
                        config_path: str | Path = ROOT / "system.cfg",
                        db_path: str | Path | None = None,
                        public_key_pem: str | None = None) -> dict[str, object]:
    if not password:
        raise ValueError("密码不能为空")
    validate_payment_password(pay_password)

    ctx = resolve_provision_context(config_path, db_path)
    ensure_secure_storage(db_path=ctx.db_path, config_path=ctx.config_path)
    with open(ctx.kc_map_path, "r", encoding="utf-8") as f:
        kc_map = json.load(f)
    existing_client_ids = {node.id for node in ctx.cfg.nodes if node.type == NODE_TYPE_CLIENT}
    existing_client_ids.update(kc_map.keys())

    client_id = client_id or _next_client_id(existing_client_ids)
    client_port = client_port or _next_client_port(ctx.cfg)
    owner = owner or account_id

    if client_id in existing_client_ids:
        raise ValueError(f"client_id 已存在: {client_id}")
    if account_id == default_to:
        raise ValueError("default_to 不能等于 account_id")

    skc_path = ctx.skc_dir / f"{client_id}.pem"
    cert_path = ctx.cert_dir / f"{client_id}.pem"
    if skc_path.exists() or cert_path.exists():
        raise ValueError(f"目标密钥文件已存在: {client_id}")

    # 若客户端已提供公钥，直接使用；否则（管理员直接建户）服务器自行生成密钥对
    if public_key_pem:
        private_pem: bytes | None = None
        public_pem: bytes = public_key_pem.encode("utf-8") if isinstance(public_key_pem, str) else public_key_pem
    else:
        rsa_key = RSA.generate(2048)
        private_pem = rsa_key.export_key(format="PEM", pkcs=1)
        public_pem = rsa_key.publickey().export_key(format="PEM", pkcs=1)
    kc_hex = gen_des_key().hex()
    password_hash = hash_secret(password)
    pay_password_hash = hash_secret(pay_password)

    original_kc_map = dict(kc_map)
    original_config = None
    created_files: list[Path] = []
    try:
        ctx.skc_dir.mkdir(parents=True, exist_ok=True)
        ctx.cert_dir.mkdir(parents=True, exist_ok=True)

        if private_pem is not None:
            # 管理员直接建户：服务器保存私钥（兼容旧路径）
            skc_path.write_bytes(private_pem)
            created_files.append(skc_path)
        cert_path.write_bytes(public_pem)
        created_files.append(cert_path)

        kc_map[client_id] = kc_hex
        _write_json(ctx.kc_map_path, kc_map)

        original_config = _add_client_node_to_config(ctx.config_path, client_id, client_port)

        _insert_db_records(
            db_path=ctx.db_path,
            config_path=ctx.config_path,
            account_id=account_id,
            password_hash=password_hash,
            pay_password_hash=pay_password_hash,
            client_id=client_id,
            default_to=default_to,
            owner=owner,
            initial_balance=initial_balance,
        )
    except Exception:
        for path in reversed(created_files):
            if path.exists():
                path.unlink()
        _write_json(ctx.kc_map_path, original_kc_map)
        if original_config is not None:
            ctx.config_path.write_text(original_config, encoding="utf-8")
        raise

    return {
        "account_id": account_id,
        "client_id": client_id,
        "client_port": client_port,
        "db_path": str(ctx.db_path),
        "kc_map": str(ctx.kc_map_path),
        "private_key": str(skc_path) if private_pem is not None else None,
        "cert_key": str(cert_path),
    }


def delete_user_account(account_id: str,
                        config_path: str | Path = ROOT / "system.cfg",
                        db_path: str | Path | None = None) -> dict[str, object]:
    ctx = resolve_provision_context(config_path, db_path)
    ensure_secure_storage(db_path=ctx.db_path, config_path=ctx.config_path)
    conn = sqlite3.connect(ctx.db_path)
    try:
        row = conn.execute(
            "SELECT username, client_id FROM users WHERE username=? LIMIT 1",
            (account_id,),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        raise ValueError("找不到目标用户")

    client_id = row[1]
    skc_path = ctx.skc_dir / f"{client_id}.pem"
    cert_path = ctx.cert_dir / f"{client_id}.pem"
    backups: dict[Path, bytes] = {}
    for path in (skc_path, cert_path):
        if path.exists():
            backups[path] = path.read_bytes()

    with open(ctx.kc_map_path, "r", encoding="utf-8") as f:
        kc_map = json.load(f)
    original_kc_map = dict(kc_map)
    original_config = None
    try:
        if client_id in kc_map:
            del kc_map[client_id]
            _write_json(ctx.kc_map_path, kc_map)

        original_config = _remove_client_node_from_config(ctx.config_path, client_id)

        for path in (skc_path, cert_path):
            if path.exists():
                path.unlink()

        _delete_db_records(ctx.db_path, account_id, client_id)
    except Exception:
        _write_json(ctx.kc_map_path, original_kc_map)
        if original_config is not None:
            ctx.config_path.write_text(original_config, encoding="utf-8")
        for path, data in backups.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        raise

    return {
        "account_id": account_id,
        "client_id": client_id,
    }


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    password = args.password or getpass.getpass("请输入新用户密码: ")
    pay_password = args.pay_password or getpass.getpass("请输入6位数字转账密码: ")
    result = create_user_account(
        account_id=args.account_id,
        password=password,
        pay_password=pay_password,
        default_to=args.default_to,
        initial_balance=args.initial_balance,
        owner=args.owner,
        client_id=args.client_id,
        client_port=args.client_port,
        config_path=args.config_path,
        db_path=args.db_path,
    )
    print("开户完成:")
    print(f"  account_id : {result['account_id']}")
    print(f"  client_id  : {result['client_id']}")
    print(f"  client_port: {result['client_port']}")
    print(f"  db_path    : {result['db_path']}")
    print(f"  kc_map     : {result['kc_map']}")
    print(f"  private_key: {result['private_key']}")
    print(f"  cert_key   : {result['cert_key']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
