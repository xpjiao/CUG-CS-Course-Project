"""用户认证仓储。"""
import sqlite3
from dataclasses import dataclass
from typing import Optional

from common.security import decrypt_text, verify_secret_hash


@dataclass
class UserInfo:
    account_id: str  # 账户 ID（= 登录用户名，如 ACC_A001）
    client_id:  str  # Kerberos 客户端 ID（如 CLIENT_A）
    default_to: str  # 默认收款账号


class UserRepository:
    def __init__(self, db: sqlite3.Connection, config_path: str):
        self._db = db
        self._config_path = config_path

    def authenticate(self, username: str, password: str) -> Optional[UserInfo]:
        row = self._db.execute(
            "SELECT password_hash, client_id, default_to FROM users "
            "WHERE username=? LIMIT 1",
            (username,)
        ).fetchone()
        if row is None or not verify_secret_hash(password, row[0]):
            return None
        return UserInfo(
            account_id=username,
            client_id=row[1],
            default_to=decrypt_text(row[2] or "", self._config_path),
        )
