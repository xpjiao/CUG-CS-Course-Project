"""
app/data/repositories/credential_repository.py
对应 C++ app/data/repositories/CredentialRepository.cpp
"""
import sqlite3
from typing import Optional


class CredentialRepository:
    def __init__(self, db: sqlite3.Connection):
        self._db = db

    def find_client_key_hex(self, client_id: str) -> Optional[str]:
        """从数据库查询客户端 Kc 密钥（十六进制字符串）"""
        row = self._db.execute(
            "SELECT kc_hex FROM credentials WHERE client_id=?", (client_id,)
        ).fetchone()
        return row[0] if row else None
