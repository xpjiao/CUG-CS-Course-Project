"""
app/data/repositories/account_repository.py
对应 C++ app/data/repositories/AccountRepository.cpp
"""
import sqlite3
from typing import Optional


class AccountRepository:
    def __init__(self, db: sqlite3.Connection):
        self._db = db

    def find_balance(self, account_id: str) -> Optional[float]:
        """查询账户余额，账号不存在返回 None"""
        row = self._db.execute(
            "SELECT balance FROM accounts WHERE account_id=?", (account_id,)
        ).fetchone()
        return float(row[0]) if row else None

    def account_exists(self, account_id: str) -> bool:
        """检查账号是否存在"""
        row = self._db.execute(
            "SELECT 1 FROM accounts WHERE account_id=?", (account_id,)
        ).fetchone()
        return row is not None
