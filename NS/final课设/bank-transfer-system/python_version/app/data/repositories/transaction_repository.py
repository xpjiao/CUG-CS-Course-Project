"""
app/data/repositories/transaction_repository.py
对应 C++ app/data/repositories/TransactionRepository.cpp
"""
from __future__ import annotations

from datetime import datetime
import sqlite3
from dataclasses import dataclass
from typing import List

from common.security import decrypt_text


@dataclass
class Transaction:
    txn_id:       str
    account_id:   str
    type:         str    # 'debit' | 'credit'
    amount:       float
    counterparty: str
    timestamp:    int    # Unix 毫秒


class TransactionRepository:
    def __init__(self, db: sqlite3.Connection, config_path: str):
        self._db = db
        self._config_path = config_path

    def find_by_account(self, account_id: str, limit: int = 20) -> List[Transaction]:
        """查询指定账户的最近 N 条流水，兼容 C++ 版 transactions schema。"""
        rows = self._db.execute(
            "SELECT id, ts, type, account_id, peer, amount "
            "FROM transactions WHERE account_id=? ORDER BY id DESC LIMIT ?",
            (account_id, limit)
        ).fetchall()

        def parse_ts(value: str) -> int:
            try:
                dt = datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
                return int(dt.timestamp() * 1000)
            except ValueError:
                return 0

        def decode_counterparty(value: str) -> str:
            return decrypt_text(value or "", self._config_path)

        def normalize_type(value: str) -> str:
            return "debit" if value in ("debit", "支出") else "credit"

        return [
            Transaction(
                txn_id=str(r[0]), account_id=r[3], type=normalize_type(r[2]),
                amount=abs(float(r[5])), counterparty=decode_counterparty(r[4]), timestamp=parse_ts(r[1])
            )
            for r in rows
        ]
