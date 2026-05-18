from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from common.security import encrypt_text, is_encrypted_text


def ensure_secure_storage(
    *,
    db_path: str | Path,
    config_path: str | Path,
    applications_path: str | Path | None = None,
) -> None:
    db_path = str(Path(db_path))
    config_path = str(Path(config_path))

    conn = sqlite3.connect(db_path)
    try:
        _ensure_user_columns(conn)
        _migrate_text_column(conn, "users", "username", "default_to", config_path)
        _migrate_text_column(conn, "accounts", "account_id", "owner", config_path)
        _migrate_text_column(conn, "transactions", "id", "peer", config_path)
        conn.commit()
    finally:
        conn.close()

    if applications_path is not None:
        _migrate_application_storage(Path(applications_path), config_path)


def _ensure_user_columns(conn: sqlite3.Connection) -> None:
    columns = {row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
    if "pay_password_hash" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN pay_password_hash TEXT")


def _migrate_text_column(
    conn: sqlite3.Connection,
    table: str,
    pk_column: str,
    target_column: str,
    config_path: str,
) -> None:
    rows = conn.execute(f"SELECT {pk_column}, {target_column} FROM {table}").fetchall()
    for pk_value, raw_value in rows:
        if raw_value in (None, ""):
            continue
        text_value = str(raw_value)
        if is_encrypted_text(text_value):
            continue
        conn.execute(
            f"UPDATE {table} SET {target_column}=? WHERE {pk_column}=?",
            (encrypt_text(text_value, config_path), pk_value),
        )


def _migrate_application_storage(path: Path, config_path: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text("[]\n", encoding="utf-8")
        return

    items = json.loads(path.read_text(encoding="utf-8-sig") or "[]")
    changed = False
    for item in items:
        for field in ("password", "pay_password"):
            value = item.get(field)
            if value and not is_encrypted_text(value):
                item[field] = encrypt_text(str(value), config_path)
                changed = True
    if changed:
        path.write_text(json.dumps(items, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")