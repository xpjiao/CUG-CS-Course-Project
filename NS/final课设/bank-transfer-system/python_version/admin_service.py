from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

from create_user import create_user_account, delete_user_account, resolve_provision_context
from common.security import decrypt_text, encrypt_text, validate_payment_password
from common.storage_security import ensure_secure_storage


ROOT = Path(__file__).resolve().parent


class AdminService:
    def __init__(
        self,
        *,
        root: str | Path | None = None,
        config_path: str | Path | None = None,
        db_path: str | Path | None = None,
        applications_path: str | Path | None = None,
        log_path: str | Path | None = None,
        admin_username: str = "admin",
        admin_password: str = "admin123",
    ) -> None:
        self.root = Path(root).resolve() if root else ROOT
        resolved_config_path = Path(config_path).resolve() if config_path else (self.root / "system.cfg").resolve()
        ctx = resolve_provision_context(resolved_config_path, db_path)

        self.config_path = ctx.config_path
        self.db_path = ctx.db_path
        self.applications_path = (
            Path(applications_path).resolve()
            if applications_path else (self.root / "admin_web" / "data" / "account_applications.json").resolve()
        )
        self.log_path = Path(log_path).resolve() if log_path else (self.root / "logs" / "admin_actions.jsonl").resolve()
        self.admin_username = admin_username
        self.admin_password = admin_password
        self._ensure_storage()
        ensure_secure_storage(
            db_path=self.db_path,
            config_path=self.config_path,
            applications_path=self.applications_path,
        )

    def authenticate(self, username: str, password: str) -> bool:
        return username == self.admin_username and password == self.admin_password

    def list_users(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT u.username, u.client_id, u.default_to, a.owner, a.balance "
                "FROM users u JOIN accounts a ON u.username=a.account_id "
                "ORDER BY u.username"
            ).fetchall()
            items = [dict(row) for row in rows]
            for item in items:
                item["default_to"] = decrypt_text(item.get("default_to") or "", str(self.config_path))
                item["owner"] = decrypt_text(item.get("owner") or "", str(self.config_path))
            return items
        finally:
            conn.close()

    def list_account_ids(self) -> list[str]:
        conn = self._connect()
        try:
            return [row[0] for row in conn.execute("SELECT account_id FROM accounts ORDER BY account_id").fetchall()]
        finally:
            conn.close()

    def create_user(
        self,
        *,
        account_id: str,
        password: str,
        pay_password: str,
        default_to: str,
        initial_balance: float,
        owner: str | None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        try:
            result = create_user_account(
                account_id=account_id.strip(),
                password=password,
                pay_password=pay_password,
                default_to=default_to.strip(),
                initial_balance=initial_balance,
                owner=owner.strip() if owner else None,
                config_path=self.config_path,
                db_path=self.db_path,
            )
        except Exception as exc:
            self.append_log("新增用户", str(exc), status="failed", operator=operator)
            raise

        self.append_log("新增用户", f"{result['account_id']} -> {result['client_id']}", status="success", operator=operator)
        return result

    def delete_user(self, account_id: str, operator: str | None = None) -> dict[str, Any]:
        try:
            result = delete_user_account(
                account_id=account_id,
                config_path=self.config_path,
                db_path=self.db_path,
            )
        except Exception as exc:
            self.append_log("删除用户", f"{account_id}: {exc}", status="failed", operator=operator)
            raise

        self.append_log("删除用户", f"{result['account_id']} / {result['client_id']}", status="success", operator=operator)
        return result

    def list_applications(self) -> list[dict[str, Any]]:
        with open(self.applications_path, "r", encoding="utf-8-sig") as f:
            items = json.load(f)
        return items if isinstance(items, list) else []

    def create_application(
        self,
        *,
        account_id: str,
        password: str,
        pay_password: str,
        default_to: str,
        owner: str,
        initial_balance: str,
        operator: str | None = None,
        public_key_pem: str | None = None,
    ) -> dict[str, Any]:
        validate_payment_password(pay_password)
        item = {
            "id": secrets.token_hex(6),
            "account_id": account_id.strip(),
            "password": encrypt_text(password, str(self.config_path)),
            "pay_password": encrypt_text(pay_password, str(self.config_path)),
            "default_to": default_to.strip(),
            "owner": owner.strip(),
            "initial_balance": initial_balance.strip(),
            "status": "pending",
            "created_at": self.now_text(),
        }
        if public_key_pem:
            item["public_key"] = public_key_pem
        try:
            items = self.list_applications()
            items.append(item)
            self._save_applications(items)
        except Exception as exc:
            self.append_log("开户申请", str(exc), status="failed", operator=operator)
            raise

        self.append_log("开户申请", f"新增申请 {item['id']}", status="success", operator=operator)
        return item

    def approve_application(self, app_id: str, operator: str | None = None) -> dict[str, Any]:
        items = self.list_applications()
        item = next((entry for entry in items if entry["id"] == app_id), None)
        if item is None:
            raise ValueError("找不到目标申请")
        if item.get("status") != "pending":
            raise ValueError("该申请已经审核完成")

        try:
            result = create_user_account(
                account_id=item["account_id"],
                password=decrypt_text(item["password"], str(self.config_path)),
                pay_password=decrypt_text(item["pay_password"], str(self.config_path)),
                default_to=item.get("default_to", ""),
                initial_balance=float(item.get("initial_balance", "0") or 0),
                owner=item.get("owner") or item["account_id"],
                config_path=self.config_path,
                db_path=self.db_path,
                public_key_pem=item.get("public_key") or None,
            )
            item["status"] = "approved"
            item["reviewed_at"] = self.now_text()
            item["client_id"] = result["client_id"]
            item["client_port"] = result["client_port"]
            self._save_applications(items)
        except Exception as exc:
            target = item.get("account_id", app_id)
            self.append_log("开户审核", f"{target}: {exc}", status="failed", operator=operator)
            raise

        self.append_log("开户审核", f"批准 {item['account_id']} -> {result['client_id']}", status="success", operator=operator)
        return item

    def reject_application(self, app_id: str, operator: str | None = None) -> dict[str, Any]:
        items = self.list_applications()
        item = next((entry for entry in items if entry["id"] == app_id), None)
        if item is None:
            raise ValueError("找不到目标申请")
        if item.get("status") != "pending":
            raise ValueError("该申请已经审核完成")

        try:
            item["status"] = "rejected"
            item["reviewed_at"] = self.now_text()
            self._save_applications(items)
        except Exception as exc:
            target = item.get("account_id", app_id)
            self.append_log("开户审核", f"{target}: {exc}", status="failed", operator=operator)
            raise

        self.append_log("开户审核", f"拒绝 {item['account_id']}", status="success", operator=operator)
        return item

    def list_transactions(self, limit: int = 60) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT id, ts, type, account_id, client_id, peer, amount, balance_after "
                "FROM transactions ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            items = [dict(row) for row in rows]
            for item in items:
                item["peer"] = decrypt_text(item.get("peer") or "", str(self.config_path))
            return items
        finally:
            conn.close()

    def list_risk_rows(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT account_id, COUNT(*) AS txn_count, "
                "MAX(ABS(amount)) AS max_amount, SUM(ABS(amount)) AS total_amount "
                "FROM transactions "
                "WHERE date(ts)=date('now', 'localtime') "
                "GROUP BY account_id "
                "HAVING txn_count >= 5 OR max_amount >= 5000 OR total_amount >= 20000 "
                "ORDER BY max_amount DESC, txn_count DESC"
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def list_logs(self, limit: int = 80) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        return list(reversed(rows[-limit:]))

    def load_overview(self) -> dict[str, Any]:
        applications = self.list_applications()
        conn = self._connect()
        try:
            registered_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            today_txn_count = conn.execute(
                "SELECT COUNT(*) FROM transactions WHERE date(ts)=date('now', 'localtime')"
            ).fetchone()[0]
        finally:
            conn.close()

        risk_rows = self.list_risk_rows()
        pending_apps = sum(1 for item in applications if item.get("status") == "pending")
        return {
            "registered_users": registered_users,
            "pending_apps": pending_apps,
            "today_txn_count": today_txn_count,
            "risk_accounts": len(risk_rows),
            "risk_rows": risk_rows[:5],
        }

    def counter_deposit(
        self,
        account_id: str,
        amount: float,
        remark: str = "",
        operator: str | None = None,
    ) -> dict[str, Any]:
        """柜台存款：直接增加账户余额并写流水。"""
        if amount <= 0:
            raise ValueError("存款金额必须大于 0")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT balance FROM accounts WHERE account_id=?", (account_id,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise ValueError(f"账户不存在: {account_id}")
            balance = float(row["balance"])
            new_balance = balance + amount
            conn.execute("UPDATE accounts SET balance=? WHERE account_id=?", (new_balance, account_id))
            ts_text = self.now_text()
            peer_enc = encrypt_text(remark or "柜台存款", str(self.config_path))
            conn.execute(
                "INSERT INTO transactions(ts, type, account_id, client_id, peer, amount, balance_after) VALUES(?,?,?,?,?,?,?)",
                (ts_text, "存款", account_id, "COUNTER", peer_enc, amount, new_balance),
            )
            conn.commit()
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()
        self.append_log("柜台存款", f"{account_id} 存入 {amount:.2f}，余额 {new_balance:.2f}", status="success", operator=operator)
        return {"account_id": account_id, "amount": amount, "balance": new_balance}

    def counter_withdraw(
        self,
        account_id: str,
        amount: float,
        remark: str = "",
        operator: str | None = None,
    ) -> dict[str, Any]:
        """柜台取款：减少账户余额并写流水，需校验余额。"""
        if amount <= 0:
            raise ValueError("取款金额必须大于 0")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT balance FROM accounts WHERE account_id=?", (account_id,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise ValueError(f"账户不存在: {account_id}")
            balance = float(row["balance"])
            if balance < amount:
                conn.execute("ROLLBACK")
                raise ValueError(f"余额不足，当前余额 {balance:.2f}")
            new_balance = balance - amount
            conn.execute("UPDATE accounts SET balance=? WHERE account_id=?", (new_balance, account_id))
            ts_text = self.now_text()
            peer_enc = encrypt_text(remark or "柜台取款", str(self.config_path))
            conn.execute(
                "INSERT INTO transactions(ts, type, account_id, client_id, peer, amount, balance_after) VALUES(?,?,?,?,?,?,?)",
                (ts_text, "取款", account_id, "COUNTER", peer_enc, -amount, new_balance),
            )
            conn.commit()
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()
        self.append_log("柜台取款", f"{account_id} 取出 {amount:.2f}，余额 {new_balance:.2f}", status="success", operator=operator)
        return {"account_id": account_id, "amount": amount, "balance": new_balance}

    def append_log(self, action: str, detail: str, *, status: str, operator: str | None = None) -> None:
        entry = {
            "time": self.now_text(),
            "operator": operator or self.admin_username,
            "action": action,
            "detail": detail,
            "status": status,
        }
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    @staticmethod
    def now_text() -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _ensure_storage(self) -> None:
        self.applications_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.applications_path.exists():
            self.applications_path.write_text("[]\n", encoding="utf-8")

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.log_path.exists():
            self.log_path.write_text("", encoding="utf-8")

    def _save_applications(self, items: list[dict[str, Any]]) -> None:
        self.applications_path.write_text(
            json.dumps(items, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn