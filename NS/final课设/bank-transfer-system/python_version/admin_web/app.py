from __future__ import annotations

import json
import os
import secrets
import sqlite3
from datetime import datetime
from functools import wraps
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from create_user import create_user_account, delete_user_account, resolve_provision_context


ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "admin_web" / "data"
DEFAULT_APPLICATIONS = DATA_DIR / "account_applications.json"
DEFAULT_LOG_PATH = ROOT / "logs" / "admin_actions.jsonl"
SECURITY_ITEMS = [
    "Kerberos身份认证已通过",
    "身份票据合法",
    "会话密钥加密生效",
    "无越权访问风险",
    "交易数据加密传输",
]
NAV_ITEMS = [
    ("管理员登录", "login"),
    ("用户账号管理", "users"),
    ("银行卡开户申请审核", "applications"),
    ("交易记录审计", "transactions"),
    ("异常风控监控", "risk"),
    ("系统操作日志", "logs_view"),
]


def create_app(config_overrides: dict[str, Any] | None = None) -> Flask:
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    ctx = resolve_provision_context(ROOT / "system.cfg")
    app.config.update(
        SECRET_KEY=os.environ.get("BANK_ADMIN_SECRET", secrets.token_hex(16)),
        ADMIN_USERNAME=os.environ.get("BANK_ADMIN_USER", "admin"),
        ADMIN_PASSWORD=os.environ.get("BANK_ADMIN_PASS", "admin123"),
        CONFIG_PATH=str(ctx.config_path),
        DB_PATH=str(ctx.db_path),
        APPLICATIONS_PATH=str(DEFAULT_APPLICATIONS),
        LOG_PATH=str(DEFAULT_LOG_PATH),
    )
    if config_overrides:
        app.config.update(config_overrides)

    _ensure_storage(app)

    @app.context_processor
    def inject_globals():
        return {
            "nav_items": NAV_ITEMS,
            "security_items": SECURITY_ITEMS,
            "admin_logged_in": bool(session.get("admin_user")),
            "admin_user": session.get("admin_user"),
        }

    @app.get("/")
    def index():
        if session.get("admin_user"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if username == app.config["ADMIN_USERNAME"] and password == app.config["ADMIN_PASSWORD"]:
                session["admin_user"] = username
                _append_log(app, "管理员登录", f"{username} 登录后台", status="success")
                return redirect(url_for("dashboard"))

            _append_log(app, "管理员登录", f"登录失败: {username or 'unknown'}", status="failed")
            flash("管理员账号或密码错误", "error")
        return render_template("login.html", current_section="login")

    @app.post("/logout")
    def logout():
        user = session.pop("admin_user", None)
        if user:
            _append_log(app, "管理员退出", f"{user} 退出后台", status="success")
        return redirect(url_for("login"))

    @app.get("/dashboard")
    @_require_admin
    def dashboard():
        conn = _get_db(app)
        overview = _load_overview(conn, _load_applications(app))
        conn.close()
        return render_template("dashboard.html", current_section="dashboard", overview=overview)

    @app.get("/users")
    @_require_admin
    def users():
        conn = _get_db(app)
        users = conn.execute(
            "SELECT u.username, u.client_id, u.default_to, a.owner, a.balance "
            "FROM users u JOIN accounts a ON u.username=a.account_id "
            "ORDER BY u.username"
        ).fetchall()
        account_ids = [row[0] for row in conn.execute("SELECT account_id FROM accounts ORDER BY account_id").fetchall()]
        conn.close()
        return render_template(
            "users.html",
            current_section="users",
            users=users,
            account_ids=account_ids,
        )

    @app.post("/users/create")
    @_require_admin
    def users_create():
        form = request.form
        try:
            result = create_user_account(
                account_id=form.get("account_id", "").strip(),
                password=form.get("password", ""),
                pay_password=form.get("pay_password", ""),
                default_to=form.get("default_to", "").strip(),
                initial_balance=float(form.get("initial_balance", "0") or 0),
                owner=form.get("owner", "").strip() or None,
                config_path=app.config["CONFIG_PATH"],
                db_path=app.config["DB_PATH"],
            )
            _append_log(app, "新增用户", f"{result['account_id']} -> {result['client_id']}", status="success")
            flash(f"新增用户成功：{result['account_id']} / {result['client_id']}", "success")
        except Exception as exc:
            _append_log(app, "新增用户", str(exc), status="failed")
            flash(f"新增用户失败：{exc}", "error")
        return redirect(url_for("users"))

    @app.post("/users/delete/<account_id>")
    @_require_admin
    def users_delete(account_id: str):
        try:
            result = delete_user_account(
                account_id=account_id,
                config_path=app.config["CONFIG_PATH"],
                db_path=app.config["DB_PATH"],
            )
            _append_log(app, "删除用户", f"{result['account_id']} / {result['client_id']}", status="success")
            flash(f"删除用户成功：{account_id}", "success")
        except Exception as exc:
            _append_log(app, "删除用户", f"{account_id}: {exc}", status="failed")
            flash(f"删除用户失败：{exc}", "error")
        return redirect(url_for("users"))

    @app.get("/applications")
    @_require_admin
    def applications():
        conn = _get_db(app)
        account_ids = [row[0] for row in conn.execute("SELECT account_id FROM accounts ORDER BY account_id").fetchall()]
        conn.close()
        apps = _load_applications(app)
        pending = [item for item in apps if item["status"] == "pending"]
        history = [item for item in apps if item["status"] != "pending"]
        return render_template(
            "applications.html",
            current_section="applications",
            pending_apps=pending,
            history_apps=history,
            account_ids=account_ids,
        )

    @app.post("/applications/create")
    @_require_admin
    def applications_create():
        apps = _load_applications(app)
        app_id = secrets.token_hex(6)
        apps.append({
            "id": app_id,
            "account_id": request.form.get("account_id", "").strip(),
            "password": request.form.get("password", ""),
            "pay_password": request.form.get("pay_password", ""),
            "default_to": request.form.get("default_to", "").strip(),
            "owner": request.form.get("owner", "").strip(),
            "initial_balance": request.form.get("initial_balance", "0").strip(),
            "status": "pending",
            "created_at": _now_text(),
        })
        _save_applications(app, apps)
        _append_log(app, "开户申请", f"新增申请 {app_id}", status="success")
        flash("开户申请已加入待审核列表", "success")
        return redirect(url_for("applications"))

    @app.post("/applications/<app_id>/approve")
    @_require_admin
    def applications_approve(app_id: str):
        apps = _load_applications(app)
        item = next((entry for entry in apps if entry["id"] == app_id), None)
        if item is None:
            flash("找不到目标申请", "error")
            return redirect(url_for("applications"))

        try:
            result = create_user_account(
                account_id=item["account_id"],
                password=item["password"],
                pay_password=item.get("pay_password", ""),
                default_to=item.get("default_to", ""),
                initial_balance=float(item.get("initial_balance", "0") or 0),
                owner=item.get("owner") or item["account_id"],
                config_path=app.config["CONFIG_PATH"],
                db_path=app.config["DB_PATH"],
            )
            item["status"] = "approved"
            item["reviewed_at"] = _now_text()
            item["client_id"] = result["client_id"]
            item["client_port"] = result["client_port"]
            _save_applications(app, apps)
            _append_log(app, "开户审核", f"批准 {item['account_id']} -> {result['client_id']}", status="success")
            flash(f"开户审核通过：{item['account_id']}", "success")
        except Exception as exc:
            _append_log(app, "开户审核", f"{item['account_id']}: {exc}", status="failed")
            flash(f"开户审核失败：{exc}", "error")
        return redirect(url_for("applications"))

    @app.post("/applications/<app_id>/reject")
    @_require_admin
    def applications_reject(app_id: str):
        apps = _load_applications(app)
        item = next((entry for entry in apps if entry["id"] == app_id), None)
        if item is None:
            flash("找不到目标申请", "error")
            return redirect(url_for("applications"))

        item["status"] = "rejected"
        item["reviewed_at"] = _now_text()
        _save_applications(app, apps)
        _append_log(app, "开户审核", f"拒绝 {item['account_id']}", status="success")
        flash(f"已拒绝申请：{item['account_id']}", "success")
        return redirect(url_for("applications"))

    @app.get("/transactions")
    @_require_admin
    def transactions():
        conn = _get_db(app)
        rows = conn.execute(
            "SELECT ts, type, account_id, client_id, peer, amount, balance_after "
            "FROM transactions ORDER BY id DESC LIMIT 60"
        ).fetchall()
        conn.close()
        return render_template("transactions.html", current_section="transactions", rows=rows)

    @app.get("/risk")
    @_require_admin
    def risk():
        conn = _get_db(app)
        rows = _load_risk_rows(conn)
        conn.close()
        return render_template("risk.html", current_section="risk", rows=rows)

    @app.get("/logs")
    @_require_admin
    def logs_view():
        rows = _load_logs(app)
        return render_template("logs.html", current_section="logs", rows=rows)

    return app


def _ensure_storage(app: Flask) -> None:
    applications_path = Path(app.config["APPLICATIONS_PATH"])
    applications_path.parent.mkdir(parents=True, exist_ok=True)
    if not applications_path.exists():
        applications_path.write_text("[]\n", encoding="utf-8")

    log_path = Path(app.config["LOG_PATH"])
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if not log_path.exists():
        log_path.write_text("", encoding="utf-8")


def _require_admin(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("admin_user"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


def _get_db(app: Flask) -> sqlite3.Connection:
    conn = sqlite3.connect(app.config["DB_PATH"])
    conn.row_factory = sqlite3.Row
    return conn


def _load_applications(app: Flask) -> list[dict[str, Any]]:
    path = Path(app.config["APPLICATIONS_PATH"])
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_applications(app: Flask, items: list[dict[str, Any]]) -> None:
    path = Path(app.config["APPLICATIONS_PATH"])
    path.write_text(json.dumps(items, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _append_log(app: Flask, action: str, detail: str, status: str) -> None:
    entry = {
        "time": _now_text(),
        "operator": session.get("admin_user", app.config["ADMIN_USERNAME"]),
        "action": action,
        "detail": detail,
        "status": status,
    }
    with open(app.config["LOG_PATH"], "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _load_logs(app: Flask) -> list[dict[str, Any]]:
    path = Path(app.config["LOG_PATH"])
    rows: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return list(reversed(rows[-80:]))


def _load_overview(conn: sqlite3.Connection, applications: list[dict[str, Any]]) -> dict[str, Any]:
    registered_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    pending_apps = sum(1 for item in applications if item["status"] == "pending")
    today_txn_count = conn.execute(
        "SELECT COUNT(*) FROM transactions WHERE date(ts)=date('now', 'localtime')"
    ).fetchone()[0]
    risk_rows = _load_risk_rows(conn)
    return {
        "registered_users": registered_users,
        "pending_apps": pending_apps,
        "today_txn_count": today_txn_count,
        "risk_accounts": len(risk_rows),
        "risk_rows": risk_rows[:5],
    }


def _load_risk_rows(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT account_id, COUNT(*) AS txn_count, "
        "MAX(ABS(amount)) AS max_amount, SUM(ABS(amount)) AS total_amount "
        "FROM transactions "
        "WHERE date(ts)=date('now', 'localtime') "
        "GROUP BY account_id "
        "HAVING txn_count >= 5 OR max_amount >= 5000 OR total_amount >= 20000 "
        "ORDER BY max_amount DESC, txn_count DESC"
    ).fetchall()


def _now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", port=5090, debug=False)
