from __future__ import annotations

from typing import Any

from app.services.bank_query_service import BankQueryService


class AdminRemoteService(BankQueryService):
    def __init__(self, config_path: str, *, admin_username: str = "admin", admin_password: str = "admin123"):
        super().__init__(config_path)
        self.admin_username = admin_username
        self.admin_password = admin_password
        self._admin_token = ""

    def authenticate(self, username: str, password: str) -> bool:
        payload = self._request({"action": "admin_login", "username": username, "password": password})
        if not payload.get("ok"):
            self._admin_token = ""
            return False
        self._admin_token = str(payload.get("admin_token") or "")
        self.admin_username = username
        return bool(self._admin_token)

    def list_users(self) -> list[dict[str, Any]]:
        return self._admin_call("admin_list_users")

    def list_account_ids(self) -> list[str]:
        return self._admin_call("admin_list_account_ids")

    def create_user(self, **payload: Any) -> dict[str, Any]:
        return self._admin_call("admin_create_user", **payload)

    def delete_user(self, account_id: str, operator: str | None = None) -> dict[str, Any]:
        return self._admin_call("admin_delete_user", account_id=account_id, operator=operator)

    def list_applications(self) -> list[dict[str, Any]]:
        return self._admin_call("admin_list_applications")

    def create_application(self, **payload: Any) -> dict[str, Any]:
        return self._admin_call("admin_create_application", **payload)

    def approve_application(self, app_id: str, operator: str | None = None) -> dict[str, Any]:
        return self._admin_call("admin_approve_application", app_id=app_id, operator=operator)

    def reject_application(self, app_id: str, operator: str | None = None) -> dict[str, Any]:
        return self._admin_call("admin_reject_application", app_id=app_id, operator=operator)

    def list_transactions(self, limit: int = 60) -> list[dict[str, Any]]:
        return self._admin_call("admin_list_transactions", limit=limit)

    def list_risk_rows(self) -> list[dict[str, Any]]:
        return self._admin_call("admin_list_risk_rows")

    def list_logs(self, limit: int = 80) -> list[dict[str, Any]]:
        return self._admin_call("admin_list_logs", limit=limit)

    def load_overview(self) -> dict[str, Any]:
        return self._admin_call("admin_load_overview")

    def counter_deposit(
        self,
        account_id: str,
        amount: float,
        remark: str = "",
        operator: str | None = None,
    ) -> dict[str, Any]:
        return self._admin_call(
            "admin_counter_deposit",
            account_id=account_id,
            amount=amount,
            remark=remark,
            operator=operator,
        )

    def counter_withdraw(
        self,
        account_id: str,
        amount: float,
        remark: str = "",
        operator: str | None = None,
    ) -> dict[str, Any]:
        return self._admin_call(
            "admin_counter_withdraw",
            account_id=account_id,
            amount=amount,
            remark=remark,
            operator=operator,
        )

    def append_log(self, action: str, detail: str, *, status: str, operator: str | None = None) -> None:
        self._admin_call("admin_append_log", action_name=action, detail=detail, status=status, operator=operator)

    def _admin_call(self, action: str, **payload: Any) -> Any:
        response = self._request({"action": action, "admin_token": self._admin_token, **payload})
        if not response.get("ok"):
            raise ValueError(response.get("error", f"管理员操作失败: {action}"))
        return response.get("data")