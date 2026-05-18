"""
app/transfer/transfer_orchestrator.py
对应 C++ app/transfer/TransferOrchestrator.cpp

在后台线程中执行三阶段转账，通过回调通知 UI 进度和结果。
"""
from __future__ import annotations
import threading
import sys, os

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from app.transfer.transfer_types import TransferRequest, TransferResult, TransferState
from client.client_core import run_transfer as _core_run_transfer
from typing import Callable, Optional

ProgressFunc = Callable[[TransferState, str], None]
FinishedFunc = Callable[[TransferResult], None]


class TransferOrchestrator:
    """
    异步转账编排器：
      start_transfer() → 后台线程执行 → on_progress 回调 → on_finished 回调
    """

    def __init__(
        self,
        on_progress: Optional[ProgressFunc] = None,
        on_finished: Optional[FinishedFunc] = None,
    ):
        self._on_progress = on_progress
        self._on_finished = on_finished
        self._thread: Optional[threading.Thread] = None

    def start_transfer(self, request: TransferRequest):
        """启动后台转账线程（非阻塞）"""
        if self._thread and self._thread.is_alive():
            return  # 已有进行中的转账
        self._thread = threading.Thread(
            target=self._run, args=(request,), daemon=True
        )
        self._thread.start()

    def _report_progress(self, state: TransferState, msg: str):
        if self._on_progress:
            self._on_progress(state, msg)

    def _run(self, req: TransferRequest):
        self._report_progress(TransferState.PREPARING, "准备转账请求...")
        trace_log: list[str] = []

        def trace_fn(msg: str):
            trace_log.append(msg)
            # 根据消息推断当前阶段
            if "[AS]" in msg:
                self._report_progress(TransferState.AS_AUTH, msg.strip())
            elif "[TGS]" in msg:
                self._report_progress(TransferState.TGS_TICKET, msg.strip())
            elif "[V]" in msg:
                self._report_progress(TransferState.V_VERIFY, msg.strip())

        try:
            core_result = _core_run_transfer(
                config_path=req.config_path,
                client_id=req.client_id,
                from_account=req.from_account,
                to_account=req.to_account,
                amount=req.amount,
                purpose=req.purpose,
                pay_password=req.pay_password,
                trace_fn=trace_fn,
            )
            result = TransferResult(
                success=core_result.success,
                state=TransferState.COMPLETED if core_result.success else TransferState.FAILED,
                error_code=core_result.error_code,
                txn_result=core_result.txn_result,
                summary=core_result.summary,
                detail=core_result.detail,
                crypto_detail=core_result.crypto_detail,
            )
        except Exception as e:
            result = TransferResult(
                success=False,
                state=TransferState.FAILED,
                summary="转账执行异常",
                detail=str(e),
            )

        if self._on_finished:
            self._on_finished(result)
