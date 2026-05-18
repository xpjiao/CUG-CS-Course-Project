"""
app/transfer/transfer_types.py
对应 C++ app/transfer/TransferTypes.h
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum, auto


class TransferState(Enum):
    IDLE         = auto()
    PREPARING    = auto()
    AS_AUTH      = auto()
    TGS_TICKET   = auto()
    V_VERIFY     = auto()
    COMPLETED    = auto()
    FAILED       = auto()


@dataclass
class TransferRequest:
    config_path: str
    client_id:   str
    from_account: str
    to_account:   str
    amount:       str
    purpose:      str
    pay_password: str


@dataclass
class TransferResult:
    success:     bool  = False
    state:       TransferState = TransferState.IDLE
    error_code:  int   = 0
    txn_result:  int   = 0
    summary:     str   = ""
    detail:      str   = ""
    crypto_detail: dict = None

    def __post_init__(self):
        if self.crypto_detail is None:
            self.crypto_detail = {}
