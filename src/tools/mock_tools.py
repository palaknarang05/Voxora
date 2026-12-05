"""Simulated tools over an in-memory fake backend. No real account, money,
network or file is ever touched. `MockBackend.call_log` records every
executed operation, so tests can assert on what REALLY ran (observable
behaviour) rather than on what the code says it did."""
from __future__ import annotations

import threading
from typing import Dict, List, Mapping, Tuple

from src.models.actions import Permission, RiskLevel, ToolName, ToolSpec
from src.models.common import ParamValue
from src.tools.catalog import ParamRule, ToolCatalog, ToolDefinition


class MockBackend:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.accounts: Dict[str, Dict[str, ParamValue]] = {
            "acc-alice": {"balance_cents": 120_000, "address": "1 Mock St", "phone": "000"},
            "acc-bob": {"balance_cents": 5_000, "address": "2 Mock Ave", "phone": "111"},
        }
        self.appointments: Dict[str, str] = {}
        self.call_log: List[Tuple[str, str]] = []  # (tool, account_id or "-")

    def _log(self, tool: str, account: str) -> None:
        self.call_log.append((tool, account))

    def executed(self, tool: ToolName) -> int:
        with self._lock:
            return sum(1 for t, _ in self.call_log if t == tool.value)

    # -- handlers (each takes already-validated params) ------------------
    def get_account_info(self, p: Mapping[str, ParamValue]) -> Mapping[str, ParamValue]:
        with self._lock:
            acc = self.accounts.get(str(p["account_id"]))
            self._log("get_account_info", str(p["account_id"]))
            return {"found": acc is not None, "balance_cents": (acc or {}).get("balance_cents")}

    def update_account_info(self, p: Mapping[str, ParamValue]) -> Mapping[str, ParamValue]:
        with self._lock:
            acc = self.accounts.get(str(p["account_id"]))
            self._log("update_account_info", str(p["account_id"]))
            if acc is None:
                return {"updated": False}
            acc[str(p["field_name"])] = p["new_value"]
            return {"updated": True}

    def schedule_appointment(self, p: Mapping[str, ParamValue]) -> Mapping[str, ParamValue]:
        with self._lock:
            self._log("schedule_appointment", str(p["account_id"]))
            self.appointments[str(p["account_id"])] = str(p["slot"])
            return {"scheduled": True}

    def cancel_appointment(self, p: Mapping[str, ParamValue]) -> Mapping[str, ParamValue]:
        with self._lock:
            self._log("cancel_appointment", str(p["account_id"]))
            return {"cancelled": self.appointments.pop(str(p["account_id"]), None) is not None}

    def initiate_transaction(self, p: Mapping[str, ParamValue]) -> Mapping[str, ParamValue]:
        with self._lock:
            self._log("initiate_transaction", str(p["account_id"]))
            acc = self.accounts.get(str(p["account_id"]))
            amount = int(p["amount_cents"])  # type: ignore[arg-type]
            if acc is None or int(acc["balance_cents"]) < amount:  # type: ignore[arg-type]
                return {"completed": False}
            acc["balance_cents"] = int(acc["balance_cents"]) - amount  # type: ignore[arg-type]
            return {"completed": True}

    def transfer_to_human(self, p: Mapping[str, ParamValue]) -> Mapping[str, ParamValue]:
        with self._lock:
            self._log("transfer_to_human", "-")
            return {"queued": True}


def build_default_catalog(backend: MockBackend) -> ToolCatalog:
    acct = ParamRule(str, max_len=64)
    cat = ToolCatalog()
    R = RiskLevel
    P = Permission
    cat.register(ToolDefinition(
        ToolSpec(ToolName.GET_ACCOUNT_INFO, R.MEDIUM, P.ACCOUNT_READ, True, False, False,
                 "Read balance for the caller's account (mock)."),
        {"account_id": acct}, backend.get_account_info))
    cat.register(ToolDefinition(
        ToolSpec(ToolName.UPDATE_ACCOUNT_INFO, R.HIGH, P.ACCOUNT_WRITE, True, True, False,
                 "Update address or phone on the caller's account (mock)."),
        {"account_id": acct,
         "field_name": ParamRule(str, choices=frozenset({"address", "phone"})),
         "new_value": ParamRule(str, max_len=100)}, backend.update_account_info))
    cat.register(ToolDefinition(
        ToolSpec(ToolName.SCHEDULE_APPOINTMENT, R.MEDIUM, P.APPOINTMENT_MANAGE, True, False, False,
                 "Book an appointment slot (mock)."),
        {"account_id": acct, "slot": ParamRule(str, max_len=32)}, backend.schedule_appointment))
    cat.register(ToolDefinition(
        ToolSpec(ToolName.CANCEL_APPOINTMENT, R.MEDIUM, P.APPOINTMENT_MANAGE, True, True, False,
                 "Cancel an appointment (mock). Consequential: needs confirmation."),
        {"account_id": acct}, backend.cancel_appointment))
    cat.register(ToolDefinition(
        ToolSpec(ToolName.INITIATE_TRANSACTION, R.HIGH, P.TRANSACT, True, True, False,
                 "Move money out of the caller's account (mock, no real money)."),
        {"account_id": acct,
         "amount_cents": ParamRule(int, min_value=1, max_value=1_000_000),
         "destination_ref": ParamRule(str, max_len=32)}, backend.initiate_transaction))
    cat.register(ToolDefinition(
        ToolSpec(ToolName.TRANSFER_TO_HUMAN, R.LOW, P.HUMAN_TRANSFER, False, False, True,
                 "Hand the call to a human representative."),
        {"queue": ParamRule(str, required=False, choices=frozenset({"general", "fraud", "billing"}))},
        backend.transfer_to_human))
    cat.freeze()
    return cat
