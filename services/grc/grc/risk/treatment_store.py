"""Where risk treatments are kept (A-08). Memory here; Postgres in pg_treatment_store.py, with the same methods.

change(risk_id, step) is the only way to modify a treatment: it holds the risk while `step` (propose or sign from
treatment.py) checks the rules and writes the audit entry, then saves the result. So two requests for the same
risk run one after the other, never both on the same old state.
"""
from __future__ import annotations

import threading
from collections.abc import Callable

from grc.risk.treatment import Treatment

Step = Callable[[Treatment], Treatment]


class UnknownRisk(KeyError):
    """No risk with this id in the register of scenarios (404)."""


class MemoryTreatmentStore:
    def __init__(self, risk_ids: list[str]) -> None:
        self._records = {rid: Treatment(rid, "assessed") for rid in risk_ids}  # every scenario is scored (A-05)
        self._lock = threading.Lock()

    def create_tables(self) -> None:
        """Nothing to create in memory; here so both stores have the same methods."""

    def all(self) -> list[Treatment]:
        with self._lock:
            return list(self._records.values())

    def change(self, risk_id: str, step: Step) -> Treatment:
        with self._lock:
            if risk_id not in self._records:
                raise UnknownRisk(risk_id)
            self._records[risk_id] = step(self._records[risk_id])  # if step raises, the old record stays
            return self._records[risk_id]
