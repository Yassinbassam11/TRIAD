"""Data classes of the optimizer (G-07). Plain frozen dataclasses: nothing here decides anything."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Safeguard:
    """One thing HorusMart could buy or do to lower one risk. Several safeguards for the same risk are
    alternatives: the optimizer will pick at most one of them per risk."""
    safeguard_id: str
    name: str
    risk_id: str
    cost_egp: int            # whole Egyptian pounds, > 0
    likelihood_after: int    # 0-5, the likelihood of the risk once the safeguard is in place
    control_id: str | None = None   # the catalog control it implements, if any


@dataclass(frozen=True)
class Reduction:
    """What one safeguard does to its risk, scored with one method (see reduction.py)."""
    safeguard_id: str
    risk_id: str
    method: str
    likelihood_before: int
    likelihood_after: int
    score_before: float
    score_after: float
    reduction: float         # score_before - score_after, never below 0
    note: str = ""           # why the reduction is 0, when it is


@dataclass(frozen=True)
class Plan:
    """The answer of one optimizer run (filled by the solver in the next PR)."""
    budget_egp: int
    method: str
    chosen: tuple[Reduction, ...]
    total_cost_egp: int
    total_reduction: float
    budget_left_egp: int
