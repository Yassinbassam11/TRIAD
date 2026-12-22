"""Run the solver over a list of budgets (G-07): the demo "change the budget, the set changes". Numbers only."""
from __future__ import annotations

from dataclasses import dataclass

from grc.optimizer.solver import solve

STEPS = 10   # the default list has a step of 1/10 of the cheapest way to treat every risk


@dataclass(frozen=True)
class SweepRow:
    budget_egp: int
    chosen: tuple[str, ...]
    total_cost_egp: int
    budget_left_egp: int
    total_reduction: float
    points_per_100k: float      # total reduction per 100,000 EGP spent; 0 when nothing is spent


@dataclass(frozen=True)
class Sweep:
    rows: tuple[SweepRow, ...]               # sorted by budget
    change_budgets: tuple[int, ...]          # budgets where the chosen set differs from the row before


def default_budgets(safeguards) -> list[int]:
    """0, then steps of 10 percent of the sum of the cheapest option per risk, up to the sum of the dearest per risk."""
    by_risk: dict[str, list[int]] = {}
    for s in safeguards:
        by_risk.setdefault(s.risk_id, []).append(s.cost_egp)
    if not by_risk:
        return [0]
    cheapest = sum(min(c) for c in by_risk.values())
    dearest = sum(max(c) for c in by_risk.values())
    step = max(1, cheapest // STEPS)
    return sorted({*range(0, dearest, step), dearest})


def sweep(safeguards, reductions, budgets: list[int] | None = None, method: str = "") -> Sweep:
    """One solved row per budget (duplicates dropped, lowest first) and the budgets where the set changes."""
    budgets = sorted(set(default_budgets(safeguards) if budgets is None else budgets))
    rows = []
    for budget in budgets:
        plan = solve(safeguards, reductions, budget, method)
        ratio = plan.total_reduction / plan.total_cost_egp * 100_000 if plan.total_cost_egp else 0.0
        rows.append(SweepRow(budget, plan.chosen, plan.total_cost_egp, plan.budget_left_egp, plan.total_reduction,
                             round(ratio, 2)))
    changes = tuple(b.budget_egp for a, b in zip(rows, rows[1:], strict=False) if a.chosen != b.chosen)
    return Sweep(tuple(rows), changes)
