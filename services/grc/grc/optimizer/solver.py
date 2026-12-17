"""The optimizer's solver (G-07, SRS M11-02): an exact dynamic programme for the grouped knapsack.

Grouped knapsack: the safeguards of one risk are alternatives, so at most one per risk is chosen. The goal is the
set with the most total risk reduction that costs no more than the budget. No LLM, no OR-Tools, no randomness.

How it works, in short:
  - costs are whole EGP; divide them (and the budget) by their greatest common divisor, so the table is small;
  - reductions become whole numbers (points x 100), so the sums are exact;
  - best[b] = the best choice that costs at most b; we go through the risks one by one and, for each risk, either
    take nothing or take one of its safeguards.
Tie-break, always the same: most total reduction, then the lower total cost, then the sorted safeguard ids that
come first alphabetically. (The last step stays correct inside the DP because two sets with the same cost are
never one the prefix of the other: every cost is above 0.)
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import reduce
from math import gcd

from grc.optimizer.model import Plan, Reduction

POINTS_SCALE = 100            # 12.5 risk points -> 1250
MAX_TABLE = 2_000_000         # most budget steps we allow, so a mistake cannot use all memory


class SolverError(ValueError):
    """The input cannot be solved (bad budget, missing reduction, table too big)."""


@dataclass(frozen=True)
class Item:
    safeguard_id: str
    risk_id: str
    cost: int       # whole EGP, > 0
    value: int      # reduction in points x 100, >= 0


def solve_items(items: list[Item], budget: int) -> tuple[int, int, tuple[str, ...]]:
    """(total value, total cost, sorted safeguard ids) of the best choice. Input order does not matter."""
    if isinstance(budget, bool) or not isinstance(budget, int) or budget < 0:
        raise SolverError(f"budget must be a whole number of EGP, 0 or more (got {budget!r})")
    groups: dict[str, list[Item]] = {}
    for item in sorted(items, key=lambda i: i.safeguard_id):
        groups.setdefault(item.risk_id, []).append(item)
    if not groups:
        return 0, 0, ()
    step = reduce(gcd, (i.cost for i in items))
    # More budget than the dearest choice of every risk added up can never be spent.
    usable = min(budget, sum(max(i.cost for i in g) for g in groups.values()))
    size = usable // step
    if size > MAX_TABLE:
        raise SolverError(f"budget needs {size} steps (limit {MAX_TABLE}); costs have no big common divisor")

    def key(entry):  # smaller is better
        return -entry[0], entry[1], entry[2]

    best = [(0, 0, ())] * (size + 1)         # best[b] = (value, cost, ids) for a cost of at most b steps
    for risk_id in sorted(groups):
        options = groups[risk_id]
        after = list(best)                   # taking nothing from this risk
        for b in range(size + 1):
            for item in options:
                c = item.cost // step
                if c <= b:
                    value, cost, ids = best[b - c]
                    candidate = (value + item.value, cost + item.cost, tuple(sorted(ids + (item.safeguard_id,))))
                    if key(candidate) < key(after[b]):
                        after[b] = candidate
        best = after
    return best[size]


def solve(safeguards, reductions: list[Reduction], budget_egp: int, method: str = "") -> Plan:
    """The best set of safeguards for this budget. `reductions` come from reduction.reductions_for()."""
    by_id = {r.safeguard_id: r for r in reductions}
    missing = sorted(s.safeguard_id for s in safeguards if s.safeguard_id not in by_id)
    if missing:
        raise SolverError(f"no reduction for {', '.join(missing)}")
    items = [Item(s.safeguard_id, s.risk_id, s.cost_egp, round(by_id[s.safeguard_id].reduction * POINTS_SCALE))
             for s in safeguards]
    value, cost, ids = solve_items(items, budget_egp)
    return Plan(budget_egp, method or (reductions[0].method if reductions else ""), ids, cost,
                value / POINTS_SCALE, budget_egp - cost)


__all__ = ["Item", "Plan", "SolverError", "solve", "solve_items"]
