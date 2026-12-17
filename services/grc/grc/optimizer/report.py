"""One optimizer run as a plain dict (G-07): the API and the command line both print this, so they cannot differ."""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from grc.optimizer.explain import explain, per_100k
from grc.optimizer.loader import load_safeguards
from grc.optimizer.reduction import reductions_for
from grc.optimizer.solver import solve
from grc.optimizer.sweep import sweep as run_sweep
from grc.risk.engine import chosen_method


def build_report(path: Path, scenarios: dict, budget_egp: int, method: str | None = None, before: str = "estimate",
                 live_likelihood: dict[str, int] | None = None, with_sweep: bool = False) -> dict:
    """Load the safeguards, solve for this budget and explain. Raises MethodError, SafeguardError or SolverError.

    before="estimate": the likelihood in risks.yaml. before="live": `live_likelihood` (risk_id -> residual likelihood).
    """
    method_name = chosen_method(method).name
    loaded = load_safeguards(path, scenarios)
    start = live_likelihood if before == "live" else None
    reductions = reductions_for(loaded.safeguards, scenarios, method_name, start)
    plan = solve(loaded.safeguards, reductions, budget_egp, method_name)
    by_sg = {s.safeguard_id: s for s in loaded.safeguards}
    by_red = {r.safeguard_id: r for r in reductions}
    chosen = [{"safeguard_id": i, "name": by_sg[i].name, "risk_id": by_sg[i].risk_id, "control_id": by_sg[i].control_id,
               "cost_egp": by_sg[i].cost_egp, "score_before": by_red[i].score_before,
               "score_after": by_red[i].score_after, "reduction": by_red[i].reduction,
               "points_per_100k": float(per_100k(by_red[i].reduction, by_sg[i].cost_egp))} for i in plan.chosen]
    report = {"method": method_name, "before": before, "budget_egp": budget_egp, "chosen": chosen,
              "total_cost_egp": plan.total_cost_egp, "budget_left_egp": plan.budget_left_egp,
              "total_reduction": plan.total_reduction,
              "points_per_100k": round(plan.total_reduction / plan.total_cost_egp * 100_000, 2)
              if plan.total_cost_egp else 0.0,
              "reasons": [asdict(e) for e in explain(plan, loaded.safeguards, reductions)],
              "warnings": list(loaded.warnings)}
    if with_sweep:
        result = run_sweep(loaded.safeguards, reductions, method=method_name)
        report["sweep"] = [asdict(r) | {"chosen": list(r.chosen)} for r in result.rows]
        report["change_budgets"] = list(result.change_budgets)
    return report
