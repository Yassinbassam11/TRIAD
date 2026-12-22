"""Plain-language reason for every safeguard of a solved Plan (G-07). Fixed templates, numbers only, no LLM.

A reason is written only if the numbers show it. A safeguard that is not chosen gets the first of these facts that
is true:
  zero         its reduction is 0, so it cannot help;
  same_risk    another safeguard for the same risk was chosen (they are alternatives);
  over_budget  it costs more than the whole budget, or more than what is left after the chosen set;
  better_use   it would fit the budget alone, but the chosen set has a higher total reduction.
If none is true, the plan is not optimal and we raise an error instead of inventing a reason.
"""
from __future__ import annotations

from dataclasses import dataclass

from grc.optimizer.model import Plan, Reduction, Safeguard


class ExplainError(ValueError):
    """The plan does not match the safeguards, or no true reason exists."""


@dataclass(frozen=True)
class Explanation:
    safeguard_id: str
    risk_id: str
    chosen: bool
    kind: str      # chosen | zero | same_risk | over_budget | better_use
    text: str


def points(value: float) -> str:
    return f"{value:.2f}".rstrip("0").rstrip(".")


def per_100k(reduction: float, cost_egp: int) -> str:
    return points(reduction / cost_egp * 100_000)


def explain(plan: Plan, safeguards, reductions: list[Reduction]) -> list[Explanation]:
    """One Explanation per safeguard, in safeguard_id order."""
    by_red = {r.safeguard_id: r for r in reductions}
    by_sg = {s.safeguard_id: s for s in safeguards}
    unknown = sorted((set(plan.chosen) - set(by_sg)) | (set(by_sg) - set(by_red)))
    if unknown:
        raise ExplainError(f"plan or safeguards do not match the reductions: {', '.join(unknown)}")
    chosen_for_risk = {by_sg[i].risk_id: i for i in plan.chosen}
    out = []
    for sid in sorted(by_sg):
        sg, red = by_sg[sid], by_red[sid]
        out.append(_one(plan, sg, red, chosen_for_risk))
    return out


def _one(plan: Plan, sg: Safeguard, red: Reduction, chosen_for_risk: dict[str, str]) -> Explanation:
    cost = f"{sg.cost_egp:,} EGP"
    if sg.safeguard_id in plan.chosen:
        text = (f"Chosen: it lowers {sg.risk_id} from {points(red.score_before)} to {points(red.score_after)} "
                f"({points(red.reduction)} points) for {cost}, {per_100k(red.reduction, sg.cost_egp)} points per "
                f"100,000 EGP.")
        return Explanation(sg.safeguard_id, sg.risk_id, True, "chosen", text)
    if red.reduction == 0:
        text = f"Not chosen: it lowers {sg.risk_id} by 0 points{': ' + red.note if red.note else ''}."
        return Explanation(sg.safeguard_id, sg.risk_id, False, "zero", text)
    if sg.risk_id in chosen_for_risk:
        other = chosen_for_risk[sg.risk_id]
        text = f"Not chosen: {other} was chosen for the same risk {sg.risk_id}, and only one is taken per risk."
        return Explanation(sg.safeguard_id, sg.risk_id, False, "same_risk", text)
    if sg.cost_egp > plan.budget_egp:
        text = f"Not chosen: it costs {cost}, more than the whole budget of {plan.budget_egp:,} EGP."
        return Explanation(sg.safeguard_id, sg.risk_id, False, "over_budget", text)
    if sg.cost_egp > plan.budget_left_egp:
        if red.reduction < plan.total_reduction:
            text = (f"Not chosen: a better use of the budget exists. Alone it would give {points(red.reduction)} "
                    f"points for {cost}; the chosen set gives {points(plan.total_reduction)} points.")
            return Explanation(sg.safeguard_id, sg.risk_id, False, "better_use", text)
        text = f"Not chosen: it costs {cost}, but only {plan.budget_left_egp:,} EGP is left after the chosen set."
        return Explanation(sg.safeguard_id, sg.risk_id, False, "over_budget", text)
    raise ExplainError(f"{sg.safeguard_id}: nothing in the numbers explains why it was left out; is the plan optimal?")
