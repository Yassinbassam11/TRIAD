"""Risk reduction of one safeguard (G-07). No new maths: the method the analyst picked scores the same scenario twice.

    reduction = score(scenario with the likelihood before) - score(scenario with likelihood_after)

The impact stays the same: a safeguard here lowers how likely the attack is, not how much it costs.
"before" is the estimate in risks.yaml unless the caller passes another likelihood (for example the live residual).
"""
from __future__ import annotations

from grc.optimizer.model import Reduction, Safeguard
from grc.risk.methods import METHODS, RiskMethod


def scenario_of(risk_id: str, scenarios: dict) -> dict:
    for scenario in scenarios["scenarios"]:
        if scenario["risk_id"] == risk_id:
            return scenario
    raise KeyError(f"no risk scenario {risk_id}")


def reduction_for(safeguard: Safeguard, scenarios: dict, method: RiskMethod,
                  likelihood_before: int | None = None) -> Reduction:
    """The reduction of one safeguard. A safeguard that does not lower the likelihood gets 0 and a note."""
    scenario = scenario_of(safeguard.risk_id, scenarios)
    before = scenario["likelihood"] if likelihood_before is None else likelihood_before
    areas = scenarios["impact_areas"]
    score_before = method.score({**scenario, "likelihood": before}, areas).score
    score_after = method.score({**scenario, "likelihood": safeguard.likelihood_after}, areas).score
    note = ""
    if safeguard.likelihood_after >= before:
        note = f"likelihood after ({safeguard.likelihood_after}) is not lower than before ({before})"
    elif score_after >= score_before:
        note = f"{method.name} does not lower the score when only the likelihood changes"
    return Reduction(safeguard.safeguard_id, safeguard.risk_id, method.name, before, safeguard.likelihood_after,
                     score_before, score_after, max(0, score_before - score_after), note)


def reductions_for(safeguards, scenarios: dict, method: RiskMethod | str,
                   likelihood_before: dict[str, int] | None = None) -> list[Reduction]:
    """Reduction of every safeguard, in safeguard_id order (the same input always gives the same list)."""
    method = METHODS[method] if isinstance(method, str) else method
    before = likelihood_before or {}
    return [reduction_for(s, scenarios, method, before.get(s.risk_id))
            for s in sorted(safeguards, key=lambda s: s.safeguard_id)]
