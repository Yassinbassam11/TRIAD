"""Tests for the optimizer's explanations and budget sweep (G-07, PR 3). Fixture: tests/data/safeguards_fixture.yaml.

Values by hand (ISO method, reduction in points; cost in EGP):
  SG-01 15 / 80,000 and SG-02 5 / 25,000 (both RSK-SHOP-WEB-001), SG-03 4 / 30,000, SG-04 8 / 120,000,
  SG-05 10 / 40,000, SG-06 0 / 5,000 (does not lower the likelihood).
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from grc.mapping.controls import load_controls
from grc.optimizer.explain import ExplainError, explain
from grc.optimizer.loader import load_safeguards
from grc.optimizer.reduction import reductions_for
from grc.optimizer.solver import solve
from grc.optimizer.sweep import default_budgets, sweep
from grc.risk.scenarios import load_scenarios

FIXTURE = Path(__file__).parent / "data" / "safeguards_fixture.yaml"
SCENARIOS = load_scenarios()
SAFEGUARDS = load_safeguards(FIXTURE, SCENARIOS, {c.control_id for c in load_controls()}).safeguards
REDUCTIONS = reductions_for(SAFEGUARDS, SCENARIOS, "iso27005_nist80030")


def reasons(budget: int) -> dict:
    plan = solve(SAFEGUARDS, REDUCTIONS, budget)
    return {e.safeguard_id: e for e in explain(plan, SAFEGUARDS, REDUCTIONS)}


@pytest.mark.unit
@pytest.mark.parametrize("budget", [0, 30_000, 100_000, 150_000, 400_000])
def test_every_safeguard_gets_exactly_one_reason_in_id_order(budget):
    found = reasons(budget)
    assert list(found) == [s.safeguard_id for s in SAFEGUARDS]
    plan = solve(SAFEGUARDS, REDUCTIONS, budget)
    assert {i for i, e in found.items() if e.chosen} == set(plan.chosen)


@pytest.mark.unit
def test_chosen_reason_has_the_right_numbers():
    sg2 = reasons(100_000)["SG-02"]   # 20 -> 15, 5 points, 25,000 EGP, 5 / 25,000 x 100,000 = 20
    assert sg2.kind == "chosen"
    assert sg2.text == ("Chosen: it lowers RSK-SHOP-WEB-001 from 20 to 15 (5 points) for 25,000 EGP, "
                        "20 points per 100,000 EGP.")


@pytest.mark.unit
def test_not_chosen_same_risk_is_true_by_hand():
    # Budget 100,000: SG-02 + SG-03 + SG-05 = 19 points (95,000). SG-01 (15 points, 80,000) alone gives less.
    e = reasons(100_000)["SG-01"]
    assert e.kind == "same_risk" and "SG-02 was chosen for the same risk RSK-SHOP-WEB-001" in e.text


@pytest.mark.unit
def test_not_chosen_over_the_whole_budget_is_true_by_hand():
    e = reasons(100_000)["SG-04"]    # costs 120,000 > budget 100,000
    assert e.kind == "over_budget"
    assert e.text == "Not chosen: it costs 120,000 EGP, more than the whole budget of 100,000 EGP."


@pytest.mark.unit
def test_not_chosen_zero_reduction_is_true_by_hand():
    e = reasons(100_000)["SG-06"]    # likelihood 3 stays 3: 0 points, even though 5,000 are left
    assert e.kind == "zero" and "by 0 points" in e.text and "is not lower than before (3)" in e.text


@pytest.mark.unit
def test_not_chosen_better_use_is_true_by_hand():
    # Budget 150,000: SG-01 + SG-03 + SG-05 = 29 points and nothing left. SG-04 alone fits (120,000) but gives 8 < 29.
    plan = solve(SAFEGUARDS, REDUCTIONS, 150_000)
    assert plan.chosen == ("SG-01", "SG-03", "SG-05") and plan.budget_left_egp == 0
    e = reasons(150_000)["SG-04"]
    assert e.kind == "better_use"
    assert e.text == ("Not chosen: a better use of the budget exists. Alone it would give 8 points for 120,000 EGP; "
                      "the chosen set gives 29 points.")


@pytest.mark.unit
def test_a_plan_that_is_not_optimal_is_not_explained_with_an_invented_reason():
    empty = replace(solve(SAFEGUARDS, REDUCTIONS, 150_000), chosen=(), total_cost_egp=0, total_reduction=0.0,
                    budget_left_egp=150_000)
    with pytest.raises(ExplainError, match="SG-01: nothing in the numbers explains"):
        explain(empty, SAFEGUARDS, REDUCTIONS)


@pytest.mark.unit
def test_same_input_gives_the_same_text():
    plan = solve(SAFEGUARDS, REDUCTIONS, 150_000)
    assert explain(plan, SAFEGUARDS, REDUCTIONS) == explain(plan, SAFEGUARDS, list(reversed(REDUCTIONS)))


@pytest.mark.unit
def test_default_budgets_by_hand():
    # Cheapest per risk: 25,000 + 30,000 + 120,000 + 40,000 + 5,000 = 220,000, so the step is 22,000.
    # Dearest per risk: 80,000 + 30,000 + 120,000 + 40,000 + 5,000 = 275,000.
    budgets = default_budgets(SAFEGUARDS)
    assert budgets[:3] == [0, 22_000, 44_000] and budgets[-2:] == [264_000, 275_000] and len(budgets) == 14
    assert default_budgets([]) == [0]


@pytest.mark.unit
def test_sweep_total_reduction_never_goes_down_when_the_budget_goes_up():
    rows = sweep(SAFEGUARDS, REDUCTIONS).rows
    assert [r.budget_egp for r in rows] == default_budgets(SAFEGUARDS)
    assert all(a.total_reduction <= b.total_reduction for a, b in zip(rows, rows[1:], strict=False))
    assert rows[0].chosen == () and rows[0].points_per_100k == 0
    assert all(r.total_cost_egp + r.budget_left_egp == r.budget_egp for r in rows)


@pytest.mark.unit
def test_sweep_finds_the_budgets_where_the_set_changes():
    result = sweep(SAFEGUARDS, REDUCTIONS, [150_000, 0, 30_000, 70_000, 30_000, 400_000])  # unsorted, one duplicate
    assert [r.budget_egp for r in result.rows] == [0, 30_000, 70_000, 150_000, 400_000]
    assert result.change_budgets == (30_000, 70_000, 150_000, 400_000)
    assert result.rows[2].points_per_100k == round(15 / 65_000 * 100_000, 2)   # SG-02 + SG-05: 15 points for 65,000


@pytest.mark.unit
def test_sweep_is_deterministic():
    assert sweep(SAFEGUARDS, REDUCTIONS) == sweep(tuple(reversed(SAFEGUARDS)), list(reversed(REDUCTIONS)))
