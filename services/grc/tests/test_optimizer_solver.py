"""Tests for the optimizer's grouped-knapsack solver (G-07, PR 2): it must match brute force."""
from __future__ import annotations

import itertools
import random
from pathlib import Path

import pytest
from grc.mapping.controls import load_controls
from grc.optimizer.loader import load_safeguards
from grc.optimizer.reduction import reductions_for
from grc.optimizer.solver import Item, SolverError, solve, solve_items
from grc.risk.scenarios import load_scenarios

FIXTURE = Path(__file__).parent / "data" / "safeguards_fixture.yaml"
SCENARIOS = load_scenarios()
SAFEGUARDS = load_safeguards(FIXTURE, SCENARIOS, {c.control_id for c in load_controls()}).safeguards
REDUCTIONS = reductions_for(SAFEGUARDS, SCENARIOS, "iso27005_nist80030")


def brute_force(items: list[Item], budget: int) -> tuple[int, int, tuple[str, ...]]:
    """Try every way to pick none or one safeguard per risk; same tie-break as the solver."""
    groups: dict[str, list[Item]] = {}
    for item in items:
        groups.setdefault(item.risk_id, []).append(item)
    best = (0, 0, ())
    for picks in itertools.product(*[[None, *g] for g in groups.values()]):
        chosen = [p for p in picks if p]
        cost = sum(p.cost for p in chosen)
        if cost > budget:
            continue
        entry = (sum(p.value for p in chosen), cost, tuple(sorted(p.safeguard_id for p in chosen)))
        if (-entry[0], entry[1], entry[2]) < (-best[0], best[1], best[2]):
            best = entry
    return best


def random_items(rng: random.Random) -> list[Item]:
    items = []
    for r in range(rng.randint(1, 5)):
        for _ in range(rng.randint(1, 3)):
            items.append(Item(f"SG-{len(items) + 1:02d}", f"RSK-{r}", rng.randint(1, 6) * rng.choice([1, 10, 500]),
                              rng.randint(0, 6) * 100))
    rng.shuffle(items)
    return items


@pytest.mark.unit
def test_solver_matches_brute_force_on_many_random_cases():
    rng = random.Random(20261217)  # noqa: S311 - fixed seed for test data, not security
    for _ in range(600):
        items = random_items(rng)
        budget = rng.choice([0, 1, 7, 10, 25, 100, 600, 3000, 9000])
        assert solve_items(items, budget) == brute_force(items, budget), (items, budget)


@pytest.mark.unit
def test_ties_are_broken_by_lower_cost_then_by_id():
    # Same reduction: the cheaper one wins; then, at the same cost, the lower id.
    cheap, dear = Item("SG-09", "R1", 10, 500), Item("SG-01", "R1", 20, 500)
    assert solve_items([dear, cheap], 20)[2] == ("SG-09",)
    a, b = Item("SG-02", "R1", 10, 500), Item("SG-03", "R2", 10, 500)
    assert solve_items([b, a], 10)[2] == ("SG-02",)   # budget fits one of the two, equal value and cost


@pytest.mark.unit
def test_budget_zero_chooses_nothing():
    assert solve_items([Item("SG-01", "R1", 10, 500)], 0) == (0, 0, ())


@pytest.mark.unit
def test_budget_above_everything_takes_the_best_of_each_risk():
    items = [Item("SG-01", "R1", 10, 300), Item("SG-02", "R1", 30, 900), Item("SG-03", "R2", 20, 400)]
    assert solve_items(items, 10**9) == (1300, 50, ("SG-02", "SG-03"))


@pytest.mark.unit
def test_a_safeguard_dearer_than_the_budget_is_never_chosen():
    items = [Item("SG-01", "R1", 100, 9000), Item("SG-02", "R2", 5, 100)]
    assert solve_items(items, 99) == (100, 5, ("SG-02",))


@pytest.mark.unit
def test_alternatives_of_one_risk_never_both_chosen():
    items = [Item("SG-01", "R1", 10, 500), Item("SG-02", "R1", 10, 500), Item("SG-03", "R1", 5, 400)]
    assert len(solve_items(items, 1000)[2]) == 1


@pytest.mark.unit
def test_empty_input_gives_an_empty_plan():
    assert solve_items([], 1000) == (0, 0, ())
    plan = solve([], [], 1000, "iso27005_nist80030")
    assert (plan.chosen, plan.total_cost_egp, plan.total_reduction, plan.budget_left_egp) == ((), 0, 0, 1000)


@pytest.mark.unit
@pytest.mark.parametrize("budget", [-1, 1.5, True, "100"])
def test_bad_budget_is_refused(budget):
    with pytest.raises(SolverError, match="budget must be a whole number"):
        solve_items([Item("SG-01", "R1", 10, 500)], budget)


@pytest.mark.unit
def test_too_big_table_is_refused():
    with pytest.raises(SolverError, match="limit"):
        solve_items([Item("SG-01", "R1", 1, 5), Item("SG-02", "R2", 3_000_000, 5)], 10**9)


@pytest.mark.unit
def test_same_input_twice_and_any_input_order_give_the_same_plan():
    first = solve(SAFEGUARDS, REDUCTIONS, 150_000)
    assert first == solve(SAFEGUARDS, REDUCTIONS, 150_000)
    assert first == solve(tuple(reversed(SAFEGUARDS)), list(reversed(REDUCTIONS)), 150_000)


@pytest.mark.unit
def test_plan_for_the_fixture_by_hand():
    # Reductions (ISO): SG-01 15 (80k), SG-02 5 (25k) both for the shop; SG-03 4: 2 x 4 = 8, after 1 x 4 = 4 (30k);
    # SG-04 8 (120k); SG-05 10 (40k); SG-06 0 (5k).
    plan = solve(SAFEGUARDS, REDUCTIONS, 150_000)
    assert plan.chosen == ("SG-01", "SG-03", "SG-05")          # 15 + 4 + 10 = 29 points for 150k
    assert (plan.total_cost_egp, plan.total_reduction, plan.budget_left_egp) == (150_000, 29.0, 0)
    assert plan.method == "iso27005_nist80030"


@pytest.mark.unit
def test_changing_the_budget_changes_the_set():
    sets = {b: solve(SAFEGUARDS, REDUCTIONS, b).chosen for b in (0, 30_000, 70_000, 150_000, 400_000)}
    assert sets[0] == () and sets[30_000] == ("SG-02",)              # 5 points; SG-03 would give only 4
    assert sets[70_000] == ("SG-02", "SG-05")                        # 15 points; SG-03 + SG-05 gives 14
    assert sets[400_000] == ("SG-01", "SG-03", "SG-04", "SG-05")     # the best of each risk, 37 points
    assert len(set(sets.values())) == 5


@pytest.mark.unit
def test_missing_reduction_is_refused():
    with pytest.raises(SolverError, match="no reduction for SG-01"):
        solve(SAFEGUARDS, [r for r in REDUCTIONS if r.safeguard_id != "SG-01"], 1000)
