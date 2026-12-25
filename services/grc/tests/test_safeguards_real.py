"""The real, synthetic safeguards file (data/horusmart/safeguards.yaml): it loads, covers every risk, gives the
optimizer exact answers (checked against brute force) and the committed evidence is what the script makes now."""
from __future__ import annotations

import importlib.util
import itertools
from pathlib import Path

import pytest
import yaml
from grc.mapping.controls import load_controls
from grc.optimizer.loader import SafeguardError, default_safeguards_path, load_safeguards
from grc.optimizer.reduction import reductions_for
from grc.optimizer.report import build_report
from grc.optimizer.solver import solve
from grc.risk.scenarios import default_scenarios_path, load_scenarios

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
FILE = ROOT / "data" / "horusmart" / "safeguards.yaml"
SCENARIOS = load_scenarios()
METHOD = "iso27005_nist80030"
LOADED = load_safeguards(FILE, SCENARIOS, {c.control_id for c in load_controls()})
REDUCTIONS = reductions_for(LOADED.safeguards, SCENARIOS, METHOD)


def test_the_file_is_where_the_optimizer_looks_and_loads_without_warnings():
    assert default_safeguards_path().resolve() == FILE.resolve()
    assert LOADED.warnings == () and len(LOADED.safeguards) == 14


def test_a_name_with_a_comma_is_kept_whole():
    names = {s.safeguard_id: s.name for s in LOADED.safeguards}
    assert names["SG-11"] == "SSH key login only, password login off"
    assert names["SG-02"].endswith("(a stop-gap, the code stays as it is)")


def test_an_unquoted_comma_in_a_name_is_refused(tmp_path):
    path = tmp_path / "safeguards.yaml"
    path.write_text("safeguards:\n  - {safeguard_id: SG-01, name: One layer, with tests, risk_id: RSK-SHOP-WEB-001, "
                    "cost_egp: 1000, likelihood_after: 1}\n", encoding="utf-8")
    with pytest.raises(SafeguardError, match="unknown field 'with tests'"):
        load_safeguards(path)


def test_it_says_it_is_synthetic():
    head = FILE.read_text(encoding="utf-8").split("safeguards_version")[0].lower()
    assert "synthetic" in head and "team assumption" in head and "not quotes from a supplier" in head


def test_every_risk_has_a_safeguard_and_every_safeguard_lowers_its_risk():
    risks = {s["risk_id"] for s in SCENARIOS["scenarios"]}
    assert {s.risk_id for s in LOADED.safeguards} == risks
    assert all(r.reduction > 0 and not r.note for r in REDUCTIONS)


def test_alternatives_for_one_risk_cost_more_only_if_they_reduce_more():
    """A dearer option that reduces no more would never be chosen: nothing for the optimizer to decide."""
    by_risk: dict[str, list] = {}
    for s, r in zip(LOADED.safeguards, REDUCTIONS, strict=True):
        by_risk.setdefault(s.risk_id, []).append((s.cost_egp, r.reduction))
    for risk, options in by_risk.items():
        options.sort()
        assert [c for c, _ in options] == sorted({c for c, _ in options}), risk                 # no equal costs
        assert [r for _, r in options] == sorted({r for _, r in options}), risk                  # strictly more


def test_costs_are_whole_pounds_in_a_plausible_range():
    assert all(isinstance(s.cost_egp, int) and 5_000 <= s.cost_egp <= 300_000 for s in LOADED.safeguards)


def brute_force(budget: int) -> tuple[int, tuple[str, ...]]:
    """Best total reduction (x100, exact) over every way to pick none or one safeguard per risk."""
    groups: dict[str, list] = {}
    for s, r in zip(LOADED.safeguards, REDUCTIONS, strict=True):
        groups.setdefault(s.risk_id, []).append((s, round(r.reduction * 100)))
    best = (0, 0, ())
    for picks in itertools.product(*[[None, *g] for g in groups.values()]):
        chosen = [p for p in picks if p]
        cost = sum(s.cost_egp for s, _ in chosen)
        if cost > budget:
            continue
        entry = (sum(v for _, v in chosen), cost, tuple(sorted(s.safeguard_id for s, _ in chosen)))
        if (-entry[0], entry[1], entry[2]) < (-best[0], best[1], best[2]):
            best = entry
    return best[0], best[2]


@pytest.mark.parametrize("budget", [0, 7_999, 8_000, 20_000, 29_800, 50_000, 100_000, 150_000, 200_000, 300_000,
                                    400_000, 785_000, 2_000_000])
def test_the_optimizer_matches_brute_force_on_the_real_file(budget):
    plan = solve(LOADED.safeguards, REDUCTIONS, budget, METHOD)
    value, ids = brute_force(budget)
    assert (round(plan.total_reduction * 100), plan.chosen) == (value, ids)
    assert plan.total_cost_egp <= budget


def test_the_answer_for_200000_is_what_the_report_says():
    report = build_report(FILE, SCENARIOS, 200_000, METHOD)
    assert [c["safeguard_id"] for c in report["chosen"]] == ["SG-01", "SG-09", "SG-11", "SG-14"]
    assert (report["total_cost_egp"], report["total_reduction"], report["budget_left_egp"]) == (200_000, 29, 0)


def test_a_bigger_budget_never_gives_a_smaller_reduction_and_the_set_changes_along_the_way():
    sweep = build_report(FILE, SCENARIOS, 100_000, METHOD, with_sweep=True)["sweep"]
    totals = [row["total_reduction"] for row in sweep]
    assert totals == sorted(totals) and totals[0] == 0 and totals[-1] > totals[1]
    assert len({tuple(row["chosen"]) for row in sweep}) > 5              # "change the budget, the set changes"
    assert all(row["total_cost_egp"] <= row["budget_egp"] for row in sweep)


def test_with_enough_money_every_risk_gets_its_best_safeguard():
    best = {}
    for s, r in zip(LOADED.safeguards, REDUCTIONS, strict=True):
        best[s.risk_id] = max(best.get(s.risk_id, 0), r.reduction)
    plan = solve(LOADED.safeguards, REDUCTIONS, 10_000_000, METHOD)
    assert plan.total_reduction == sum(best.values())


def test_the_file_is_refused_when_a_risk_is_wrong(tmp_path):
    data = yaml.safe_load(FILE.read_text(encoding="utf-8"))
    data["safeguards"][0]["risk_id"] = "RSK-NOPE-001"
    bad = tmp_path / "s.yaml"
    bad.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(SafeguardError, match="RSK-NOPE-001"):
        load_safeguards(bad, SCENARIOS, set())


# --- the evidence file --------------------------------------------------------------------------------------------

def load_script():
    spec = importlib.util.spec_from_file_location("optimizer_evidence", ROOT / "scripts" / "optimizer_evidence.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_committed_evidence_is_what_the_script_makes_now():
    script = load_script()
    evidence = next((ROOT / "docs" / "evidence" / "grc").glob("*_optimizer-sweep_safeguards.md"))
    fresh = script.render(evidence.name[:10], script.digest(FILE), script.digest(default_scenarios_path()))
    assert evidence.read_text(encoding="utf-8").replace("\r\n", "\n") == fresh, "run scripts/optimizer_evidence.py"


def test_the_evidence_says_it_is_synthetic_and_shows_the_key_numbers():
    script = load_script()
    text = script.render("2027-01-01", "aaa", "bbb")
    assert "**synthetic**" in text and "team assumption" in text
    assert "| 200,000 | SG-01, SG-09, SG-11, SG-14 | 200,000 | 29 | 14.5 | 0 |" in text
    assert "The chosen set changes at 19 of the 28 budgets" in text


def test_main_writes_the_file(tmp_path, capsys):
    out = tmp_path / "d" / "x.md"
    assert load_script().main(["--out", str(out), "--date", "2027-01-01"]) == 0
    assert "Date: 2027-01-01" in out.read_text(encoding="utf-8") and "wrote" in capsys.readouterr().out
