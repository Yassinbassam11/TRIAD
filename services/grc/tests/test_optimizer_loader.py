"""Tests for the optimizer's safeguard loader and risk reduction (G-07, PR 1).

Fixture: tests/data/safeguards_fixture.yaml (synthetic, test only).
"""
from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml
from grc.mapping.controls import load_controls
from grc.optimizer.loader import SafeguardError, load_safeguards
from grc.optimizer.reduction import reduction_for, reductions_for
from grc.risk.methods import METHODS
from grc.risk.scenarios import load_scenarios

FIXTURE = Path(__file__).parent / "data" / "safeguards_fixture.yaml"
RAW = yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))
SCENARIOS = load_scenarios()
CONTROL_IDS = {c.control_id for c in load_controls()}
ISO = METHODS["iso27005_nist80030"]


def load_changed(tmp_path, change):
    data = copy.deepcopy(RAW)
    change(data["safeguards"])
    path = tmp_path / "safeguards.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return load_safeguards(path, SCENARIOS, CONTROL_IDS)


@pytest.mark.unit
def test_valid_file_loads_sorted_by_id_with_a_warning_for_the_one_that_does_not_help():
    loaded = load_safeguards(FIXTURE, SCENARIOS, CONTROL_IDS)
    assert [s.safeguard_id for s in loaded.safeguards] == ["SG-01", "SG-02", "SG-03", "SG-04", "SG-05", "SG-06"]
    assert loaded.safeguards[0].control_id == "CTL-ACC-03" and loaded.safeguards[1].control_id is None
    assert loaded.warnings == ("SG-06: likelihood_after 3 does not lower the estimate 3: reduction will be 0",)


@pytest.mark.unit
def test_several_safeguards_for_one_risk_are_alternatives_and_allowed():
    loaded = load_safeguards(FIXTURE, SCENARIOS, CONTROL_IDS)
    assert [s.safeguard_id for s in loaded.safeguards if s.risk_id == "RSK-SHOP-WEB-001"] == ["SG-01", "SG-02"]


@pytest.mark.unit
@pytest.mark.parametrize("change,message", [
    (lambda s: s[1].update(safeguard_id="SG-03"), "SG-03: safeguard_id is used twice"),
    (lambda s: s[0].update(safeguard_id="X1"), "safeguard_id must look like SG-01"),
    (lambda s: s[0].update(name=" "), "name is empty"),
    (lambda s: s[0].update(risk_id="RSK-NOPE-001"), "risk_id 'RSK-NOPE-001' is not in risks.yaml"),
    (lambda s: s[0].update(cost_egp=0), "cost_egp must be a whole number of pounds above 0"),
    (lambda s: s[0].update(cost_egp=-5), "cost_egp must be a whole number of pounds above 0"),
    (lambda s: s[0].update(cost_egp=1000.5), "cost_egp must be a whole number of pounds above 0"),
    (lambda s: s[0].update(cost_egp=True), "cost_egp must be a whole number of pounds above 0"),
    (lambda s: s[0].update(likelihood_after=6), "likelihood_after must be a whole number 0-5"),
    (lambda s: s[0].update(likelihood_after="low"), "likelihood_after must be a whole number 0-5"),
    (lambda s: s[0].update(control_id="CTL-NOPE-99"), "control_id 'CTL-NOPE-99' is not in controls.yaml"),
    (lambda s: s.clear(), "no safeguards"),
])
def test_each_broken_rule_is_refused_with_a_clear_message(tmp_path, change, message):
    with pytest.raises(SafeguardError, match=message):
        load_changed(tmp_path, change)


@pytest.mark.unit
def test_all_problems_are_reported_at_once(tmp_path):
    def change(s):
        s[0].update(cost_egp=0, likelihood_after=9)
    with pytest.raises(SafeguardError) as error:
        load_changed(tmp_path, change)
    assert "cost_egp" in str(error.value) and "likelihood_after" in str(error.value)


@pytest.mark.unit
def test_iso_reduction_by_hand():
    by_id = {s.safeguard_id: s for s in load_safeguards(FIXTURE, SCENARIOS, CONTROL_IDS).safeguards}
    # RSK-SHOP-WEB-001: likelihood 4, worst impact 5 -> 20. After likelihood 1 -> 5, after 3 -> 15.
    r1 = reduction_for(by_id["SG-01"], SCENARIOS, ISO)
    assert (r1.score_before, r1.score_after, r1.reduction, r1.note) == (20, 5, 15, "")
    assert reduction_for(by_id["SG-02"], SCENARIOS, ISO).reduction == 5
    # RSK-MOBILE-API-001: 4 x 4 = 16; after 2 -> 8. RSK-DC01-001: 3 x 5 = 15; after 1 -> 5.
    assert reduction_for(by_id["SG-04"], SCENARIOS, ISO).reduction == 8
    assert reduction_for(by_id["SG-05"], SCENARIOS, ISO).reduction == 10


@pytest.mark.unit
def test_safeguard_that_does_not_lower_the_likelihood_gets_zero_and_a_note():
    sg6 = next(s for s in load_safeguards(FIXTURE, SCENARIOS, CONTROL_IDS).safeguards if s.safeguard_id == "SG-06")
    r = reduction_for(sg6, SCENARIOS, ISO)
    assert r.reduction == 0 and "not lower" in r.note


@pytest.mark.unit
def test_a_higher_likelihood_after_never_gives_a_negative_reduction(tmp_path):
    loaded = load_changed(tmp_path, lambda s: s[1].update(likelihood_after=5))  # s[1] is SG-01 (estimate 4)
    sg1 = next(s for s in loaded.safeguards if s.safeguard_id == "SG-01")
    assert reduction_for(sg1, SCENARIOS, ISO).reduction == 0


@pytest.mark.unit
def test_other_likelihood_before_can_be_passed_in():
    sg1 = load_safeguards(FIXTURE, SCENARIOS, CONTROL_IDS).safeguards[0]
    r = reduction_for(sg1, SCENARIOS, ISO, likelihood_before=5)  # for example the live residual: 5 x 5 = 25 -> 5
    assert (r.likelihood_before, r.score_before, r.reduction) == (5, 25, 20)


@pytest.mark.unit
@pytest.mark.parametrize("method", sorted(METHODS))
def test_reduction_works_with_every_registered_method(method):
    loaded = load_safeguards(FIXTURE, SCENARIOS, CONTROL_IDS)
    results = reductions_for(loaded.safeguards, SCENARIOS, method)
    assert len(results) == 6 and all(r.method == method and r.reduction >= 0 for r in results)
    if method == "octave_allegro":  # the score uses impact only, so a lower likelihood changes nothing
        assert all(r.reduction == 0 for r in results)
        assert "does not lower the score" in next(r for r in results if r.safeguard_id == "SG-01").note


@pytest.mark.unit
def test_order_is_by_safeguard_id_whatever_the_input_order():
    safeguards = load_safeguards(FIXTURE, SCENARIOS, CONTROL_IDS).safeguards
    forward = reductions_for(safeguards, SCENARIOS, "iso27005_nist80030")
    backward = reductions_for(tuple(reversed(safeguards)), SCENARIOS, "iso27005_nist80030")
    assert forward == backward and [r.safeguard_id for r in forward] == sorted(r.safeguard_id for r in forward)
