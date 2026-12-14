"""A-06 rules: a verified Red finding raises risk; only contained / remediated Blue outcomes lower residual risk."""
from __future__ import annotations

import copy
import json

import pytest
from grc.contracts import find_contracts_dir
from grc.risk.live import apply_finding, apply_incident, finding_assets, start
from grc.risk.scenarios import load_scenarios

pytestmark = pytest.mark.unit
EXAMPLES = find_contracts_dir() / "examples" / "valid"
SINGLE = json.loads((EXAMPLES / "finding_single.json").read_text(encoding="utf-8"))
CHAIN = json.loads((EXAMPLES / "finding_chain.json").read_text(encoding="utf-8"))
INCIDENT = json.loads((EXAMPLES / "incident.json").read_text(encoding="utf-8"))
SCENARIOS = load_scenarios()
AT = "2026-12-15T10:05:00Z"


def risk_of(asset_id: str) -> str:
    return next(s["risk_id"] for s in SCENARIOS["scenarios"] if s["asset_id"] == asset_id)


def incident(status: str, asset: str = "AST-MOBILE-API") -> dict:
    return {**copy.deepcopy(INCIDENT), "residual_status": status, "target_asset": asset}


def proven(asset: str) -> dict:
    """A verified single finding on `asset`."""
    return {**copy.deepcopy(SINGLE), "target_asset": asset, "exploit_status": "verified"}


def test_everything_starts_at_the_estimate():
    for live in start(SCENARIOS).values():
        assert live.inherent == live.residual == live.estimate


def test_verified_finding_sets_likelihood_to_5_with_its_source():
    rid = risk_of("AST-SHOP-WEB")
    state, changes = apply_finding(start(SCENARIOS), proven("AST-SHOP-WEB"), "evt-1", AT)
    assert (state[rid].inherent, state[rid].residual) == (5, 5)
    fid = SINGLE["finding_id"]
    assert {(c.field, c.after, c.source, c.source_id, c.event_id, c.at) for c in changes} == {
        ("inherent", 5, "finding", fid, "evt-1", AT), ("residual", 5, "finding", fid, "evt-1", AT)}
    assert all(c.before == state[rid].estimate for c in changes)
    others = [live for r, live in state.items() if r != rid]
    assert all(live.inherent == live.estimate for live in others)               # other assets untouched


@pytest.mark.parametrize("status", ["unverified", "rejected", "inconclusive"])
def test_only_verified_findings_count(status):
    state, changes = apply_finding(start(SCENARIOS), {**proven("AST-SHOP-WEB"), "exploit_status": status}, "e", AT)
    assert changes == [] and state == start(SCENARIOS)


def test_a_chain_raises_every_asset_in_its_verified_steps():
    chain = copy.deepcopy(CHAIN)
    chain["target_asset"] = "AST-SHOP-WEB"
    chain["chain_steps"][0]["target_asset"] = "AST-MOBILE-API"
    chain["chain_steps"].append({**chain["chain_steps"][-1], "target_asset": "AST-DC01", "verdict": "rejected"})
    assert finding_assets(chain) == {"AST-SHOP-WEB", "AST-MOBILE-API"}            # the rejected step does not count
    state, changes = apply_finding(start(SCENARIOS), chain, "evt-2", AT)
    assert {c.risk_id for c in changes} == {risk_of("AST-SHOP-WEB"), risk_of("AST-MOBILE-API")}
    assert "chain" in changes[0].reason
    assert state[risk_of("AST-DC01")].inherent == state[risk_of("AST-DC01")].estimate


def test_a_repeated_finding_changes_nothing_more():
    state, _ = apply_finding(start(SCENARIOS), proven("AST-SHOP-WEB"), "evt-1", AT)
    again, changes = apply_finding(state, proven("AST-SHOP-WEB"), "evt-9", AT)
    assert changes == [] and again == state


def test_contained_returns_residual_to_the_estimate_and_keeps_inherent():
    rid = risk_of("AST-MOBILE-API")
    state, _ = apply_finding(start(SCENARIOS), proven("AST-MOBILE-API"), "evt-1", AT)
    state, changes = apply_incident(state, incident("contained"), "evt-3", AT)
    assert (state[rid].inherent, state[rid].residual) == (5, state[rid].estimate)
    [change] = changes
    assert (change.field, change.before, change.after, change.source) == ("residual", 5, state[rid].estimate,
                                                                          "incident")


def test_remediated_lowers_residual_to_1():
    rid = risk_of("AST-MOBILE-API")
    state, _ = apply_finding(start(SCENARIOS), proven("AST-MOBILE-API"), "evt-1", AT)
    state, _ = apply_incident(state, incident("remediated"), "evt-3", AT)
    assert (state[rid].inherent, state[rid].residual) == (5, 1)


@pytest.mark.parametrize("status", ["open", "failed_containment", "monitoring", "false_positive", "accepted"])
def test_other_blue_outcomes_leave_residual_unchanged(status):
    state, _ = apply_finding(start(SCENARIOS), proven("AST-MOBILE-API"), "evt-1", AT)
    after, changes = apply_incident(state, incident(status), "evt-3", AT)
    assert changes == [] and after == state


def test_blue_never_raises_residual():
    """remediated (1), then a later 'contained' (back to estimate) must not push residual up again."""
    rid = risk_of("AST-MOBILE-API")
    state, _ = apply_finding(start(SCENARIOS), proven("AST-MOBILE-API"), "evt-1", AT)
    state, _ = apply_incident(state, incident("remediated"), "evt-3", AT)
    state, changes = apply_incident(state, incident("contained"), "evt-4", AT)
    assert changes == [] and state[rid].residual == 1


def test_a_new_finding_after_remediation_raises_it_again():
    rid = risk_of("AST-MOBILE-API")
    state, _ = apply_finding(start(SCENARIOS), proven("AST-MOBILE-API"), "evt-1", AT)
    state, _ = apply_incident(state, incident("remediated"), "evt-3", AT)
    state, changes = apply_finding(state, proven("AST-MOBILE-API"), "evt-5", AT)
    assert [(c.field, c.before, c.after) for c in changes] == [("residual", 1, 5)]   # inherent was already 5
    assert state[rid].residual == 5
