"""A-06 rules: a verified Red finding raises risk; only contained / remediated Blue outcomes lower residual risk."""
from __future__ import annotations

import copy
import itertools
import json

import pytest
from grc.contracts import find_contracts_dir
from grc.risk.live import LiveRisk, apply_finding, apply_incident, finding_assets, start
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


@pytest.mark.parametrize("status", ["open", "failed_containment", "false_positive", "accepted"])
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
    again = {**proven("AST-MOBILE-API"), "verified_at": "2026-12-15T11:00:00.000Z"}   # verified after the fix
    state, changes = apply_finding(state, again, "evt-5", AT)
    assert [(c.field, c.before, c.after) for c in changes] == [("residual", 1, 5)]   # inherent was already 5
    assert state[rid].residual == 5


# Order (Hamza's review on #100): what happened first decides, not which event reached GRC first.
# The examples: finding verified 10:02:05.480, incident contained 10:04:25.320.
def envelope(kind: str, payload: dict, event_id: str, event_time: str) -> dict:
    return {"event_type": f"{kind}.created", "event_id": event_id, "event_time": event_time, "payload": payload}


FOUND = envelope("finding", proven("AST-MOBILE-API"), "evt-f", "2026-12-15T10:30:00.000Z")   # late: outbox retry
CONTAINED = envelope("incident", incident("contained"), "evt-i", "2026-12-15T10:04:25.400Z")


@pytest.mark.parametrize("order", [[FOUND, CONTAINED], [CONTAINED, FOUND]], ids=["finding-first", "incident-first"])
def test_arrival_order_does_not_change_the_result(order):
    rid = risk_of("AST-MOBILE-API")
    live = LiveRisk(SCENARIOS)
    live.replay(order)
    estimate = live.state[rid].estimate
    assert (live.state[rid].inherent, live.state[rid].residual) == (5, estimate)   # proven, but Blue contained it


def test_finding_verified_before_the_containment_only_raises_inherent():
    rid = risk_of("AST-MOBILE-API")
    state, _ = apply_incident(start(SCENARIOS), incident("contained"), "evt-i", AT)
    state, changes = apply_finding(state, proven("AST-MOBILE-API"), "evt-f", AT)
    assert [(c.field, c.after) for c in changes] == [("inherent", 5)]
    assert state[rid].residual == state[rid].estimate


def test_finding_verified_after_the_containment_raises_residual_too():
    rid = risk_of("AST-MOBILE-API")
    state, _ = apply_incident(start(SCENARIOS), incident("contained"), "evt-i", AT)
    later = {**proven("AST-MOBILE-API"), "verified_at": "2026-12-15T10:04:25.321Z"}   # 1 ms after containment
    state, _ = apply_finding(state, later, "evt-f", AT)
    assert state[rid].residual == 5


def test_without_verified_at_the_event_time_is_used():
    rid = risk_of("AST-MOBILE-API")
    state, _ = apply_incident(start(SCENARIOS), incident("contained"), "evt-i", AT)
    finding = proven("AST-MOBILE-API")
    finding.pop("verified_at")
    state, _ = apply_finding(state, finding, "evt-f", "2026-12-15T10:04:00.000Z")   # sent before containment
    assert state[rid].residual == state[rid].estimate
    state, _ = apply_finding(state, finding, "evt-g", "2026-12-15T10:05:00.000Z")   # sent after it
    assert state[rid].residual == 5


def test_remediation_time_is_the_recovery_time():
    rid = risk_of("AST-MOBILE-API")
    fixed = {**incident("remediated"), "recovered_at": "2026-12-15T12:00:00.000Z"}
    state, _ = apply_incident(start(SCENARIOS), fixed, "evt-i", AT)
    between = {**proven("AST-MOBILE-API"), "verified_at": "2026-12-15T11:00:00.000Z"}   # after contained_at
    state, _ = apply_finding(state, between, "evt-f", AT)
    assert state[rid].residual == 1                                                   # but before recovery


def test_an_older_incident_never_moves_the_containment_time_back():
    rid = risk_of("AST-MOBILE-API")
    new = {**incident("contained"), "contained_at": "2026-12-15T11:00:00.000Z"}
    state, _ = apply_incident(start(SCENARIOS), new, "evt-1", AT)
    state, _ = apply_incident(state, incident("contained"), "evt-2", AT)               # contained 10:04, arrives late
    between = {**proven("AST-MOBILE-API"), "verified_at": "2026-12-15T10:30:00.000Z"}
    state, _ = apply_finding(state, between, "evt-f", AT)
    assert state[rid].residual == state[rid].estimate


def test_same_millisecond_counts_as_contained():
    rid = risk_of("AST-MOBILE-API")
    state, _ = apply_incident(start(SCENARIOS), incident("contained"), "evt-i", AT)
    tie = {**proven("AST-MOBILE-API"), "verified_at": INCIDENT["contained_at"]}
    state, _ = apply_finding(state, tie, "evt-f", AT)
    assert state[rid].residual == state[rid].estimate                                # only "later" re-raises it


# The other direction: a proof arrives first and an OLDER Blue result arrives late. It must not lower the risk.
def at_time(kind: str, event_id: str, time: str) -> dict:
    if kind == "finding":
        return envelope("finding", {**proven("AST-MOBILE-API"), "verified_at": time}, event_id, time)
    return envelope("incident", {**incident("contained"), "contained_at": time}, event_id, time)


@pytest.mark.parametrize("order", list(itertools.permutations([0, 1, 2])), ids=str)
def test_a_late_older_containment_never_hides_a_newer_proof(order):
    events = [at_time("incident", "evt-c", "2026-12-15T10:20:00.000Z"),
              at_time("finding", "evt-a", "2026-12-15T10:30:00.000Z"),     # proven after the containment
              at_time("finding", "evt-b", "2026-12-15T10:10:00.000Z")]     # proven before it
    rid = risk_of("AST-MOBILE-API")
    live = LiveRisk(SCENARIOS)
    live.replay([events[i] for i in order])
    assert (live.state[rid].inherent, live.state[rid].residual) == (5, 5)


# "monitoring" = Blue's containment ended (rolled back or expired). D-036: residual goes back up to inherent, but only
# where this incident was holding it down.
def named(status: str, incident_id: str, asset: str = "AST-MOBILE-API") -> dict:
    return {**incident(status, asset), "incident_id": incident_id}


def held(asset: str = "AST-MOBILE-API"):
    """Proven (inherent 5, residual 5), then contained by INC-A (residual back to the estimate)."""
    state, _ = apply_finding(start(SCENARIOS), proven(asset), "evt-1", AT)
    state, _ = apply_incident(state, named("contained", "INC-A", asset), "evt-2", AT)
    return state, risk_of(asset)


def test_monitoring_puts_residual_back_to_inherent_when_the_containment_ended():
    state, rid = held()
    assert state[rid].residual == state[rid].estimate < 5
    state, changes = apply_incident(state, named("monitoring", "INC-A"), "evt-3", AT)
    assert (state[rid].inherent, state[rid].residual) == (5, 5)
    [change] = changes
    assert (change.field, change.before, change.after, change.source, change.source_id, change.event_id) == \
        ("residual", state[rid].estimate, 5, "incident", "INC-A", "evt-3")
    assert "containment ended" in change.reason
    assert state[rid].held_by is None and state[rid].lowered_at is None     # nothing holds it now


def test_monitoring_never_raises_inherent_and_a_second_one_changes_nothing():
    state, rid = held()
    state, _ = apply_incident(state, named("monitoring", "INC-A"), "evt-3", AT)
    again, changes = apply_incident(state, named("monitoring", "INC-A"), "evt-4", AT)
    assert changes == [] and again == state and again[rid].inherent == 5


def test_monitoring_leaves_a_fix_alone():
    state, rid = held()
    state, _ = apply_incident(state, named("remediated", "INC-A"), "evt-3", AT)    # fixed: residual 1
    state, changes = apply_incident(state, named("monitoring", "INC-A"), "evt-4", AT)
    assert changes == [] and state[rid].residual == 1


def test_monitoring_of_an_incident_that_held_nothing_changes_nothing():
    state, _ = apply_finding(start(SCENARIOS), proven("AST-MOBILE-API"), "evt-1", AT)
    after, changes = apply_incident(state, named("monitoring", "INC-X"), "evt-2", AT)
    assert changes == [] and after == state
    fresh, changes = apply_incident(start(SCENARIOS), named("monitoring", "INC-X"), "evt-3", AT)
    assert changes == [] and fresh == start(SCENARIOS)


def test_a_containment_that_lowered_nothing_does_not_hold_anything():
    """Remediated first (residual 1); a later contained incident lowers nothing, so its end changes nothing."""
    state, rid = held()
    state, _ = apply_incident(state, named("remediated", "INC-A"), "evt-3", AT)
    state, _ = apply_incident(state, named("contained", "INC-B"), "evt-4", AT)
    state, changes = apply_incident(state, named("monitoring", "INC-B"), "evt-5", AT)
    assert changes == [] and state[rid].residual == 1


def test_another_incident_still_holding_it_is_not_undone():
    state, rid = held()                                                            # INC-A holds it
    state, _ = apply_incident(state, named("contained", "INC-B"), "evt-3", AT)     # INC-B now holds it (same value)
    state, changes = apply_incident(state, named("monitoring", "INC-A"), "evt-4", AT)
    assert changes == [] and state[rid].residual == state[rid].estimate
    state, changes = apply_incident(state, named("monitoring", "INC-B"), "evt-5", AT)
    assert [(c.before, c.after) for c in changes] == [(state[rid].estimate, 5)]


def test_monitoring_only_touches_risks_on_its_own_asset():
    state, rid = held("AST-MOBILE-API")
    other = risk_of("AST-SHOP-WEB")
    state, _ = apply_finding(state, proven("AST-SHOP-WEB"), "evt-9", AT)
    state, _ = apply_incident(state, named("contained", "INC-W", "AST-SHOP-WEB"), "evt-10", AT)
    low = state[other].residual
    state, changes = apply_incident(state, named("monitoring", "INC-A"), "evt-11", AT)
    assert {c.risk_id for c in changes} == {rid} and state[other].residual == low


def test_a_stale_containment_does_not_hold_the_new_proof():
    """Verified again after the containment (10:05:00 beats nothing: the incident example is at 10:04:25), then an
    older 'contained' arrives late: it lowers nothing, so its end changes nothing."""
    state, _ = apply_finding(start(SCENARIOS), proven("AST-MOBILE-API"), "evt-1", AT)
    again = {**proven("AST-MOBILE-API"), "verified_at": "2026-12-15T11:00:00.000Z"}
    state, _ = apply_finding(state, again, "evt-2", AT)
    state, _ = apply_incident(state, named("contained", "INC-A"), "evt-3", AT)    # contained_at 10:04, before 11:00
    rid = risk_of("AST-MOBILE-API")
    assert state[rid].residual == 5
    state, changes = apply_incident(state, named("monitoring", "INC-A"), "evt-4", AT)
    assert changes == [] and state[rid].residual == 5


def test_after_the_end_of_a_containment_a_proof_from_before_it_counts_fully():
    """Nothing proven yet; contained, then it ended. Red's finding, verified before that containment, arrives late:
    nothing holds the risk any more, so residual goes to 5 as well (not only inherent)."""
    state, _ = apply_incident(start(SCENARIOS), named("contained", "INC-A"), "evt-1", AT)   # contained_at 10:04:25
    state, _ = apply_incident(state, named("monitoring", "INC-A"), "evt-2", AT)
    late = {**proven("AST-MOBILE-API"), "verified_at": "2026-12-15T09:00:00.000Z"}
    state, _ = apply_finding(state, late, "evt-3", AT)
    rid = risk_of("AST-MOBILE-API")
    assert (state[rid].inherent, state[rid].residual) == (5, 5)


def test_an_older_containment_that_is_stale_does_not_take_over_the_hold():
    """INC-A holds it. Red's finding (verified 10:03, before A's 10:04:25) raises inherent only. Then INC-B arrives
    late with contained_at 10:02, older than that proof: stale, so it holds nothing and A's end still counts."""
    state, rid = held_by_first_then_finding()
    older = {**named("contained", "INC-B"), "contained_at": "2026-12-15T10:02:00.000Z"}
    state, _ = apply_incident(state, older, "evt-4", AT)
    assert state[rid].held_by == "INC-A"
    state, changes = apply_incident(state, named("monitoring", "INC-A"), "evt-5", AT)
    assert [(c.before, c.after) for c in changes] == [(state[rid].estimate, 5)]


def held_by_first_then_finding():
    state, _ = apply_incident(start(SCENARIOS), named("contained", "INC-A"), "evt-1", AT)    # contained_at 10:04:25
    early = {**proven("AST-MOBILE-API"), "verified_at": "2026-12-15T10:03:00.000Z"}
    state, _ = apply_finding(state, early, "evt-2", AT)                                      # inherent 5 only
    rid = risk_of("AST-MOBILE-API")
    assert (state[rid].inherent, state[rid].residual) == (5, state[rid].estimate)
    return state, rid


def test_monitoring_for_another_asset_does_not_touch_this_one():
    """The same incident_id arriving with a different target asset must not release the first asset's risk."""
    state, rid = held()
    state, changes = apply_incident(state, named("monitoring", "INC-A", "AST-SHOP-WEB"), "evt-3", AT)
    assert changes == [] and state[rid].residual == state[rid].estimate


def test_replaying_stored_events_gives_the_same_result():
    events = [envelope("finding", proven("AST-MOBILE-API"), "evt-1", AT),
              envelope("incident", named("contained", "INC-A"), "evt-2", AT),
              envelope("incident", named("monitoring", "INC-A"), "evt-3", AT)]
    live = LiveRisk(SCENARIOS)
    assert live.replay(events) == 4          # finding: inherent and residual; contained; monitoring
    rid = risk_of("AST-MOBILE-API")
    assert live.state[rid].residual == 5
    estimate = live.state[rid].estimate
    assert [(c.field, c.after) for c in live.history] == [("inherent", 5), ("residual", 5), ("residual", estimate),
                                                          ("residual", 5)]
