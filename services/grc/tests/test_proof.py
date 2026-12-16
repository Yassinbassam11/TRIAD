"""A-12 step 1: a Policy-to-Proof test request for one control on one asset."""
from __future__ import annotations

import copy
import json
from dataclasses import replace

import pytest
import yaml
from grc.contracts import find_contracts_dir
from grc.mapping.controls import load_controls
from grc.proof import ProofError, build_request, load_plans, proof_status

pytestmark = pytest.mark.unit
CONTROLS = load_controls()
PLANS = load_plans(CONTROLS)
ACC03 = next(c for c in CONTROLS if c.control_id == "CTL-ACC-03")


def write(tmp_path, plans: list[dict]):
    path = tmp_path / "control_tests.yaml"
    path.write_text(yaml.safe_dump({"plans_version": 1, "plans": plans}), encoding="utf-8")
    return path


GOOD = {"control_id": "CTL-ACC-03", "assets": ["AST-MOBILE-API"], "cwe_ids": ["CWE-639"],
        "mitre_technique_id": "T1190", "attempt": "ask for another user's object", "pass_when": "refused"}


def test_real_plan_gives_a_proposed_request_for_the_demo_control():
    request = build_request(ACC03, PLANS["CTL-ACC-03"], "AST-MOBILE-API")
    assert request.request_id == "PTP-CTL-ACC-03-AST-MOBILE-API"
    assert (request.status, request.provenance) == ("proposed", "deterministic")       # a human approves later
    assert (request.cwe_ids, request.mitre_technique_id) == (("CWE-639",), "T1190")      # matches Red's BOLA finding
    assert "CTL-ACC-03 is partial on AST-MOBILE-API" in request.reason


def test_asset_the_plan_does_not_name_is_refused():
    # AST-SHOP-WEB is covered by CTL-ACC-03, but the plan only names AST-MOBILE-API
    with pytest.raises(ProofError, match="no test plan for AST-SHOP-WEB"):
        build_request(ACC03, PLANS["CTL-ACC-03"], "AST-SHOP-WEB")


def test_planned_control_is_a_gap_not_a_test():
    with pytest.raises(ProofError, match="only planned"):
        build_request(replace(ACC03, status="planned"), PLANS["CTL-ACC-03"], "AST-MOBILE-API")


def test_plan_of_another_control_is_refused():
    other = next(c for c in CONTROLS if c.control_id != "CTL-ACC-03" and "AST-MOBILE-API" in c.assets)
    with pytest.raises(ProofError, match="is not for"):
        build_request(other, PLANS["CTL-ACC-03"], "AST-MOBILE-API")


@pytest.mark.parametrize("change,problem", [
    ({"control_id": "CTL-ZZZ-99"}, "not in the control catalog"),
    ({"assets": ["AST-LNX-APP01"]}, "not covered: ['AST-LNX-APP01']"),   # CTL-ACC-03 does not cover it
    ({"assets": []}, "assets must be"),
    ({"cwe_ids": ["639"]}, "cwe_ids must look like"),
    ({"mitre_technique_id": "BOLA"}, "mitre_technique_id must look like"),
    ({"attempt": " "}, "attempt is empty"),
    ({"pass_when": ""}, "pass_when is empty"),
])
def test_bad_plan_is_refused(tmp_path, change, problem):
    with pytest.raises(ProofError, match=problem.replace("[", r"\[").replace("]", r"\]")):
        load_plans(CONTROLS, write(tmp_path, [{**GOOD, **change}]))


def test_two_plans_for_one_control_are_refused(tmp_path):
    with pytest.raises(ProofError, match="two test plans"):
        load_plans(CONTROLS, write(tmp_path, [GOOD, GOOD]))


# ---- step 2: proof status from stored Red and Blue events (built from the contract examples)
EXAMPLES = find_contracts_dir() / "examples" / "valid"
FINDING = json.loads((EXAMPLES / "envelope_finding.json").read_text(encoding="utf-8"))     # BOLA verified 10:02:05.480
INCIDENT = json.loads((EXAMPLES / "envelope_incident.json").read_text(encoding="utf-8"))   # PoC replay blocked
REQUEST = build_request(ACC03, PLANS["CTL-ACC-03"], "AST-MOBILE-API")
FID = FINDING["payload"]["finding_id"]


def finding(event_time: str = "2026-12-15T10:02:05.500Z", **changes) -> dict:
    e = copy.deepcopy(FINDING)
    e["event_id"], e["event_time"] = f"f-{event_time}-{changes.get('finding_id', '')}", event_time
    e["payload"].update(changes)
    return e


def incident(event_time: str = "2026-12-15T10:04:25.400Z", replay: dict | None = None, **changes) -> dict:
    """Blue's incident; by default without the PoC replay, so each test adds only what it needs."""
    e = copy.deepcopy(INCIDENT)
    e["event_id"], e["event_time"] = f"i-{event_time}", event_time
    e["payload"].pop("virtual_patch_validation", None)
    e["payload"].update(changes)
    if replay is not None:
        e["payload"]["virtual_patch_validation"] = replay
    return e


def status(*envelopes) -> str:
    return proof_status(REQUEST, list(envelopes)).status


BLOCKED = {"finding_id": FID, "poc_blocked": True, "evidence_refs": ["evidence/VP-01/replay.txt"]}


def test_contract_examples_close_the_loop_with_evidence():
    proof = proof_status(REQUEST, [FINDING, INCIDENT])
    assert proof.status == "proven" and "Blue replayed Red's PoC" in proof.reason
    assert [s.status for s in proof.steps] == ["failed", "proven"]
    assert proof.steps[0].evidence_refs == tuple(FINDING["payload"]["evidence_refs"])        # Red's request/response
    assert proof.steps[1].evidence_refs == tuple(INCIDENT["payload"]["virtual_patch_validation"]["evidence_refs"])


def test_nothing_yet_is_not_tested():
    assert status() == "not_tested"


def test_verified_attack_is_a_failure():
    assert status(finding()) == "failed"


def test_remediated_after_the_attack_waits_for_a_retest():
    assert status(finding(), incident(residual_status="remediated", recovered_at="2026-12-15T11:00:00.000Z")) \
        == "fixed_waiting_retest"


def test_red_retest_after_the_fix_proves_it():
    fix = incident(residual_status="remediated", recovered_at="2026-12-15T11:00:00.000Z")
    retest = finding("2026-12-15T12:00:00.000Z", finding_id="FND-RETEST", exploit_status="rejected",
                     verified_at="2026-12-15T11:30:00.000Z")
    proof = proof_status(REQUEST, [finding(), fix, retest])
    assert proof.status == "proven" and "retest FND-RETEST was rejected" in proof.reason


def test_rejected_attempt_without_a_fix_proves_nothing():
    retry = finding("2026-12-15T12:00:00.000Z", finding_id="FND-RETRY", exploit_status="rejected",
                    verified_at="2026-12-15T11:30:00.000Z")
    proof = proof_status(REQUEST, [finding(), retry])
    assert proof.status == "failed" and "nothing was fixed" in proof.steps[-1].what


def test_retest_must_be_after_the_fix_not_at_the_same_moment():
    fix = incident(residual_status="remediated", recovered_at="2026-12-15T11:00:00.000Z")
    same = finding("2026-12-15T12:00:00.000Z", finding_id="FND-SAME", exploit_status="rejected",
                   verified_at="2026-12-15T11:00:00.000Z")
    assert status(finding(), fix, same) == "fixed_waiting_retest"


def test_rejected_first_try_proves_it():
    assert status(finding(exploit_status="rejected")) == "proven"


def test_replay_not_blocked_is_a_failure_again():
    assert status(finding(), incident(replay={**BLOCKED, "poc_blocked": False})) == "failed"


def test_replay_of_another_finding_proves_nothing():
    assert status(finding(), incident(replay={**BLOCKED, "finding_id": "FND-OTHER"})) == "failed"


def test_a_new_attack_after_the_proof_fails_it_again():
    later = finding("2026-12-15T13:00:00.000Z", finding_id="FND-AGAIN", verified_at="2026-12-15T12:59:00.000Z")
    assert status(finding(), incident(replay=BLOCKED), later) == "failed"


@pytest.mark.parametrize("change", [{"target_asset": "AST-SHOP-WEB"}, {"cwe_id": "CWE-89"},
                                    {"exploit_status": "unverified"}, {"exploit_status": "inconclusive"}])
def test_findings_that_do_not_match_change_nothing(change):
    assert status(finding(**change)) == "not_tested"


@pytest.mark.parametrize("change", [{"target_asset": "AST-SHOP-WEB"}, {"mitre_technique_id": "T1078"}])
def test_incidents_that_do_not_match_change_nothing(change):
    assert status(finding(), incident(replay=BLOCKED, **change)) == "failed"


def test_newest_version_of_a_finding_counts():
    old = finding("2026-12-15T10:02:05.500Z", exploit_status="unverified")
    new = finding("2026-12-15T10:03:00.000Z")                                 # same finding_id, now verified
    assert status(new, old) == "failed"                                     # arrival order does not matter


def test_contained_is_not_a_fix():
    # containment blocks the path for now; only "remediated" (or a blocked replay) counts toward proof
    assert status(finding(), incident(residual_status="contained")) == "failed"


def test_a_fix_with_no_failure_before_it_proves_nothing():
    assert status(incident(residual_status="remediated", recovered_at="2026-12-15T11:00:00.000Z")) == "not_tested"
