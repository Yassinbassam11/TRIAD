"""A-12 step 1: a Policy-to-Proof test request for one control on one asset."""
from __future__ import annotations

from dataclasses import replace

import pytest
import yaml
from grc.mapping.controls import load_controls
from grc.proof import ProofError, build_request, load_plans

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
