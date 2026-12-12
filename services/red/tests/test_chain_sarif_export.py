"""Y-11 acceptance: "Chain verified end to end and shown in SARIF." Wires the chain
orchestrator's result straight into Y-10's reporter (finding_json + sarif), the way a real
run would, with no reshaping in between."""

import pytest
from red.domains.web import chain_leaked_token_bola_admin as chain
from red.report.finding_json import build_chain_finding
from red.report.sarif import build_sarif, validate_sarif_shape
from red.verify.oracle import Candidate, Proof, Verdict, VerifiedFinding

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8081"


def _finding(domain: str, oracle: str) -> VerifiedFinding:
    candidate = Candidate(domain=domain, title="t", cwe_id="CWE-1", stride_category="Tampering",
                           mitre_technique_id="T1190", target=BASE)
    proof = Proof(oracle=oracle, expected="e", observed="o", requests=[{"method": "GET", "path": "/x"}])
    return VerifiedFinding(candidate, Verdict.VERIFIED, proof)


def _patch_all_steps_verified(monkeypatch):
    monkeypatch.setattr(chain, "check_weak_jwt", lambda http, base_url: _finding("mobile_api", "jwt_alg_none_accepted"))
    monkeypatch.setattr(
        chain.vehicle_bola, "run", lambda http, base_url: _finding("business_logic", "bola_owner_marker"),
    )
    monkeypatch.setattr(
        chain, "check_exposed_management_endpoint",
        lambda http, base_url: _finding("business_logic", "exposed_management_endpoint"),
    )


def test_a_fully_verified_chain_produces_a_sarif_log_with_a_code_flow(monkeypatch):
    _patch_all_steps_verified(monkeypatch)

    result = chain.run_chain(object(), base_url=BASE)
    assert result.finding is not None  # end to end: all 3 steps verified

    doc = build_chain_finding(
        result.finding, result.steps, finding_id="FND-Y11-1", exercise_run_id="EXR-20261215-001",
        target_asset="AST-CRAPI", chain_id=chain.CHAIN_ID, goal=chain.CHAIN_GOAL,
    )
    sarif = build_sarif([doc])
    assert validate_sarif_shape(sarif) == []
    result_entry = sarif["runs"][0]["results"][0]
    assert result_entry["properties"]["finding_id"] == "FND-Y11-1"
    locations = result_entry["codeFlows"][0]["threadFlows"][0]["locations"]
    assert len(locations) == 3
    assert [loc["state"]["step_index"]["value"] for loc in locations] == ["1", "2", "3"]


def test_a_chain_finding_validates_against_the_real_contract_schema(monkeypatch):
    import json
    from pathlib import Path

    from jsonschema import Draft202012Validator

    _patch_all_steps_verified(monkeypatch)

    result = chain.run_chain(object(), base_url=BASE)
    doc = build_chain_finding(
        result.finding, result.steps, finding_id="FND-Y11-2", exercise_run_id="EXR-20261215-001",
        target_asset="AST-CRAPI", chain_id=chain.CHAIN_ID, goal=chain.CHAIN_GOAL,
    )
    schema_path = Path(__file__).resolve().parents[3] / "contracts" / "schemas" / "finding.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(doc)


def test_an_incomplete_chain_has_no_finding_to_export(monkeypatch):
    monkeypatch.setattr(chain, "check_weak_jwt", lambda http, base_url: None)
    result = chain.run_chain(object(), base_url=BASE)
    assert result.finding is None
    # Nothing is exported: export_gate.keep() already enforced this upstream, so a caller
    # that checks result.finding before calling the reporter never ships an unverified chain.
