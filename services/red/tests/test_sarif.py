import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from red.report.sarif import build_sarif, validate_sarif_shape

pytestmark = pytest.mark.unit

SINGLE = {
    "finding_id": "FND-1", "exercise_run_id": "EXR-20261215-001", "target_asset": "AST-1",
    "title": "CORS reflects any origin", "cwe_id": "CWE-942", "stride_category": "Information Disclosure",
    "mitre_technique_id": "T1190", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "exploit_status": "verified", "severity": "high",
    "verified_poc": {"oracle": "cors_reflects_origin", "requests": [], "expected": "a", "observed": "b"},
}

CHAIN = {
    **SINGLE, "finding_id": "FND-2", "severity": "critical",
    "chain": {"chain_id": "CHN-1", "goal": "reach an internal service"},
    "chain_steps": [
        {"step_index": 1, "domain": "mobile_api", "action": "read via BOLA", "target_asset": "AST-1",
         "oracle": "bola_marker", "verdict": "verified"},
        {"step_index": 2, "domain": "web_session", "action": "SSRF to internal host", "target_asset": "AST-1",
         "oracle": "oob_callback", "verdict": "verified"},
    ],
}


def test_sarif_has_required_top_level_fields():
    doc = build_sarif([SINGLE])
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["tool"]["driver"]["name"]
    assert validate_sarif_shape(doc) == []


def test_one_result_per_finding():
    doc = build_sarif([SINGLE, CHAIN])
    assert len(doc["runs"][0]["results"]) == 2
    assert {r["properties"]["finding_id"] for r in doc["runs"][0]["results"]} == {"FND-1", "FND-2"}


def test_non_chain_finding_has_no_code_flows():
    doc = build_sarif([SINGLE])
    assert "codeFlows" not in doc["runs"][0]["results"][0]


def test_chain_finding_has_code_flows_with_one_entry_per_step():
    doc = build_sarif([CHAIN])
    result = doc["runs"][0]["results"][0]
    locations = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert len(locations) == 2
    assert locations[0]["location"]["message"]["text"] == "read via BOLA"
    assert locations[1]["state"]["verdict"]["value"] == "verified"


def test_every_chain_step_location_carries_the_contract_step_fields():
    # finding.schema.json chain_step requires step_index, domain, action, oracle and verdict.
    # `action` is the location message; the other four must be in `state`, or GRC answers 422.
    locations = build_sarif([CHAIN])["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
    for loc, step in zip(locations, CHAIN["chain_steps"], strict=True):
        state = loc["state"]
        assert set(state) >= {"step_index", "verdict", "domain", "oracle"}
        assert state["domain"] == {"kind": "string", "value": step["domain"]}
        assert state["oracle"] == {"kind": "string", "value": step["oracle"]}


def test_chain_steps_rebuilt_from_sarif_validate_against_the_contract():
    # Reads the SARIF back with the same mapping GRC's parser uses (PR #64, services/grc/grc/sarif.py:
    # state.<field>.value per step, action = location message). That parser is not on main yet,
    # so the mapping is repeated here; the check that matters is the real finding schema.
    result = build_sarif([CHAIN])["runs"][0]["results"][0]
    rebuilt = []
    for loc in result["codeFlows"][0]["threadFlows"][0]["locations"]:
        state = loc["state"]
        rebuilt.append({
            "step_index": int(state["step_index"]["value"]),
            "domain": state["domain"]["value"],
            "action": loc["location"]["message"]["text"],
            "target_asset": loc["location"]["physicalLocation"]["artifactLocation"]["uri"],
            "oracle": state["oracle"]["value"],
            "verdict": state["verdict"]["value"],
        })
    assert rebuilt == CHAIN["chain_steps"]

    schema_path = Path(__file__).resolve().parents[3] / "contracts" / "schemas" / "finding.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    # The contract's own chain_steps rule (array of chain_step, minItems 2), with its $defs for the $refs.
    chain_steps_schema = {**schema["properties"]["chain_steps"], "$defs": schema["$defs"]}
    Draft202012Validator(chain_steps_schema).validate(rebuilt)


def test_severity_maps_to_a_sarif_level():
    doc = build_sarif([SINGLE])
    assert doc["runs"][0]["results"][0]["level"] == "error"  # severity "high"


def test_validate_sarif_shape_catches_a_missing_required_field():
    doc = build_sarif([SINGLE])
    del doc["runs"][0]["results"][0]["ruleId"]
    problems = validate_sarif_shape(doc)
    assert any("ruleId" in p for p in problems)


def test_validate_sarif_shape_catches_wrong_version():
    doc = build_sarif([SINGLE])
    doc["version"] = "2.0.0"
    assert any("2.1.0" in p for p in validate_sarif_shape(doc))


def test_validate_sarif_shape_catches_empty_thread_flows():
    doc = build_sarif([CHAIN])
    doc["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"] = []
    assert any("threadFlows" in p for p in validate_sarif_shape(doc))
