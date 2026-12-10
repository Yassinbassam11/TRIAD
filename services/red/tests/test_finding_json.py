import pytest
from red.report.finding_json import ChainStep, build_chain_finding, build_finding
from red.verify.oracle import Candidate, Proof, Verdict, VerifiedFinding

pytestmark = pytest.mark.unit


def _verified(severity="high") -> VerifiedFinding:
    candidate = Candidate(
        domain="web_session", title="CORS reflects any origin with credentials", cwe_id="CWE-942",
        stride_category="Information Disclosure", mitre_technique_id="T1190", target="http://x/whoami",
        severity=severity,
    )
    proof = Proof(oracle="cors_reflects_origin", expected="no reflection", observed="reflected",
                  requests=[{"method": "GET", "path": "/whoami"}])
    return VerifiedFinding(candidate, Verdict.VERIFIED, proof)


def test_build_finding_has_every_required_contract_field():
    doc = build_finding(
        _verified(), finding_id="FND-EXR-20261215-001-001", exercise_run_id="EXR-20261215-001",
        target_asset="AST-SHOP-WEB",
    )
    for field in ("finding_id", "exercise_run_id", "target_asset", "cwe_id", "stride_category",
                  "mitre_technique_id", "cvss_vector", "exploit_status", "verified_poc"):
        assert field in doc and doc[field]
    assert doc["exploit_status"] == "verified"
    assert doc["cvss_vector"].startswith("CVSS:3.1/")
    assert doc["verified_poc"]["oracle"] == "cors_reflects_origin"
    assert doc["verified_poc"]["requests"] == [{"method": "GET", "path": "/whoami"}]


def test_explicit_cvss_vector_overrides_the_severity_default():
    doc = build_finding(
        _verified(), finding_id="FND-1", exercise_run_id="EXR-20261215-001", target_asset="AST-1",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    )
    assert doc["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_timestamps_are_utc_with_milliseconds_and_z():
    doc = build_finding(_verified(), finding_id="FND-1", exercise_run_id="EXR-20261215-001", target_asset="AST-1")
    for key in ("discovered_at", "verified_at"):
        assert doc[key].endswith("Z") and "." in doc[key]


def test_chain_finding_needs_at_least_two_steps():
    one_step = [ChainStep(1, "mobile_api", "a", "o1", "verified")]
    with pytest.raises(ValueError, match="2 steps"):
        build_chain_finding(
            _verified(), one_step, finding_id="FND-1", exercise_run_id="EXR-20261215-001",
            target_asset="AST-1", chain_id="CHN-1", goal="reach internal service",
        )


def test_chain_finding_has_chain_and_ordered_chain_steps():
    steps = [
        ChainStep(1, "mobile_api", "read via BOLA", "bola_marker", "verified", postcondition="has_id"),
        ChainStep(2, "web_session", "SSRF to internal host", "oob_callback", "verified", precondition="has_id"),
    ]
    doc = build_chain_finding(
        _verified(), steps, finding_id="FND-2", exercise_run_id="EXR-20261215-001", target_asset="AST-1",
        chain_id="CHN-1", goal="reach internal service",
    )
    assert doc["chain"] == {"chain_id": "CHN-1", "goal": "reach internal service"}
    assert [s["step_index"] for s in doc["chain_steps"]] == [1, 2]
    assert doc["chain_steps"][0]["postcondition"] == "has_id"
    assert doc["chain_steps"][1]["precondition"] == "has_id"
    assert all("timestamp" in s for s in doc["chain_steps"])


def test_evidence_refs_are_included_when_given():
    doc = build_finding(
        _verified(), finding_id="FND-1", exercise_run_id="EXR-20261215-001", target_asset="AST-1",
        evidence_refs=("evidence/EXR-1/request.txt",),
    )
    assert doc["evidence_refs"] == ["evidence/EXR-1/request.txt"]


def test_evidence_refs_omitted_when_empty():
    doc = build_finding(_verified(), finding_id="FND-1", exercise_run_id="EXR-20261215-001", target_asset="AST-1")
    assert "evidence_refs" not in doc


def _load_finding_schema():
    import json
    from pathlib import Path
    schema_path = Path(__file__).resolve().parents[3] / "contracts" / "schemas" / "finding.schema.json"
    return json.loads(schema_path.read_text(encoding="utf-8"))


def test_single_finding_validates_against_the_real_contract_schema():
    from jsonschema import Draft202012Validator
    doc = build_finding(_verified(), finding_id="FND-1", exercise_run_id="EXR-20261215-001", target_asset="AST-1")
    Draft202012Validator(_load_finding_schema()).validate(doc)


def test_chain_finding_validates_against_the_real_contract_schema():
    from jsonschema import Draft202012Validator
    steps = [
        ChainStep(1, "mobile_api", "read via BOLA", "bola_marker", "verified"),
        ChainStep(2, "web_session", "SSRF to internal host", "oob_callback", "verified"),
    ]
    doc = build_chain_finding(
        _verified(), steps, finding_id="FND-2", exercise_run_id="EXR-20261215-001", target_asset="AST-1",
        chain_id="CHN-1", goal="reach internal service",
    )
    Draft202012Validator(_load_finding_schema()).validate(doc)
