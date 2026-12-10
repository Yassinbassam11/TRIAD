"""Y-11: the attack-chain orchestrator gates each step on the previous step's own verdict,
and only produces an overall finding when all three steps verified."""

import pytest
from red.domains.web import chain_leaked_token_bola_admin as chain
from red.verify.oracle import Candidate, Proof, Verdict, VerifiedFinding

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8081"


def _finding(domain: str, oracle: str) -> VerifiedFinding:
    candidate = Candidate(domain=domain, title="t", cwe_id="CWE-1", stride_category="Tampering",
                           mitre_technique_id="T1190", target=BASE)
    proof = Proof(oracle=oracle, expected="e", observed="o", requests=[{"method": "GET", "path": "/x"}])
    return VerifiedFinding(candidate, Verdict.VERIFIED, proof)


def _patch_all(monkeypatch, *, step1=None, step2=None, step3=None):
    monkeypatch.setattr(chain, "check_weak_jwt", lambda http, base_url: step1)
    monkeypatch.setattr(chain.vehicle_bola, "run", lambda http, base_url: step2)
    monkeypatch.setattr(chain, "check_exposed_management_endpoint", lambda http, base_url: step3)


def test_all_three_steps_verify_and_the_chain_finding_is_produced(monkeypatch):
    _patch_all(
        monkeypatch,
        step1=_finding("mobile_api", "jwt_alg_none_accepted"),
        step2=_finding("business_logic", "bola_owner_marker"),
        step3=_finding("business_logic", "exposed_management_endpoint"),
    )
    result = chain.run_chain(object(), base_url=BASE)
    assert result.finding is not None
    assert result.finding.verdict is Verdict.VERIFIED
    assert [s.step_index for s in result.steps] == [1, 2, 3]
    assert [s.verdict for s in result.steps] == ["verified", "verified", "verified"]
    assert [s.domain for s in result.steps] == ["mobile_api", "business_logic", "business_logic"]


def test_step_one_failing_stops_the_chain_before_step_two_runs(monkeypatch):
    calls = []
    monkeypatch.setattr(chain, "check_weak_jwt", lambda http, base_url: None)
    monkeypatch.setattr(chain.vehicle_bola, "run", lambda http, base_url: calls.append(1))
    monkeypatch.setattr(chain, "check_exposed_management_endpoint", lambda http, base_url: calls.append(1))
    result = chain.run_chain(object(), base_url=BASE)
    assert result.finding is None
    assert len(result.steps) == 1
    assert result.steps[0].verdict == "rejected"
    assert calls == []  # step 2 and 3 never ran


def test_step_two_failing_stops_before_step_three_runs(monkeypatch):
    calls = []
    _patch_all(monkeypatch, step1=_finding("mobile_api", "jwt_alg_none_accepted"), step2=None)
    monkeypatch.setattr(chain, "check_exposed_management_endpoint", lambda http, base_url: calls.append(1))
    result = chain.run_chain(object(), base_url=BASE)
    assert result.finding is None
    assert len(result.steps) == 2
    assert calls == []


def test_run_returns_only_the_finding_not_the_full_chain_result(monkeypatch):
    _patch_all(
        monkeypatch,
        step1=_finding("mobile_api", "jwt_alg_none_accepted"),
        step2=_finding("business_logic", "bola_owner_marker"),
        step3=_finding("business_logic", "exposed_management_endpoint"),
    )
    finding = chain.run(object(), base_url=BASE)
    assert finding is not None
    assert finding.candidate.domain == "business_logic"
