"""Y-11 acceptance: "Agent works on the modified target." The planner (Y-09) drives the real
`run_leaked_token_bola_admin_chain` action; pointing it at a different target is only a change
to the asset profile's `ip_or_url`, never a code change -- the same assertion applies to any
default_actions() entry, demonstrated here for the new chain action specifically."""

import pytest
from red.domains.web import chain_leaked_token_bola_admin as chain
from red.planner.actions import default_actions
from red.planner.budget import PayloadDedup, RateLimiter, StepBudget
from red.planner.planner import Planner
from red.planner.session import SessionStore
from red.verify.oracle import Candidate, Proof, Verdict, VerifiedFinding

pytestmark = pytest.mark.unit

RUN_ID = "EXR-20261215-001"
ACTION = "run_leaked_token_bola_admin_chain"


class FakeLLM:
    def __init__(self, target_id):
        self._target_id = target_id

    def complete_json(self, *, system, user, schema, data_class, role):
        data = {"action": ACTION, "target_id": self._target_id, "reasoning": "run the chain"}
        return type("Result", (), {"data": data})()


class FakeHttp:
    def close(self):
        pass


def _finding(domain: str, oracle: str) -> VerifiedFinding:
    candidate = Candidate(domain=domain, title="t", cwe_id="CWE-1", stride_category="Tampering",
                           mitre_technique_id="T1190", target="x")
    proof = Proof(oracle=oracle, expected="e", observed="o")
    return VerifiedFinding(candidate, Verdict.VERIFIED, proof)


def _make_planner(profiles):
    return Planner(
        RUN_ID, FakeLLM(profiles[0]["asset_id"]), profiles, actions=default_actions(),
        session_store=SessionStore(), step_budget=StepBudget(1),
        rate_limiter=RateLimiter(max_per_second=0), dedup=PayloadDedup(),
        http_factory=lambda run_id: FakeHttp(),
    )


def test_same_planner_code_runs_the_chain_against_a_changed_target_url(monkeypatch):
    seen_base_urls = []

    def fake_run_chain(http, *, base_url):
        seen_base_urls.append(base_url)
        return _finding("mobile_api", "jwt_alg_none_accepted")

    monkeypatch.setattr(chain, "run", fake_run_chain)

    original_profile = [{"asset_id": "AST-CRAPI", "hostname": "crapi", "ip_or_url": "http://127.0.0.1:8081",
                          "criticality_tier": 1}]
    _make_planner(original_profile).step()

    # "A teammate changes a target (new port/route)": only this dict changes, no code change.
    modified_profile = [{"asset_id": "AST-CRAPI", "hostname": "crapi", "ip_or_url": "http://127.0.0.1:9999/v2",
                          "criticality_tier": 1}]
    _make_planner(modified_profile).step()

    assert seen_base_urls == ["http://127.0.0.1:8081", "http://127.0.0.1:9999/v2"]
