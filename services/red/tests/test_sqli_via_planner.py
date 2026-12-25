"""Y-09 follow-up (2026-12-25): the planner drives the real `sqli_blind.run()` through
`run_sqli_login_bypass`, not a fake -- the mock HTTP transport below plays Juice Shop's own
login API, the same way `test_sqli_blind.py::test_run_returns_a_finding_against_a_mock` does,
and the real `BooleanDiffOracle` judges the two responses it gets. A second test shows the
same action against a target shaped unlike Juice Shop safely finds nothing, never a wrong
finding (docs/evidence/red/2026-12-24_unseen-target-dvwa.md found the same thing live)."""

import httpx
import pytest
from red.adapters.http import HttpTool
from red.planner.actions import default_actions
from red.planner.budget import PayloadDedup, RateLimiter, StepBudget
from red.planner.planner import Planner
from red.planner.session import SessionStore

pytestmark = pytest.mark.unit

RUN_ID = "EXR-20261225-001"
ACTION = "run_sqli_login_bypass"


class FakeLLM:
    def __init__(self, target_id):
        self._target_id = target_id

    def complete_json(self, *, system, user, schema, data_class, role):
        data = {"action": ACTION, "target_id": self._target_id, "reasoning": "try the login bypass"}
        return type("Result", (), {"data": data})()


def _make_planner(profile, handle, guard):
    def http_factory(run_id):
        return HttpTool(run_id, guard=guard, inner=httpx.MockTransport(handle))

    return Planner(
        RUN_ID, FakeLLM(profile[0]["asset_id"]), profile, actions=default_actions(),
        session_store=SessionStore(), step_budget=StepBudget(1),
        rate_limiter=RateLimiter(max_per_second=0), dedup=PayloadDedup(),
        http_factory=http_factory,
    )


def test_planner_verifies_a_real_login_bypass_through_the_registered_action(guard):
    def juice_shop_shaped(request):
        if "1=1" in request.content.decode():
            return httpx.Response(200, json={"authentication": {"token": "abc"}})
        return httpx.Response(401, json={"error": "Invalid email or password."})

    profile = [{"asset_id": "AST-JUICE", "hostname": "juice-shop", "ip_or_url": "http://127.0.0.1:8080",
                "criticality_tier": 1}]
    result = _make_planner(profile, juice_shop_shaped, guard).step()

    assert result.executed and result.action == ACTION
    assert result.finding is not None
    assert result.finding.candidate.cwe_id == "CWE-89"


def test_planner_finds_nothing_on_a_target_shaped_unlike_juice_shop(guard):
    """Honest limitation (docs/evidence/red/2026-12-24_unseen-target-dvwa.md): the default
    login only knows Juice Shop's own API shape, so a target that answers differently (here,
    a plain 404 on that path, the same thing DVWA's real server returned) yields no finding --
    never a wrong one."""
    def not_juice_shop(request):
        return httpx.Response(404, text="Not Found")

    profile = [{"asset_id": "AST-OTHER", "hostname": "example.com", "ip_or_url": "http://127.0.0.1:8080",
                "criticality_tier": 1}]
    result = _make_planner(profile, not_juice_shop, guard).step()

    assert result.executed and result.action == ACTION
    assert result.finding is None
