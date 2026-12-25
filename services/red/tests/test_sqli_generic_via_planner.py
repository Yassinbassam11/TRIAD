"""Y-09 follow-up (2026-12-25): the planner drives the real `sqli_generic.run()` through
`run_sqli_generic_probe`, the same way test_sqli_via_planner.py does for `sqli_blind` -- a
mock HTTP transport plays a vulnerable page and a clean one, and the real discovery +
`BooleanDiffOracle` logic decides, not a fake."""

import httpx
import pytest
from red.adapters.http import HttpTool
from red.planner.actions import default_actions
from red.planner.budget import PayloadDedup, RateLimiter, StepBudget
from red.planner.planner import Planner
from red.planner.session import SessionStore

pytestmark = pytest.mark.unit

RUN_ID = "EXR-20261225-002"
ACTION = "run_sqli_generic_probe"

VULNERABLE_PAGE = """
<html><body><form method="POST" action="/search">
  <input type="text" name="q" value="">
</form></body></html>
"""
CLEAN_PAGE = "<html><body><p>static page, no forms</p></body></html>"


class FakeLLM:
    def __init__(self, target_id):
        self._target_id = target_id

    def complete_json(self, *, system, user, schema, data_class, role):
        data = {"action": ACTION, "target_id": self._target_id, "reasoning": "probe for a generic SQLi"}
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


def test_planner_verifies_a_discovered_boolean_injection_through_the_registered_action(guard):
    def handle(request):
        if request.method == "GET":
            return httpx.Response(200, text=VULNERABLE_PAGE)
        from urllib.parse import parse_qs
        q = parse_qs(request.content.decode()).get("q", [""])[0]
        if q == "' OR '1'='1":
            return httpx.Response(200, text="<html>" + "row " * 500 + "</html>")
        return httpx.Response(200, text="<html>empty</html>")

    profile = [{"asset_id": "AST-GENERIC", "hostname": "target", "ip_or_url": "http://127.0.0.1:8080",
                "criticality_tier": 1}]
    result = _make_planner(profile, handle, guard).step()

    assert result.executed and result.action == ACTION
    assert result.finding is not None
    assert result.finding.candidate.cwe_id == "CWE-89"


def test_planner_finds_nothing_on_a_page_with_no_discoverable_field(guard):
    def handle(request):
        return httpx.Response(200, text=CLEAN_PAGE)

    profile = [{"asset_id": "AST-STATIC", "hostname": "target", "ip_or_url": "http://127.0.0.1:8080",
                "criticality_tier": 1}]
    result = _make_planner(profile, handle, guard).step()

    assert result.executed and result.action == ACTION
    assert result.finding is None
