import logging

import pytest
from red.planner.actions import ActionSpec
from red.planner.budget import PayloadDedup, RateLimiter, StepBudget
from red.planner.planner import Planner
from red.planner.session import SessionStore

from triad_common.llm_usage import reset_run_tokens, run_tokens

pytestmark = pytest.mark.unit

RUN_ID = "EXR-20261215-001"
PROFILES = [
    {"asset_id": "AST-LOW", "hostname": "low", "ip_or_url": "http://low", "criticality_tier": 3},
    {"asset_id": "AST-HIGH", "hostname": "high", "ip_or_url": "http://high", "criticality_tier": 1},
]


class FakeLLM:
    """Returns the next canned proposal from `responses`, in order. Records every schema and user prompt."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def complete_json(self, *, system, user, schema, data_class, role):
        self.calls.append({"system": system, "user": user, "schema": schema, "data_class": data_class, "role": role})
        return type("Result", (), {"data": self._responses.pop(0)})()


class FakeHttp:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def spy_action(name, verdict_queue):
    calls = []

    def run(http, base_url):
        calls.append((http, base_url))
        return verdict_queue.pop(0)

    spec = ActionSpec(name, "web_session", f"do {name}", run)
    return spec, calls


def make_planner(llm, actions, *, profiles=PROFILES, max_steps=5, http_factory=None):
    return Planner(
        RUN_ID, llm, profiles, actions=actions,
        session_store=SessionStore(), step_budget=StepBudget(max_steps),
        rate_limiter=RateLimiter(max_per_second=0),
        dedup=PayloadDedup(), http_factory=http_factory or (lambda run_id: FakeHttp()),
    )


def test_schema_sent_to_the_llm_is_built_from_code_not_from_config():
    action, _ = spy_action("check_cors", [None])
    llm = FakeLLM([{"action": "check_cors", "target_id": "AST-HIGH", "reasoning": "most critical"}])
    planner = make_planner(llm, {"check_cors": action})
    planner.step()
    schema = llm.calls[0]["schema"]
    assert schema["properties"]["action"]["enum"] == ["check_cors"]
    assert sorted(schema["properties"]["target_id"]["enum"]) == ["AST-HIGH", "AST-LOW"]
    assert schema["additionalProperties"] is False


def test_action_outside_the_allowed_list_is_refused_and_never_run():
    action, calls = spy_action("check_cors", [])
    llm = FakeLLM([{"action": "delete_database", "target_id": "AST-HIGH", "reasoning": "why not"}])
    planner = make_planner(llm, {"check_cors": action})
    result = planner.step()
    assert result.executed is False
    assert result.reason == "action not in allowed list"
    assert calls == []  # the attack function was never called


def test_target_not_in_the_known_list_is_refused_and_never_run():
    action, calls = spy_action("check_cors", [])
    llm = FakeLLM([{"action": "check_cors", "target_id": "AST-NOT-A-REAL-ASSET", "reasoning": "x"}])
    planner = make_planner(llm, {"check_cors": action})
    result = planner.step()
    assert result.executed is False
    assert result.reason == "target not known"
    assert calls == []


def test_allowed_action_on_a_known_target_runs_and_returns_its_finding():
    action, calls = spy_action("check_cors", ["a-finding"])
    llm = FakeLLM([{"action": "check_cors", "target_id": "AST-HIGH", "reasoning": "most critical first"}])
    planner = make_planner(llm, {"check_cors": action})
    result = planner.step()
    assert result.executed is True
    assert result.finding == "a-finding"
    assert len(calls) == 1 and calls[0][1] == "http://high"  # ran against AST-HIGH's ip_or_url


def test_duplicate_action_target_pair_is_skipped_on_the_second_step():
    action, calls = spy_action("check_cors", ["first", "second"])
    llm = FakeLLM([
        {"action": "check_cors", "target_id": "AST-HIGH", "reasoning": "first try"},
        {"action": "check_cors", "target_id": "AST-HIGH", "reasoning": "try again"},
    ])
    planner = make_planner(llm, {"check_cors": action})
    first = planner.step()
    second = planner.step()
    assert first.executed is True
    assert second.executed is False and second.reason == "duplicate payload"
    assert len(calls) == 1  # the second, duplicate call never reached the attack function


def test_repeated_failed_action_is_skipped_even_with_a_different_wording_of_reasoning():
    action, calls = spy_action("check_cors", [None, "would-be-second"])
    llm = FakeLLM([
        {"action": "check_cors", "target_id": "AST-HIGH", "reasoning": "try it"},
        {"action": "check_cors", "target_id": "AST-HIGH", "reasoning": "a completely different reason"},
    ])
    planner = make_planner(llm, {"check_cors": action})
    first = planner.step()
    second = planner.step()
    assert first.executed is True and first.finding is None  # the action ran but found nothing
    assert second.executed is False and second.reason == "duplicate payload"
    assert len(calls) == 1


def test_run_stops_exactly_at_the_step_budget():
    action, calls = spy_action("check_cors", ["f1", "f2"])
    llm = FakeLLM([
        {"action": "check_cors", "target_id": "AST-HIGH", "reasoning": "r1"},
        {"action": "check_clickjacking", "target_id": "AST-HIGH", "reasoning": "r2"},
        {"action": "check_cors", "target_id": "AST-LOW", "reasoning": "would be a third step"},
    ])
    click, click_calls = spy_action("check_clickjacking", ["f-click"])
    planner = make_planner(llm, {"check_cors": action, "check_clickjacking": click}, max_steps=2)
    results = planner.run()
    assert len(results) == 2  # the run() loop stops once the budget is spent, never asking for a third
    assert len(llm.calls) == 2
    assert len(calls) == 1 and len(click_calls) == 1


def test_log_shows_the_target_order_by_criticality_and_the_reasoning(caplog):
    action, _ = spy_action("check_cors", ["finding"])
    llm = FakeLLM([{"action": "check_cors", "target_id": "AST-HIGH", "reasoning": "tier 1 goes first"}])
    planner = make_planner(llm, {"check_cors": action})
    with caplog.at_level(logging.INFO):
        planner.step()
    order_lines = [r.message for r in caplog.records if "planner_target_order" in r.message]
    step_lines = [r.message for r in caplog.records if "planner_step " in r.message]
    assert order_lines and "AST-HIGH" in order_lines[0] and order_lines[0].index("AST-HIGH") < order_lines[0].index(
        "AST-LOW",
    )
    assert step_lines and "tier 1 goes first" in step_lines[0]


def test_http_tool_is_closed_after_each_step():
    action, _ = spy_action("check_cors", ["finding"])
    llm = FakeLLM([{"action": "check_cors", "target_id": "AST-HIGH", "reasoning": "r"}])
    made = []

    def factory(run_id):
        http = FakeHttp()
        made.append(http)
        return http

    planner = make_planner(llm, {"check_cors": action}, http_factory=factory)
    planner.step()
    assert made and made[0].closed is True


# --- AI FinOps (2026-12-24, docs/evidence/red/2026-12-24_finops.md): the planner's one LLM
# call must be labelled with its run_id, so triad_common.llm_usage can attribute metered
# tokens to this run -- otherwise LLMClient still meters every attempt, just with no run_id.

def test_ask_llm_runs_inside_an_llm_context_carrying_the_planner_run_id():
    reset_run_tokens()
    seen_during_call = []

    class ContextCheckingLLM:
        def complete_json(self, *, system, user, schema, data_class, role):
            seen_during_call.append(run_tokens(role))  # None unless an llm_context is active
            return type("Result", (), {"data": {"action": "check_cors", "target_id": "AST-HIGH", "reasoning": "r"}})()

    action, _ = spy_action("check_cors", ["finding"])
    planner = make_planner(ContextCheckingLLM(), {"check_cors": action})

    assert run_tokens("planner") is None  # no context active outside the call
    planner.step()
    assert run_tokens("planner") is None  # the context does not leak past the call

    assert seen_during_call == [(RUN_ID, 0)]  # active during the call, carrying this run's id
