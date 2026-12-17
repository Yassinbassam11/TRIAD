"""Unit tests for token budgets, timeout fallback and the proxy bypass (G-14, E06-01, D-005)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import httpx
import pytest
from openai import APIStatusError, APITimeoutError

from triad_common.llm import BudgetExceeded, LLMClient, LLMError, LLMSettings, LLMTimeoutError
from triad_common.llm_usage import llm_context, reset_run_tokens

pytestmark = pytest.mark.unit

SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
          "additionalProperties": False}
REQUEST = httpx.Request("POST", "http://localhost:11434/v1/chat/completions")
TIMEOUT = APITimeoutError(request=REQUEST)
MISSING = APIStatusError("not pulled", response=httpx.Response(404, request=REQUEST), body=None)


def answer() -> SimpleNamespace:  # 36 tokens
    choice = SimpleNamespace(message=SimpleNamespace(content='{"ok": true}'), finish_reason="stop")
    return SimpleNamespace(choices=[choice], usage=SimpleNamespace(prompt_tokens=30, completion_tokens=6))


@pytest.fixture(autouse=True)
def _clean_counts():
    reset_run_tokens()


def make(tmp_path, *items: object, **settings: object) -> tuple[LLMClient, list[str]]:
    """A client whose fake server returns (or raises) `items` in order, and the list of models it was asked for."""
    queue, asked = list(items), []

    def create(**kwargs: object) -> object:
        asked.append(kwargs["model"])
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    fake = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    base = {"models": {"triage": "main-t", "grc": "main-g"}, "usage_log": str(tmp_path / "usage.jsonl")}
    return LLMClient(LLMSettings(**(base | settings)), client=fake), asked  # type: ignore[arg-type]


def ask(client: LLMClient, role: str = "triage", **kwargs: object):
    return client.complete_json(role=role, system="SECRET", user="SECRET", schema=SCHEMA, **kwargs)


def records(client: LLMClient) -> list[dict]:
    with open(client.settings.usage_log, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


def test_budget_stops_before_the_call(tmp_path) -> None:
    client, asked = make(tmp_path, answer(), budgets={"triage": 30})
    with llm_context(run_id="R1"):
        ask(client)  # 36 tokens: the call that crosses the line still runs
        with pytest.raises(BudgetExceeded, match="used 36 of 30") as caught:
            ask(client)
    assert isinstance(caught.value, LLMError)
    assert asked == ["main-t"]
    last = records(client)[-1]
    assert (last["outcome"], last["prompt_tokens"], last["run_id"]) == ("budget_exceeded", None, "R1")
    assert "SECRET" not in json.dumps(records(client))


def test_runs_and_roles_are_counted_separately(tmp_path) -> None:
    client, asked = make(tmp_path, answer(), answer(), answer(), budgets={"triage": 30, "grc": 30})
    with llm_context(run_id="R1"):
        ask(client)
        ask(client, role="grc")  # same run, other role
    with llm_context(run_id="R2"):
        ask(client)  # other run
    with llm_context(run_id="R1"), pytest.raises(BudgetExceeded):
        ask(client)
    assert asked == ["main-t", "main-g", "main-t"]


def test_no_run_id_and_no_budget_are_never_stopped(tmp_path) -> None:
    client, _ = make(tmp_path, answer(), answer(), budgets={"triage": 0})
    ask(client)
    ask(client)
    unlimited, asked = make(tmp_path, *[answer() for _ in range(3)])
    with llm_context(run_id="R1"):
        for _ in range(3):
            ask(unlimited)
    assert len(asked) == 3


def test_timeout_is_retried_once_then_the_fallback_answers(tmp_path) -> None:
    client, asked = make(tmp_path, TIMEOUT, TIMEOUT, answer())
    result = ask(client)
    assert (result.model, result.attempts) == ("llama3.2:3b", 3)
    assert asked == ["main-t", "main-t", "llama3.2:3b"]
    assert [(r["model"], r["attempt"], r["fallback"], r["outcome"]) for r in records(client)] == [
        ("main-t", 1, False, "timeout"), ("main-t", 2, False, "timeout"), ("llama3.2:3b", 3, True, "ok")]


@pytest.mark.parametrize("fallback_result", [TIMEOUT, MISSING])
def test_fallback_that_fails_raises_a_clear_error(tmp_path, fallback_result) -> None:
    client, asked = make(tmp_path, TIMEOUT, TIMEOUT, fallback_result)
    with pytest.raises(LLMTimeoutError, match="llama3.2:3b.*after 3 attempts"):
        ask(client)
    assert len(asked) == 3


def test_no_fallback_configured_stops_after_one_retry(tmp_path) -> None:
    client, asked = make(tmp_path, TIMEOUT, TIMEOUT, answer())
    with pytest.raises(LLMTimeoutError, match="main-g.*after 2 attempts"):
        ask(client, role="grc")
    assert asked == ["main-g", "main-g"]


def test_explicit_model_is_not_swapped(tmp_path) -> None:
    client, asked = make(tmp_path, TIMEOUT, TIMEOUT)
    with pytest.raises(LLMTimeoutError):
        ask(client, model="benchmarked")
    assert asked == ["benchmarked", "benchmarked"]


def test_budget_also_stops_the_fallback_attempt(tmp_path) -> None:
    client, asked = make(tmp_path, answer(), TIMEOUT, TIMEOUT, budgets={"triage": 40})
    with llm_context(run_id="R1"):
        ask(client)
        client.settings.budgets["triage"] = 36
        with pytest.raises(BudgetExceeded):
            ask(client)
    assert asked == ["main-t"]


def test_budgets_and_fallbacks_from_environment(monkeypatch) -> None:
    for name in ("LLM_PROVIDER", "LLM_BUDGET_PLANNER", "LLM_BUDGET_TRIAGE", "LLM_BUDGET_GRC",
                 "LLM_FALLBACK_PLANNER", "LLM_FALLBACK_TRIAGE", "LLM_FALLBACK_GRC"):
        monkeypatch.delenv(name, raising=False)
    settings = LLMSettings.from_env()
    assert settings.budgets == {}
    assert settings.fallbacks == {"planner": "", "triage": "llama3.2:3b", "grc": ""}
    monkeypatch.setenv("LLM_BUDGET_GRC", "5000")
    monkeypatch.setenv("LLM_FALLBACK_TRIAGE", "")
    settings = LLMSettings.from_env()
    assert (settings.budgets, settings.fallbacks["triage"]) == ({"grc": 5000}, "")
    monkeypatch.setenv("LLM_BUDGET_GRC", "lots")
    with pytest.raises(LLMError, match="LLM_BUDGET_GRC"):
        LLMSettings.from_env()


class FakeOllama(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - name set by http.server
        self.rfile.read(int(self.headers["Content-Length"]))
        body = json.dumps({"id": "x", "object": "chat.completion", "created": 0, "model": "m", "choices": [
            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": '{"ok": true}'}}
        ]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


def test_local_calls_do_not_use_the_proxy(monkeypatch) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeOllama)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")  # nothing listens there
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    try:
        client = LLMClient(LLMSettings(base_url=f"http://127.0.0.1:{server.server_port}/v1",
                                       models={"grc": "m"}, timeout_s=10, max_attempts=1))
        assert ask(client, role="grc").data == {"ok": True}
    finally:
        server.shutdown()
        server.server_close()
