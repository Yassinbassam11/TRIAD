"""Unit tests for triad_common.llm. A fake client replaces Ollama, so no server is needed."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from triad_common.llm import (
    LLMClient,
    LLMConfigError,
    LLMOutputError,
    LLMPolicyError,
    LLMResult,
    LLMSettings,
    parse_json_text,
)

pytestmark = pytest.mark.unit

SCHEMA = {
    "type": "object",
    "properties": {"verdict": {"type": "string", "enum": ["benign", "malicious"]}},
    "required": ["verdict"],
    "additionalProperties": False,
}


class FakeOpenAI:
    """Returns the given answers in order and records every request."""

    def __init__(self, answers: list[str | tuple[str, str]]) -> None:
        # an answer is "text" (finish_reason "stop") or ("text", "length") for a cut answer
        self.answers = [a if isinstance(a, tuple) else (a, "stop") for a in answers]
        self.calls: list[dict[str, Any]] = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kwargs: Any) -> SimpleNamespace:
        self.calls.append(kwargs)
        text, finish = self.answers.pop(0)
        msg = SimpleNamespace(content=text)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason=finish)])


def make(answers: list[str | tuple[str, str]], **settings: Any) -> tuple[LLMClient, FakeOpenAI]:
    fake = FakeOpenAI(answers)
    base = {"models": {"triage": "test-model"}}
    return LLMClient(LLMSettings(**(base | settings)), client=fake), fake  # type: ignore[arg-type]


def ask(client: LLMClient, **kwargs: Any) -> LLMResult:
    return client.complete_json(role="triage", system="s", user="u", schema=SCHEMA, **kwargs)


def test_valid_output_first_try() -> None:
    client, fake = make(['{"verdict": "malicious"}'])
    result = ask(client)
    assert result.data == {"verdict": "malicious"}
    assert result.attempts == 1
    assert fake.calls[0]["model"] == "test-model"
    assert fake.calls[0]["response_format"]["type"] == "json_schema"


def test_retry_after_schema_error_feeds_problem_back() -> None:
    client, fake = make(['{"verdict": "maybe"}', '{"verdict": "benign"}'])
    result = ask(client)
    assert result.data == {"verdict": "benign"}
    assert result.attempts == 2
    assert "rejected" in fake.calls[1]["messages"][-1]["content"]


def test_failure_after_all_attempts_raises() -> None:
    client, _ = make(["not json", "still not json"], max_attempts=2)
    with pytest.raises(LLMOutputError) as info:
        ask(client)
    assert info.value.attempts == 2
    assert info.value.last_raw == "still not json"


def test_hosted_provider_refuses_lab_data() -> None:
    client, fake = make(['{"verdict": "benign"}'], provider="hosted")
    with pytest.raises(LLMPolicyError):
        ask(client, data_class="lab")
    assert fake.calls == []  # nothing was sent


def test_hosted_provider_allows_synthetic_data() -> None:
    client, _ = make(['{"verdict": "benign"}'], provider="hosted")
    assert ask(client, data_class="synthetic").data == {"verdict": "benign"}


def test_missing_model_is_config_error() -> None:
    client, _ = make([], models={})
    with pytest.raises(LLMConfigError):
        ask(client)


def test_reasoning_effort_sent_only_when_set() -> None:
    client, fake = make(['{"verdict": "benign"}', '{"verdict": "benign"}'])
    ask(client)
    ask(client, reasoning_effort="none")
    assert "reasoning_effort" not in fake.calls[0]
    assert fake.calls[1]["reasoning_effort"] == "none"


def test_parse_strips_think_block_and_fences() -> None:
    assert parse_json_text('<think>hmm</think>\n```json\n{"a": 1}\n```') == {"a": 1}


def test_from_env_hosted_without_key_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "hosted")
    monkeypatch.delenv("HOSTED_LLM_API_KEY", raising=False)
    with pytest.raises(LLMConfigError):
        LLMSettings.from_env()


def test_cut_answer_is_retried_without_echoing_the_loop() -> None:
    loop = ('{"action": "x' + "'--" * 20, "length")
    client, fake = make([loop, '{"verdict": "benign"}'])
    result = ask(client)
    assert result.attempts == 2
    assert fake.calls[0]["max_tokens"] == 512  # default loop guard
    retry_messages = fake.calls[1]["messages"]
    assert all("--'--" not in m["content"] for m in retry_messages)
    assert "too long" in retry_messages[-1]["content"]
