"""Unit tests for metering and the local-host check (G-14, D-005). A fake client replaces Ollama."""

import io
import json
import logging
from types import SimpleNamespace

import httpx
import pytest
from openai import APIConnectionError, APIStatusError, APITimeoutError

from triad_common import llm_usage
from triad_common.llm import LLMClient, LLMPolicyError, LLMSettings
from triad_common.llm_usage import llm_context

pytestmark = pytest.mark.unit

SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
          "additionalProperties": False}
REQUEST = httpx.Request("POST", "http://localhost:11434/v1/chat/completions")
USAGE = SimpleNamespace(prompt_tokens=30, completion_tokens=6)


def answer(text: str, usage: object = USAGE, finish: str = "stop") -> SimpleNamespace:
    choice = SimpleNamespace(message=SimpleNamespace(content=text), finish_reason=finish)
    return SimpleNamespace(choices=[choice], usage=usage)


class FakeOpenAI:
    """Returns (or raises) the given items in order and counts the calls."""

    def __init__(self, *items: object) -> None:
        self.items, self.calls = list(items), 0
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._next))
        self.embeddings = SimpleNamespace(create=self._next)

    def _next(self, **_kwargs: object) -> object:
        self.calls += 1
        item = self.items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def make(tmp_path, *items: object, **settings: object) -> tuple[LLMClient, FakeOpenAI]:
    fake = FakeOpenAI(*items)
    base = {"models": {"grc": "test-model"}, "usage_log": str(tmp_path / "log" / "usage.jsonl")}
    return LLMClient(LLMSettings(**(base | settings)), client=fake), fake  # type: ignore[arg-type]


def ask(client: LLMClient, system: str = "s", user: str = "u"):
    return client.complete_json(role="grc", system=system, user=user, schema=SCHEMA)


def records(client: LLMClient) -> list[dict]:
    with open(client.settings.usage_log, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


def test_record_has_the_fields_and_measured_counts(tmp_path) -> None:
    client, _ = make(tmp_path, answer('{"ok": true}'))
    with llm_context(run_id="RUN-1", unit="document"):
        ask(client)
    (record,) = records(client)
    assert set(record) == {"time", "kind", "module", "role", "model", "run_id", "unit", "attempt", "outcome",
                           "latency_s", "prompt_tokens", "output_tokens", "estimated", "fallback"}
    assert (record["module"], record["role"], record["model"]) == ("grc", "grc", "test-model")
    assert (record["run_id"], record["unit"], record["outcome"]) == ("RUN-1", "document", "ok")
    assert (record["prompt_tokens"], record["output_tokens"], record["estimated"]) == (30, 6, False)


@pytest.mark.parametrize("usage", [None, SimpleNamespace(prompt_tokens=30, completion_tokens=None)])
def test_missing_counts_are_estimated_and_marked(tmp_path, usage) -> None:
    client, _ = make(tmp_path, answer('{"ok": true}', usage=usage))
    ask(client, system="a" * 40, user="b" * 40)
    (record,) = records(client)
    assert record["estimated"] is True
    assert record["prompt_tokens"] == (20 if usage is None else 30)  # 80 characters / 4
    assert record["output_tokens"] == 3  # 12 characters / 4


def test_one_record_per_attempt_and_no_text_anywhere(tmp_path, caplog) -> None:
    client, _ = make(
        tmp_path,
        APITimeoutError(request=REQUEST),
        APIConnectionError(message="SECRET-ERROR", request=REQUEST),
        answer("SECRET-ANSWER not json"),
        answer('{"ok": "SECRET-VALUE"}'),
        answer("SECRET-LOOP", finish="length"),
        answer('{"ok": true}'),
        max_attempts=6,
    )
    with caplog.at_level(logging.DEBUG, logger="triad_common.llm.usage"):
        ask(client, system="SECRET-SYSTEM", user="SECRET-USER")
    rows = records(client)
    assert [r["outcome"] for r in rows] == [
        "timeout", "connection_error", "invalid_json", "schema_error", "length", "ok"]
    assert [r["attempt"] for r in rows] == [1, 2, 3, 4, 5, 6]
    assert rows[0]["prompt_tokens"] is None and rows[0]["estimated"] is False  # no answer: unknown, not guessed
    with open(client.settings.usage_log, encoding="utf-8") as handle:
        assert "SECRET" not in handle.read() + caplog.text


def test_refused_request_is_recorded_and_still_raised(tmp_path) -> None:
    error = APIStatusError("SECRET", response=httpx.Response(404, request=REQUEST), body=None)
    client, _ = make(tmp_path, error)
    with pytest.raises(APIStatusError):
        ask(client)
    assert [r["outcome"] for r in records(client)] == ["client_error"]


def test_embeddings_are_metered(tmp_path) -> None:
    response = SimpleNamespace(data=[SimpleNamespace(embedding=[0.1])], usage=SimpleNamespace(prompt_tokens=7))
    client, _ = make(tmp_path, response)
    with llm_context(module="grc"):
        assert client.embed(["text"], model="test-embed") == [[0.1]]
    (record,) = records(client)
    assert (record["kind"], record["module"], record["role"], record["prompt_tokens"]) == ("embed", "grc", None, 7)


def not_writable(tmp_path, monkeypatch, how: str) -> str:
    """A log path that cannot be written, as in a container that runs as a non-root user."""
    llm_usage._warn_not_written.cache_clear()
    if how == "permission":
        def refuse(*_args: object, **_kwargs: object) -> None:
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(llm_usage.Path, "mkdir", refuse)
    (tmp_path / "file").write_text("", encoding="utf-8")  # a file where the log folder should be
    return str(tmp_path / "file" / "usage.jsonl")


@pytest.mark.parametrize("how", ["permission", "parent_is_a_file"])
def test_unwritable_log_sends_every_record_to_stderr_and_warns_once(
    tmp_path, monkeypatch, caplog, capsys, how
) -> None:
    path = not_writable(tmp_path, monkeypatch, how)
    client, _ = make(tmp_path, answer('{"ok": true}'), answer('{"ok": true}'), usage_log=path)
    with llm_context(run_id="RUN-1"):
        assert ask(client, user="SECRET-USER").data == {"ok": True}
        assert ask(client).data == {"ok": True}
    printed = capsys.readouterr().err
    rows = [json.loads(line) for line in printed.splitlines() if line.startswith("{")]
    assert [(r["run_id"], r["outcome"], r["prompt_tokens"]) for r in rows] == [("RUN-1", "ok", 30)] * 2
    assert caplog.text.count("usage log not written") == 1
    assert "SECRET" not in printed + caplog.text


def test_closed_stderr_does_not_break_the_call(tmp_path, monkeypatch) -> None:
    path = not_writable(tmp_path, monkeypatch, "parent_is_a_file")
    closed = io.StringIO()
    closed.close()
    monkeypatch.setattr(llm_usage.sys, "stderr", closed)
    client, _ = make(tmp_path, answer('{"ok": true}'), usage_log=path)
    assert ask(client).data == {"ok": True}


def test_written_records_are_not_repeated_on_stderr(tmp_path, capsys) -> None:
    client, _ = make(tmp_path, answer('{"ok": true}'))
    with llm_context(run_id="RUN-1"):
        ask(client)
    assert len(records(client)) == 1 and '"latency_s"' not in capsys.readouterr().err


def test_call_without_run_id_is_metered_and_warned_once(tmp_path, caplog) -> None:
    llm_usage._warn_no_run_id.cache_clear()
    client, _ = make(tmp_path, answer('{"ok": true}'), answer('{"ok": true}'))
    ask(client)
    ask(client)
    assert [r["run_id"] for r in records(client)] == [None, None]
    assert caplog.text.count("without a run_id") == 1


def test_context_keeps_outer_values_and_refuses_free_text(tmp_path) -> None:
    client, _ = make(tmp_path, answer('{"ok": true}'))
    with llm_context(run_id="RUN-1"), llm_context(unit="alert"):
        ask(client)
    assert (records(client)[0]["run_id"], records(client)[0]["unit"]) == ("RUN-1", "alert")
    with pytest.raises(ValueError, match="run_id"), llm_context(run_id="the user asked about payroll"):
        pass


@pytest.mark.parametrize("url", [
    "https://api.example.com/v1", "http://10.0.0.5:11434/v1", "http://localhost.example.com/v1",
    "http://localhost@example.com/v1", "http://host.docker.internal:11434/v1", "localhost:11434/v1",
])
def test_non_local_host_is_refused_before_anything_is_sent(tmp_path, url) -> None:
    client, fake = make(tmp_path, base_url=url)
    with pytest.raises(LLMPolicyError, match="not local.*LLM_ALLOWED_HOSTS"):
        ask(client)
    with pytest.raises(LLMPolicyError):
        client.embed(["text"], model="test-embed")
    assert fake.calls == 0


@pytest.mark.parametrize("url", ["http://localhost:11434/v1", "http://127.0.0.1:11434/v1", "http://llm:11434/v1",
                                 "http://[::1]:11434/v1"])
def test_local_hosts_are_accepted(tmp_path, url) -> None:
    client, _ = make(tmp_path, answer('{"ok": true}'), base_url=url)
    assert ask(client).data == {"ok": True}


def test_environment_can_add_a_host(monkeypatch) -> None:
    monkeypatch.setenv("LLM_BASE_URL", "http://host.docker.internal:11434/v1")
    monkeypatch.setenv("LLM_ALLOWED_HOSTS", " Host.Docker.Internal , other-box ")
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    settings = LLMSettings.from_env()
    assert settings.allowed_hosts == ("host.docker.internal", "other-box")
    LLMClient(settings, client=FakeOpenAI())._check_policy("lab")  # type: ignore[arg-type]


def test_compose_llm_service_from_the_environment_is_local_and_example_com_is_not(monkeypatch) -> None:
    """H-14 sets LLM_BASE_URL to the compose service "llm"; it needs no LLM_ALLOWED_HOSTS entry."""
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    monkeypatch.delenv("LLM_ALLOWED_HOSTS", raising=False)
    monkeypatch.setenv("LLM_BASE_URL", "http://llm:11434/v1")
    LLMClient(LLMSettings.from_env(), client=FakeOpenAI())._check_policy("lab")  # type: ignore[arg-type]
    monkeypatch.setenv("LLM_BASE_URL", "http://example.com:11434/v1")
    with pytest.raises(LLMPolicyError, match="'example.com' is not local"):
        LLMClient(LLMSettings.from_env(), client=FakeOpenAI())._check_policy("lab")  # type: ignore[arg-type]
