"""Shared LLM client for TRIAD (task AI-01, decisions D-005 and D-006).

All Red, Blue and GRC LLM calls go through this module. It gives one OpenAI-compatible client with:
- a provider switch: local Ollama by default, a hosted API only for public or synthetic text (D-005);
- a timeout and a bounded number of retries, then a fallback model for the role if one is set (E06-01);
- an optional token budget per run and role (G-14);
- structured JSON output, checked against a JSON schema before the caller sees it;
- metering: every attempt is recorded with token counts and latency, never text (see llm_usage.py, G-14).

Configuration comes only from environment variables (see .env.example):
LLM_PROVIDER, LLM_BASE_URL, LLM_MODEL_PLANNER, LLM_MODEL_TRIAGE, LLM_MODEL_GRC, EMBEDDING_MODEL,
HOSTED_LLM_API_KEY, LLM_TIMEOUT_S, LLM_MAX_ATTEMPTS, LLM_MAX_TOKENS, LLM_REASONING_EFFORT, LLM_ALLOWED_HOSTS,
LLM_USAGE_LOG, LLM_BUDGET_PLANNER/TRIAGE/GRC, LLM_FALLBACK_PLANNER/TRIAGE/GRC.

Budgets (tokens per run_id and role; empty = unlimited) apply only inside llm_context(run_id=...). They are checked
BEFORE each attempt, so the attempt that crosses the line still runs: one call (or each of several parallel calls)
can overshoot. Counts live in this process only. A call that timed out has unknown tokens and counts as 0.

Timeouts: one retry, then one attempt with the role's fallback model, then LLMTimeoutError. The client only raises
or falls back; what happens next (deterministic path, queue) is the caller's decision.

With LLM_PROVIDER=ollama the base URL must point at localhost, 127.0.0.1, ::1, the compose service `llm`, or a host
named in LLM_ALLOWED_HOSTS (comma separated). Anything else is refused, so lab data cannot leave by a typo (D-005).
Calls to these local hosts also ignore HTTP_PROXY/HTTPS_PROXY.

LLM_MAX_TOKENS (default 512) is a loop guard: a model stuck repeating text is cut early and the call is
retried, instead of generating until the timeout.

LLM_REASONING_EFFORT="none" turns off hidden "thinking" in models such as Qwen 3.5. In our test this cut a
warm call from about 22 s to under 1 s (docs/evidence/llm_benchmark.md). Leave it empty for models
without a thinking mode.

Example (copy this into a service):

    from triad_common.llm import LLMClient

    schema = {
        "type": "object",
        "properties": {"verdict": {"type": "string", "enum": ["benign", "malicious"]}},
        "required": ["verdict"],
        "additionalProperties": False,
    }
    client = LLMClient.from_env()
    result = client.complete_json(
        role="triage",                       # "planner" (Red), "triage" (Blue) or "grc" (GRC)
        system="You are a SOC analyst. Answer only with JSON.",
        user="Alert: 50 failed logins for user svc_backup from 10.10.20.5 in 60 s.",
        schema=schema,
        data_class="lab",                    # lab data -> local model only (D-005)
    )
    print(result.data["verdict"], result.latency_s)
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from openai import APIConnectionError, APIStatusError, APITimeoutError, DefaultHttpxClient, OpenAI, RateLimitError

from triad_common.llm_usage import estimate_tokens, record_call, run_tokens

Provider = Literal["ollama", "hosted"]
Role = Literal["planner", "triage", "grc"]
# lab: lab telemetry, target responses, synthetic enterprise data -> local only.
# synthetic / public: clearly synthetic test data or public regulation text -> hosted allowed (D-005).
DataClass = Literal["lab", "synthetic", "public"]

HOSTED_ALLOWED: frozenset[str] = frozenset({"synthetic", "public"})
LOCAL_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "llm"})  # for LLM_PROVIDER=ollama
_ROLE_ENV = {"planner": "LLM_MODEL_PLANNER", "triage": "LLM_MODEL_TRIAGE", "grc": "LLM_MODEL_GRC"}
DEFAULT_FALLBACKS = {"triage": "llama3.2:3b"}  # none for planner (Red has its code order) and grc (it queues)
_THINK_BLOCK = re.compile(r"<think>.*?</think>", re.DOTALL)
_CODE_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$")


class LLMError(Exception):
    """Base error of this module."""


class LLMPolicyError(LLMError):
    """The request breaks the provider rule D-005 (for example lab data to a hosted model)."""


class LLMConfigError(LLMError):
    """Missing or wrong configuration (model name, provider, schema)."""


class LLMOutputError(LLMError):
    """The model did not return valid JSON that matches the schema after all attempts."""

    def __init__(self, message: str, last_raw: str, attempts: int) -> None:
        super().__init__(message)
        self.last_raw = last_raw
        self.attempts = attempts


class LLMTimeoutError(LLMOutputError):
    """The model did not answer in time, also after the retry and the fallback model (if one is set)."""


class BudgetExceeded(LLMError):  # noqa: N818 - name fixed by the G-14 design
    """The run has used up the token budget of this role. Nothing was sent."""


def _budgets_from_env() -> dict[str, int]:
    budgets = {}
    for role in _ROLE_ENV:
        name = f"LLM_BUDGET_{role.upper()}"
        value = os.getenv(name, "").strip()
        if not value:
            continue
        if not value.isdigit():
            raise LLMConfigError(f"{name} must be a whole number of tokens or empty, got {value!r}")
        budgets[role] = int(value)
    return budgets


@dataclass(frozen=True)
class LLMSettings:
    provider: Provider = "ollama"
    base_url: str = "http://localhost:11434/v1"
    api_key: str = "ollama"  # Ollama ignores the key, but the SDK needs a non-empty value.
    models: dict[str, str] = field(default_factory=dict)
    embedding_model: str = ""
    timeout_s: float = 120.0
    max_attempts: int = 3
    max_tokens: int = 512  # loop guard; normal answers in the AI-01 benchmark were far shorter
    reasoning_effort: str | None = None  # "none" disables thinking; None = do not send the field
    allowed_hosts: tuple[str, ...] = ()  # extra local hosts for provider "ollama"
    usage_log: str = ""  # JSON-lines file for usage records; empty = logger only
    budgets: dict[str, int] = field(default_factory=dict)  # role -> tokens per run; missing = unlimited
    fallbacks: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_FALLBACKS))  # role -> model, "" = none

    @classmethod
    def from_env(cls) -> LLMSettings:
        provider = os.getenv("LLM_PROVIDER", "ollama").strip().lower()
        if provider not in ("ollama", "hosted"):
            raise LLMConfigError(f"LLM_PROVIDER must be 'ollama' or 'hosted', got {provider!r}")
        api_key = os.getenv("HOSTED_LLM_API_KEY", "") if provider == "hosted" else "ollama"
        if provider == "hosted" and not api_key:
            raise LLMConfigError("LLM_PROVIDER=hosted needs HOSTED_LLM_API_KEY")
        return cls(
            provider=provider,  # type: ignore[arg-type]
            base_url=os.getenv("LLM_BASE_URL", cls.base_url),
            api_key=api_key,
            models={role: os.getenv(env, "") for role, env in _ROLE_ENV.items()},
            embedding_model=os.getenv("EMBEDDING_MODEL", ""),
            timeout_s=float(os.getenv("LLM_TIMEOUT_S", "120")),
            max_attempts=int(os.getenv("LLM_MAX_ATTEMPTS", "3")),
            max_tokens=int(os.getenv("LLM_MAX_TOKENS", "512")),
            reasoning_effort=os.getenv("LLM_REASONING_EFFORT") or None,
            allowed_hosts=tuple(
                h.strip().lower() for h in os.getenv("LLM_ALLOWED_HOSTS", "").split(",") if h.strip()
            ),
            usage_log=os.getenv("LLM_USAGE_LOG", "").strip(),
            budgets=_budgets_from_env(),
            fallbacks={
                role: os.getenv(f"LLM_FALLBACK_{role.upper()}", DEFAULT_FALLBACKS.get(role, "")).strip()
                for role in _ROLE_ENV
            },
        )


@dataclass(frozen=True)
class LLMResult:
    data: dict[str, Any]  # parsed JSON, already valid against the schema
    model: str
    latency_s: float  # time of the successful attempt only
    attempts: int
    raw: str  # model text as received, for logs and evidence


def parse_json_text(text: str) -> Any:
    """Parse model text as JSON. Removes <think> blocks and ``` fences some models add."""
    cleaned = _THINK_BLOCK.sub("", text).strip()
    cleaned = _CODE_FENCE.sub("", cleaned).strip()
    return json.loads(cleaned)


def _count(usage: Any, name: str) -> int | None:
    value = getattr(usage, name, None)
    return value if isinstance(value, int) else None


def _failure(exc: Exception) -> str:
    """Outcome name for a call that got no answer. Only the kind of error, never its text."""
    if isinstance(exc, APITimeoutError):  # a subclass of APIConnectionError, so test it first
        return "timeout"
    if isinstance(exc, RateLimitError):
        return "rate_limited"
    if isinstance(exc, APIStatusError):
        return "server_error" if exc.status_code >= 500 else "client_error"
    return "connection_error"


class LLMClient:
    def __init__(self, settings: LLMSettings, client: OpenAI | None = None) -> None:
        self.settings = settings
        # max_retries=0: the SDK must not retry on its own; this class counts every attempt.
        # A local model must be reached directly: trust_env=False ignores HTTP_PROXY/HTTPS_PROXY (D-005).
        direct = client is None and settings.provider == "ollama"
        self._client = client or OpenAI(
            base_url=settings.base_url, api_key=settings.api_key, timeout=settings.timeout_s, max_retries=0,
            http_client=DefaultHttpxClient(trust_env=False) if direct else None,
        )

    @classmethod
    def from_env(cls) -> LLMClient:
        return cls(LLMSettings.from_env())

    def _check_policy(self, data_class: DataClass) -> None:
        if self.settings.provider == "hosted" and data_class not in HOSTED_ALLOWED:
            raise LLMPolicyError(
                f"D-005: data_class={data_class!r} may not go to a hosted LLM; use LLM_PROVIDER=ollama"
            )
        if self.settings.provider == "ollama":
            host = urlsplit(self.settings.base_url).hostname
            if host not in LOCAL_HOSTS and host not in self.settings.allowed_hosts:
                raise LLMPolicyError(
                    f"D-005: LLM_BASE_URL host {host!r} is not local. With LLM_PROVIDER=ollama use one of "
                    f"{sorted(LOCAL_HOSTS)}, or add your own local host to LLM_ALLOWED_HOSTS."
                )

    def _meter(
        self, kind: str, role: Role | None, model: str, attempt: int, start: float, outcome: str, **counts: Any
    ) -> None:
        record_call(
            path=self.settings.usage_log, kind=kind, role=role, model=model, attempt=attempt,
            outcome=outcome, latency_s=time.perf_counter() - start, **counts,
        )

    def _check_budget(self, role: Role | None, model: str, attempt: int, fallback: bool) -> None:
        budget = self.settings.budgets.get(role or "")
        if budget is None:
            return
        run = run_tokens(role or "")
        if run is None or run[1] < budget:
            return
        self._meter("chat", role, model, attempt, time.perf_counter(), "budget_exceeded", fallback=fallback)
        raise BudgetExceeded(f"run {run[0]}: role {role} has used {run[1]} of {budget} tokens")

    def _model_for(self, role: Role | None, model: str | None) -> str:
        name = model or (self.settings.models.get(role, "") if role else "")
        if not name:
            raise LLMConfigError(f"No model set for role {role!r}; set {_ROLE_ENV.get(role or '', 'LLM_MODEL_*')}")
        return name

    def complete_json(
        self,
        *,
        system: str,
        user: str,
        schema: dict[str, Any],
        data_class: DataClass = "lab",
        role: Role | None = None,
        model: str | None = None,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        max_attempts: int | None = None,
        reasoning_effort: str | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> LLMResult:
        """Ask the model for JSON that matches `schema`; return it parsed and validated.

        On invalid output, the next attempt tells the model what was wrong. Raises LLMOutputError
        when no attempt succeeds, LLMTimeoutError (a subclass) when the model does not answer in time,
        BudgetExceeded when the run has no tokens left, LLMPolicyError when D-005 forbids the call.
        The fallback model is used only when the model comes from `role`, not when `model` is passed.
        """
        self._check_policy(data_class)
        model_name = self._model_for(role, model)
        try:
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema)
        except SchemaError as exc:
            raise LLMConfigError(f"Invalid JSON schema: {exc.message}") from exc

        attempts = max_attempts or self.settings.max_attempts
        effort = reasoning_effort or self.settings.reasoning_effort
        optional: dict[str, Any] = {"reasoning_effort": effort} if effort else {}
        messages: list[dict[str, str]] = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        response_format = {"type": "json_schema", "json_schema": {"name": "output", "schema": schema, "strict": True}}
        raw = ""
        last_problem = ""
        fallback = "" if model or self.settings.provider != "ollama" else self.settings.fallbacks.get(role or "", "")
        on_fallback, timed_out, timeouts, attempt = False, False, 0, 0
        while attempt < attempts:
            attempt += 1
            self._check_budget(role, model_name, attempt, on_fallback)
            start = time.perf_counter()
            try:
                resp = self._client.chat.completions.create(
                    model=model_name,
                    messages=messages,  # type: ignore[arg-type]
                    response_format=response_format,  # type: ignore[arg-type]
                    temperature=temperature,
                    max_tokens=max_tokens or self.settings.max_tokens,
                    extra_body=extra_body,
                    **optional,
                )
            except (APITimeoutError, APIConnectionError, RateLimitError) as exc:
                self._meter("chat", role, model_name, attempt, start, _failure(exc), fallback=on_fallback)
                last_problem = f"transport error: {type(exc).__name__}"
                if not isinstance(exc, APITimeoutError):
                    continue
                timeouts += 1
                if on_fallback:
                    timed_out = True
                elif timeouts == 2 or attempt == attempts:  # retried once, or no attempt left for a retry
                    if not fallback:
                        timed_out = True
                        break
                    model_name, on_fallback = fallback, True
                    attempts = attempt + 1  # exactly one attempt with the fallback model
                    messages = messages[:2]
                continue
            except APIStatusError as exc:
                self._meter("chat", role, model_name, attempt, start, _failure(exc), fallback=on_fallback)
                if exc.status_code >= 500 or on_fallback:  # a fallback that is not pulled ends as LLMTimeoutError
                    last_problem = f"server error {exc.status_code}"
                    continue
                raise  # 4xx (bad model name, bad request) will not fix itself by retrying
            latency = time.perf_counter() - start
            choice = resp.choices[0]
            raw = choice.message.content or ""
            usage = getattr(resp, "usage", None)
            prompt_tokens, output_tokens = _count(usage, "prompt_tokens"), _count(usage, "completion_tokens")
            counts = {
                "fallback": on_fallback,
                "estimated": prompt_tokens is None or output_tokens is None,
                "prompt_tokens": estimate_tokens(*(m["content"] for m in messages))
                if prompt_tokens is None else prompt_tokens,
                "output_tokens": estimate_tokens(raw) if output_tokens is None else output_tokens,
            }
            if choice.finish_reason == "length":
                # Cut at max_tokens: usually a repetition loop. Do not echo the loop back to the model.
                self._meter("chat", role, model_name, attempt, start, "length", **counts)
                last_problem = "answer too long, cut at max_tokens (possible repetition loop)"
                messages = messages[:2] + [
                    {
                        "role": "user",
                        "content": "Your last answer was too long and was cut. Reply with short JSON only.",
                    }
                ]
                continue
            try:
                data = parse_json_text(raw)
            except json.JSONDecodeError as exc:
                self._meter("chat", role, model_name, attempt, start, "invalid_json", **counts)
                last_problem = f"invalid JSON: {exc.msg}"
            else:
                errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
                self._meter("chat", role, model_name, attempt, start, "schema_error" if errors else "ok", **counts)
                if not errors:
                    return LLMResult(data=data, model=model_name, latency_s=latency, attempts=attempt, raw=raw)
                last_problem = "schema errors: " + "; ".join(e.message for e in errors[:3])
            # Feed the problem back so the next attempt can correct it.
            messages = messages[:2] + [
                {"role": "assistant", "content": raw},
                {"role": "user", "content": f"Your answer was rejected ({last_problem}). Reply again with JSON only."},
            ]
        error = LLMTimeoutError if on_fallback or timed_out else LLMOutputError
        raise error(f"{model_name}: no valid output after {attempt} attempts ({last_problem})", raw, attempt)

    def embed(self, texts: list[str], *, data_class: DataClass = "lab", model: str | None = None) -> list[list[float]]:
        """Return one embedding vector per text (for GRC retrieval / pgvector)."""
        self._check_policy(data_class)
        name = model or self.settings.embedding_model
        if not name:
            raise LLMConfigError("No embedding model set; set EMBEDDING_MODEL")
        start = time.perf_counter()
        try:
            resp = self._client.embeddings.create(model=name, input=texts)
        except (APIConnectionError, APIStatusError) as exc:
            self._meter("embed", None, name, 1, start, _failure(exc))
            raise
        tokens = _count(getattr(resp, "usage", None), "prompt_tokens")
        self._meter(
            "embed", None, name, 1, start, "ok", estimated=tokens is None,
            prompt_tokens=estimate_tokens(*texts) if tokens is None else tokens, output_tokens=0,
        )
        return [item.embedding for item in resp.data]
