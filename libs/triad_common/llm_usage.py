"""Metering of LLM calls (task G-14, SRS E05-01): one record per attempt, counts and timing only.

A record never holds prompt, answer or error text. Records go to the logger "triad_common.llm.usage" and, when a
log path is set (LLM_USAGE_LOG), are appended to that file as JSON lines. A failed write never breaks the call: the
record goes to stderr as the same JSON line (kept by `docker logs`), with one warning per process.

A caller says which run its calls belong to; nothing else in the call changes:

    with llm_context(run_id="EXR-20261215-001", unit="finding"):
        client.complete_json(role="planner", ...)

The context follows async tasks, but not threads that the caller starts itself.
"""

from __future__ import annotations

import json
import logging
import math
import re
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger("triad_common.llm.usage")

MODULE_BY_ROLE = {"planner": "red", "triage": "blue", "grc": "grc"}
_LABEL = re.compile(r"[A-Za-z0-9._:-]{1,64}")  # an ID or a short word, so free text cannot get into the log
_write_lock = threading.Lock()
_used: dict[tuple[str, str], int] = {}  # (run_id, role) -> tokens so far, in this process only
_used_lock = threading.Lock()


@dataclass(frozen=True)
class CallContext:
    run_id: str | None = None
    unit: str | None = None  # what the work is for, e.g. "finding", "alert", "document"
    module: str | None = None  # only needed for calls without a role (embeddings)


_context: ContextVar[CallContext | None] = ContextVar("llm_context", default=None)


@dataclass(frozen=True)
class UsageRecord:
    time: str  # UTC, ISO 8601
    kind: str  # "chat" or "embed"
    module: str | None
    role: str | None
    model: str
    run_id: str | None
    unit: str | None
    attempt: int
    outcome: str
    latency_s: float
    prompt_tokens: int | None  # None when the attempt got no answer
    output_tokens: int | None
    estimated: bool  # True when a count was guessed because the server did not send it
    fallback: bool  # True when this attempt used the role's fallback model


@contextmanager
def llm_context(run_id: str | None = None, unit: str | None = None, module: str | None = None) -> Iterator[None]:
    """Label every LLM call made inside the block. An inner block keeps the outer values it does not set."""
    for name, value in (("run_id", run_id), ("unit", unit), ("module", module)):
        if value is not None and not _LABEL.fullmatch(value):
            raise ValueError(f"{name} must be 1-64 letters, digits or . _ : - (an ID, not free text)")
    outer = _context.get() or CallContext()
    token = _context.set(CallContext(run_id or outer.run_id, unit or outer.unit, module or outer.module))
    try:
        yield
    finally:
        _context.reset(token)


def run_tokens(role: str) -> tuple[str, int] | None:
    """(run_id, tokens used so far by `role` in that run), or None when the call is not inside a run."""
    run_id = (_context.get() or CallContext()).run_id
    if run_id is None:
        return None
    with _used_lock:
        return run_id, _used.get((run_id, role), 0)


def reset_run_tokens() -> None:
    """Forget all counted tokens (for tests)."""
    with _used_lock:
        _used.clear()


def estimate_tokens(*texts: str) -> int:
    """Rough guess (4 characters per token), used only when the server sends no count. Low for Arabic."""
    return math.ceil(sum(len(t) for t in texts) / 4)


@lru_cache(maxsize=1)  # warn once per process, not on every call
def _warn_no_run_id() -> None:
    logger.warning("LLM call without a run_id: it is metered, but no run budget can apply (use llm_context)")


@lru_cache(maxsize=1)  # warn once per process; every record still goes to stderr
def _warn_not_written(path: str, error: str) -> None:
    logger.warning("LLM usage log not written to %s (%s): records go to stderr as JSON lines", path, error)


def _append(path: str, line: str) -> None:
    try:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with _write_lock, open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except (OSError, ValueError) as exc:
        _warn_not_written(path, type(exc).__name__)
        try:
            print(line, file=sys.stderr, flush=True)
        except (OSError, ValueError):  # stderr is closed: nothing left to write to, the call still works
            pass


def record_call(
    *,
    path: str,
    kind: str,
    role: str | None,
    model: str,
    attempt: int,
    outcome: str,
    latency_s: float,
    prompt_tokens: int | None = None,
    output_tokens: int | None = None,
    estimated: bool = False,
    fallback: bool = False,
) -> UsageRecord:
    context = _context.get() or CallContext()
    if context.run_id is None:
        _warn_no_run_id()
    record = UsageRecord(
        time=datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        kind=kind,
        module=context.module or MODULE_BY_ROLE.get(role or ""),
        role=role,
        model=model,
        run_id=context.run_id,
        unit=context.unit,
        attempt=attempt,
        outcome=outcome,
        latency_s=round(latency_s, 3),
        prompt_tokens=prompt_tokens,
        output_tokens=output_tokens,
        estimated=estimated,
        fallback=fallback,
    )
    if context.run_id and role:
        with _used_lock:
            key = (context.run_id, role)
            _used[key] = _used.get(key, 0) + (prompt_tokens or 0) + (output_tokens or 0)
    line = json.dumps(asdict(record))
    logger.info("llm_usage %s", line)
    if path:
        _append(path, line)
    return record
