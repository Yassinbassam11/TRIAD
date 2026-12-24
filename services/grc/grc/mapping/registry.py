"""Mapping runs, kept in memory (A-04). One run per regulation code: processing -> done | failed.

A mapping run is one model call per obligation (minutes for a long law), so it runs in the background. A restart
loses the result: run it again. A Postgres version is not built yet.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field

from grc.intake import utc_now


class MappingBusy(Exception):
    """A mapping run for this regulation is still going."""


@dataclass
class MappingRun:
    code: str
    started_by: str
    regulation_uploaded_at: str          # which upload of the regulation was mapped
    status: str = "processing"           # processing | done | failed
    reason: str | None = None
    started_at: str = field(default_factory=utc_now)
    finished_at: str | None = None
    view: dict | None = None             # grc.mapping.view.build_view(), when done


class MemoryMappingStore:
    def __init__(self) -> None:
        self._runs: dict[str, MappingRun] = {}
        self._lock = threading.Lock()

    def start(self, code: str, started_by: str, regulation_uploaded_at: str) -> MappingRun:
        """A new run replaces a finished one; refused while one is processing."""
        with self._lock:
            old = self._runs.get(code)
            if old and old.status == "processing":
                raise MappingBusy(f"{code} is already being mapped (started {old.started_at} by {old.started_by})")
            run = MappingRun(code, started_by, regulation_uploaded_at)
            self._runs[code] = run
            return run

    def finish(self, code: str, view: dict) -> None:
        with self._lock:
            run = self._runs[code]
            run.view, run.status, run.finished_at = view, "done", utc_now()

    def fail(self, code: str, reason: str) -> None:
        with self._lock:
            run = self._runs[code]
            run.status, run.reason, run.finished_at = "failed", reason, utc_now()

    def get(self, code: str) -> MappingRun | None:
        with self._lock:
            return self._runs.get(code)
