"""Mapping runs (A-04). One run per regulation code: processing -> done | failed.

A mapping run is one model call per obligation (minutes for a long law), so it runs in the background. This store is
for tests and GRC_STORE=memory: a restart loses the runs and the reviews. With a database, PostgresMappingStore
(pg_registry.py) keeps both. A new run starts with no decisions: its links are new proposals.
"""
from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field

from grc.intake import utc_now
from grc.mapping.links import MappingSet
from grc.mapping.review import LinkDecision

ReviewStep = Callable[[MappingSet], tuple[MappingSet, LinkDecision]]    # review.decide_link with its inputs
BuildView = Callable[[MappingSet, list[LinkDecision]], dict]


class WrongRun(Exception):
    """The run is not finished, or it is not the run the reviewer was looking at."""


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
    mapping: MappingSet | None = None    # the checked links with their review status, when done
    decisions: list[LinkDecision] = field(default_factory=list)  # every decision, oldest first


class MemoryMappingStore:
    def __init__(self) -> None:
        self._runs: dict[str, MappingRun] = {}
        self._lock = threading.Lock()

    def create_tables(self) -> None:
        """Nothing to create in memory; here so both stores have the same methods."""

    def start(self, code: str, started_by: str, regulation_uploaded_at: str) -> MappingRun:
        """A new run replaces a finished one; refused while one is processing."""
        with self._lock:
            old = self._runs.get(code)
            if old and old.status == "processing":
                raise MappingBusy(f"{code} is already being mapped (started {old.started_at} by {old.started_by})")
            run = MappingRun(code, started_by, regulation_uploaded_at)
            self._runs[code] = run
            return run

    def finish(self, code: str, view: dict, mapping: MappingSet) -> None:
        with self._lock:
            run = self._runs[code]
            run.mapping, run.view, run.status, run.finished_at = mapping, view, "done", utc_now()

    def review(self, code: str, finished_at: str, step: ReviewStep, build: BuildView) -> LinkDecision:
        """Apply one decision and rebuild the view. One at a time: two reviewers cannot overwrite each other."""
        with self._lock:
            run = self._runs[code]
            if run.status != "done" or run.finished_at != finished_at:
                raise WrongRun(f"{code} was mapped again: reload the page and read the new links")
            mapping, decision = step(run.mapping)
            decisions = [*run.decisions, decision]
            run.view = build(mapping, decisions)
            run.mapping, run.decisions = mapping, decisions
            return decision

    def fail(self, code: str, reason: str) -> None:
        with self._lock:
            run = self._runs[code]
            run.status, run.reason, run.finished_at = "failed", reason, utc_now()

    def get(self, code: str) -> MappingRun | None:
        with self._lock:
            return self._runs.get(code)
