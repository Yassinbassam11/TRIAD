"""Postgres version of MemoryMappingStore (A-04): same methods, so the API does not change. A restart keeps the
mapping runs and the CISO's link reviews.

Tables in schema grc (role grc_svc, D-004):
- grc.mapping_runs: one row per regulation code, the newest run. The checked links and the view are JSON, because they
  are always read and written together.
- grc.link_decisions: one row per decision, only ever added to. Decisions of an older run stay here after "Map again",
  but the new run does not use them: its links are new proposals.

- start(): one INSERT ... ON CONFLICT ... WHERE status <> 'processing', so two starts at once cannot both win.
- review(): locks the run's row (SELECT ... FOR UPDATE), so two decisions run one after the other and none is lost.
- create_tables(): also marks runs left in 'processing' as failed, because a restart stops the background task.
Limits: the audit entry is written on its own connection, so it stays even if saving the decision then fails. If the
database is down when a run ends, the run stays 'processing' until GRC restarts.
"""
from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, astuple

import psycopg
from psycopg.types.json import Jsonb

from grc.intake import utc_now
from grc.mapping.links import FrameworkSpecific, Link, MappingSet, Refused
from grc.mapping.registry import BuildView, MappingBusy, MappingRun, ReviewStep, WrongRun
from grc.mapping.review import LinkDecision
from grc.store import StoreUnavailable

CREATE_TABLES = """
CREATE TABLE IF NOT EXISTS grc.mapping_runs (
    code                    text PRIMARY KEY,
    started_by              text NOT NULL,
    regulation_uploaded_at  text NOT NULL,
    status                  text NOT NULL CHECK (status IN ('processing', 'done', 'failed')),
    reason                  text,
    started_at              text NOT NULL,
    finished_at             text,
    view                    jsonb,
    mapping                 jsonb
);
CREATE TABLE IF NOT EXISTS grc.link_decisions (
    id               bigserial PRIMARY KEY,
    code             text NOT NULL,
    run_finished_at  text NOT NULL,
    obligation_id    text NOT NULL,
    control_id       text NOT NULL,
    status           text NOT NULL CHECK (status IN ('human_approved', 'rejected')),
    reason           text NOT NULL,
    decided_by       text NOT NULL,
    decided_at       text NOT NULL
);
CREATE INDEX IF NOT EXISTS link_decisions_run ON grc.link_decisions (code, run_finished_at);
"""
INTERRUPTED = """
UPDATE grc.mapping_runs SET status = 'failed', reason = 'interrupted: GRC restarted during the mapping',
       finished_at = %s WHERE status = 'processing'
"""
START = """
INSERT INTO grc.mapping_runs (code, started_by, regulation_uploaded_at, status, started_at)
VALUES (%s, %s, %s, 'processing', %s)
ON CONFLICT (code) DO UPDATE SET started_by = EXCLUDED.started_by, status = 'processing', reason = NULL,
       regulation_uploaded_at = EXCLUDED.regulation_uploaded_at, started_at = EXCLUDED.started_at,
       finished_at = NULL, view = NULL, mapping = NULL
WHERE grc.mapping_runs.status <> 'processing'
RETURNING code
"""
FINISH = "UPDATE grc.mapping_runs SET status = 'done', finished_at = %s, view = %s, mapping = %s WHERE code = %s"
FAIL = "UPDATE grc.mapping_runs SET status = 'failed', reason = %s, finished_at = %s WHERE code = %s"
SELECT_RUN = """
SELECT code, started_by, regulation_uploaded_at, status, reason, started_at, finished_at, view, mapping
FROM grc.mapping_runs WHERE code = %s
"""
LOCK_RUN = SELECT_RUN + " FOR UPDATE"
SELECT_DECISIONS = """
SELECT obligation_id, control_id, status, reason, decided_by, decided_at
FROM grc.link_decisions WHERE code = %s AND run_finished_at = %s ORDER BY id
"""
ADD_DECISION = """
INSERT INTO grc.link_decisions (code, run_finished_at, obligation_id, control_id, status, reason, decided_by,
                                decided_at)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
"""
SAVE_REVIEW = "UPDATE grc.mapping_runs SET view = %s, mapping = %s WHERE code = %s"

log = logging.getLogger("grc.mapping.pg_registry")


def from_json(data: dict) -> MappingSet:
    """The MappingSet that asdict() turned into `data`. A refused proposal with a control_id was a link."""
    return MappingSet(
        links=[Link(**k) for k in data["links"]],
        specific=[FrameworkSpecific(**s) for s in data["specific"]],
        rejected=[Refused((Link if "control_id" in r["proposal"] else FrameworkSpecific)(**r["proposal"]), r["reason"])
                  for r in data["rejected"]])


class PostgresMappingStore:
    def __init__(self, url: str) -> None:
        self.url = url  # GRC_DATABASE_URL, role grc_svc

    @contextmanager
    def _connect(self) -> Iterator[psycopg.Connection]:
        """Same as PostgresStore._connect: 'database down' becomes StoreUnavailable (503), not a 500."""
        try:
            with psycopg.connect(self.url, connect_timeout=3) as conn:
                yield conn
        except psycopg.OperationalError as error:
            raise StoreUnavailable(f"database unavailable: {type(error).__name__}") from error

    @staticmethod
    def _read(conn: psycopg.Connection, query: str, code: str) -> MappingRun | None:
        row = conn.execute(query, (code,)).fetchone()
        if row is None:
            return None
        *fields, mapping = row
        run = MappingRun(*fields, mapping=from_json(mapping) if mapping else None)
        run.decisions = [LinkDecision(*d) for d in conn.execute(SELECT_DECISIONS, (code, run.finished_at))]
        return run

    def create_tables(self) -> None:
        with self._connect() as conn:
            conn.execute(CREATE_TABLES)
            count = conn.execute(INTERRUPTED, (utc_now(),)).rowcount
        if count:
            log.warning("%d mapping run(s) marked failed: interrupted by a restart", count)

    def start(self, code: str, started_by: str, regulation_uploaded_at: str) -> MappingRun:
        run = MappingRun(code, started_by, regulation_uploaded_at)
        with self._connect() as conn:
            if conn.execute(START, (code, started_by, regulation_uploaded_at, run.started_at)).fetchone() is None:
                raise MappingBusy(f"{code} is already being mapped")
        return run

    def finish(self, code: str, view: dict, mapping: MappingSet) -> None:
        with self._connect() as conn:
            conn.execute(FINISH, (utc_now(), Jsonb(view), Jsonb(asdict(mapping)), code))

    def fail(self, code: str, reason: str) -> None:
        with self._connect() as conn:
            conn.execute(FAIL, (reason, utc_now(), code))

    def review(self, code: str, finished_at: str, step: ReviewStep, build: BuildView) -> LinkDecision:
        with self._connect() as conn:  # one transaction: the decision, the links and the view, or nothing
            run = self._read(conn, LOCK_RUN, code)
            if run is None or run.status != "done" or run.finished_at != finished_at:
                raise WrongRun(f"{code} was mapped again: reload the page and read the new links")
            mapping, decision = step(run.mapping)  # raises on a broken rule: rolled back, nothing saved
            view = build(mapping, [*run.decisions, decision])
            conn.execute(ADD_DECISION, (code, finished_at, *astuple(decision)))
            conn.execute(SAVE_REVIEW, (Jsonb(view), Jsonb(asdict(mapping)), code))
        return decision

    def get(self, code: str) -> MappingRun | None:
        with self._connect() as conn:
            return self._read(conn, SELECT_RUN, code)
