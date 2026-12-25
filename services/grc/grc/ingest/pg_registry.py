"""Postgres version of MemoryRegulationStore (A-03): same methods, so the API does not change.

Tables in schema grc (role grc_svc, D-004): one row per regulation, one per kept obligation, one per rejected quote,
one per text part the model could not answer (skipped: NOT read, a person must read it).
- start(): a single INSERT ... ON CONFLICT (code) DO UPDATE ... WHERE status <> 'processing'. It returns no row
  when the code is still processing, so two uploads at the same moment cannot both start (no SELECT-then-INSERT gap).
  A new upload replaces the old obligations, rejected quotes and skipped parts of that code.
- create_tables(): also marks runs left in 'processing' as failed, because a restart stops the background task.
"""
from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager

import psycopg

from grc.ingest.obligations import Extraction, Obligation, Rejected, Skipped
from grc.ingest.registry import RegulationBusy, RegulationRecord
from grc.intake import utc_now
from grc.store import StoreUnavailable

CREATE_TABLES = """
CREATE TABLE IF NOT EXISTS grc.regulations (
    code          text PRIMARY KEY,
    filename      text NOT NULL,
    pages         integer NOT NULL,
    clause_count  integer NOT NULL,
    status        text NOT NULL CHECK (status IN ('processing', 'done', 'failed')),
    reason        text,
    uploaded_at   text NOT NULL,
    finished_at   text
);
CREATE TABLE IF NOT EXISTS grc.obligations (
    obligation_id text PRIMARY KEY,
    code          text NOT NULL REFERENCES grc.regulations (code) ON DELETE CASCADE,
    clause_id     text NOT NULL,
    page_start    integer NOT NULL,
    page_end      integer NOT NULL,
    quote         text NOT NULL,
    obligation    text NOT NULL,
    actor         text NOT NULL,
    extracted_by  text NOT NULL
);
CREATE TABLE IF NOT EXISTS grc.rejected_quotes (
    id        bigserial PRIMARY KEY,
    code      text NOT NULL REFERENCES grc.regulations (code) ON DELETE CASCADE,
    clause_id text NOT NULL,
    quote     text NOT NULL,
    reason    text NOT NULL
);
CREATE TABLE IF NOT EXISTS grc.skipped_parts (
    id        bigserial PRIMARY KEY,
    code      text NOT NULL REFERENCES grc.regulations (code) ON DELETE CASCADE,
    clause_id text NOT NULL,
    part      integer NOT NULL,
    chars     integer NOT NULL,
    reason    text NOT NULL
);
"""
INTERRUPTED = """
UPDATE grc.regulations SET status = 'failed', reason = 'interrupted: GRC restarted during extraction',
       finished_at = %s WHERE status = 'processing'
"""
START = """
INSERT INTO grc.regulations (code, filename, pages, clause_count, status, uploaded_at)
VALUES (%s, %s, %s, %s, 'processing', %s)
ON CONFLICT (code) DO UPDATE SET filename = EXCLUDED.filename, pages = EXCLUDED.pages,
       clause_count = EXCLUDED.clause_count, status = 'processing', reason = NULL,
       uploaded_at = EXCLUDED.uploaded_at, finished_at = NULL
WHERE grc.regulations.status <> 'processing'
RETURNING code
"""
INSERT_OBLIGATION = """
INSERT INTO grc.obligations (obligation_id, code, clause_id, page_start, page_end, quote, obligation, actor,
                             extracted_by)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
"""
SELECT_OBLIGATIONS = """
SELECT obligation_id, code, clause_id, page_start, page_end, quote, obligation, actor, extracted_by
FROM grc.obligations WHERE code = %s ORDER BY obligation_id
"""
INSERT_REJECTED = "INSERT INTO grc.rejected_quotes (code, clause_id, quote, reason) VALUES (%s, %s, %s, %s)"
INSERT_SKIPPED = "INSERT INTO grc.skipped_parts (code, clause_id, part, chars, reason) VALUES (%s, %s, %s, %s, %s)"

log = logging.getLogger("grc.ingest.pg_registry")


class PostgresRegulationStore:
    def __init__(self, url: str):
        self.url = url  # GRC_DATABASE_URL, role grc_svc

    @contextmanager
    def _connect(self) -> Iterator[psycopg.Connection]:
        """Same as PostgresStore._connect: 'database down' becomes StoreUnavailable (503), not a 500."""
        try:
            with psycopg.connect(self.url, connect_timeout=3) as conn:
                yield conn
        except psycopg.OperationalError as error:
            raise StoreUnavailable(f"database unavailable: {type(error).__name__}") from error

    def create_tables(self) -> None:
        with self._connect() as conn:
            conn.execute(CREATE_TABLES)
            count = conn.execute(INTERRUPTED, (utc_now(),)).rowcount
        if count:
            log.warning("%d regulation upload(s) marked failed: interrupted by a restart", count)

    def start(self, code: str, filename: str, pages: int, clause_count: int) -> RegulationRecord:
        record = RegulationRecord(code, filename, pages, clause_count)
        with self._connect() as conn:  # one transaction: the old results go with the new start
            if conn.execute(START, (code, filename, pages, clause_count, record.uploaded_at)).fetchone() is None:
                raise RegulationBusy(f"{code} is still being processed")
            conn.execute("DELETE FROM grc.obligations WHERE code = %s", (code,))
            conn.execute("DELETE FROM grc.rejected_quotes WHERE code = %s", (code,))
            conn.execute("DELETE FROM grc.skipped_parts WHERE code = %s", (code,))
        return record

    def finish(self, code: str, extraction: Extraction) -> None:
        with self._connect() as conn:  # one transaction: all obligations and the status, or nothing
            with conn.cursor() as cur:
                cur.executemany(INSERT_OBLIGATION, [
                    (o.obligation_id, code, o.clause_id, o.page_start, o.page_end, o.quote, o.obligation, o.actor,
                     o.extracted_by) for o in extraction.obligations])
                cur.executemany(INSERT_REJECTED, [
                    (code, r.clause_id, r.quote, r.reason) for r in extraction.rejected])
                cur.executemany(INSERT_SKIPPED, [
                    (code, s.clause_id, s.part, s.chars, s.reason) for s in extraction.skipped])
            conn.execute("UPDATE grc.regulations SET status = 'done', finished_at = %s WHERE code = %s",
                         (utc_now(), code))

    def fail(self, code: str, reason: str) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE grc.regulations SET status = 'failed', reason = %s, finished_at = %s WHERE code = %s",
                         (reason, utc_now(), code))

    def get(self, code: str) -> RegulationRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT code, filename, pages, clause_count, status, reason, uploaded_at, finished_at "
                               "FROM grc.regulations WHERE code = %s", (code,)).fetchone()
            if row is None:
                return None
            obligations = [Obligation(*o) for o in conn.execute(SELECT_OBLIGATIONS, (code,))]
            rejected = [Rejected(*r) for r in conn.execute(
                "SELECT clause_id, quote, reason FROM grc.rejected_quotes WHERE code = %s ORDER BY id", (code,))]
            skipped = [Skipped(*s) for s in conn.execute(
                "SELECT clause_id, part, chars, reason FROM grc.skipped_parts WHERE code = %s ORDER BY id", (code,))]
        return RegulationRecord(*row, extraction=Extraction(obligations, rejected, skipped))
