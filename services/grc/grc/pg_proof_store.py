"""Postgres version of MemoryProofStore (A-12 step 3): same methods, so the API does not change.

Table grc.proof_requests: one row per control test request (request_id = PTP-<control>-<asset>), holding the
request, its status (proposed, approved, rejected) and the CISO's decision. The history of every proposal and
decision is in common.audit_log (hash chain), not here.
- create_tables() creates the table if it is missing. Unlike treatments there is no row to add: a request exists only
  after someone proposes it.
- change() first takes a transaction lock on the request_id (pg_advisory_xact_lock), then reads the row, runs the rule
  step and saves. The lock also works for a request that does not exist yet, which a row lock (SELECT ... FOR UPDATE)
  cannot do. So two people proposing the same test, or two CISOs deciding on it, at the same moment run one after
  the other: the second sees the first one's result and the rule refuses it.
Limit: the audit entry is written by triad_common's AuditLog on its own connection, so it is committed even if
saving the row then fails (rare: same database). The log then shows a decision that did not take effect.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import psycopg

from grc.proof import TestRequest
from grc.proof_approval import Step, Tracked, UnknownRequest
from grc.store import StoreUnavailable

# Column order shared by every statement below and by to_row() / to_tracked(): change one, change all.
COLUMNS = ("request_id", "control_id", "control_name", "asset_id", "cwe_ids", "mitre_technique_id", "attempt",
           "pass_when", "reason", "status", "provenance", "proposed_by", "proposed_at", "decided_by", "decided_at",
           "rationale")
CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS grc.proof_requests (
    request_id         text PRIMARY KEY,
    control_id         text NOT NULL,
    control_name       text NOT NULL,
    asset_id           text NOT NULL,
    cwe_ids            text[] NOT NULL,
    mitre_technique_id text NOT NULL,
    attempt            text NOT NULL,
    pass_when          text NOT NULL,
    reason             text NOT NULL,
    status             text NOT NULL CHECK (status IN ('proposed', 'approved', 'rejected')),
    provenance         text NOT NULL,
    proposed_by        text NOT NULL,
    proposed_at        text NOT NULL,
    decided_by         text,
    decided_at         text,
    rationale          text
)
"""
# The statements are written out in full, like in pg_treatment_store.py. A test checks that every one of them lists
# exactly the columns of COLUMNS, in that order.
SELECT_ALL = """
SELECT request_id, control_id, control_name, asset_id, cwe_ids, mitre_technique_id, attempt, pass_when, reason,
       status, provenance, proposed_by, proposed_at, decided_by, decided_at, rationale
FROM grc.proof_requests ORDER BY request_id COLLATE "C"
"""   # COLLATE "C" = plain byte order, the same order Python's sorted() gives the memory store
SELECT_ONE = """
SELECT request_id, control_id, control_name, asset_id, cwe_ids, mitre_technique_id, attempt, pass_when, reason,
       status, provenance, proposed_by, proposed_at, decided_by, decided_at, rationale
FROM grc.proof_requests WHERE request_id = %s
"""
LOCK = "SELECT pg_advisory_xact_lock(hashtext(%s))"
SAVE = """
INSERT INTO grc.proof_requests (request_id, control_id, control_name, asset_id, cwe_ids, mitre_technique_id, attempt,
       pass_when, reason, status, provenance, proposed_by, proposed_at, decided_by, decided_at, rationale)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (request_id) DO UPDATE SET
       control_id = EXCLUDED.control_id, control_name = EXCLUDED.control_name, asset_id = EXCLUDED.asset_id,
       cwe_ids = EXCLUDED.cwe_ids, mitre_technique_id = EXCLUDED.mitre_technique_id, attempt = EXCLUDED.attempt,
       pass_when = EXCLUDED.pass_when, reason = EXCLUDED.reason, status = EXCLUDED.status,
       provenance = EXCLUDED.provenance, proposed_by = EXCLUDED.proposed_by, proposed_at = EXCLUDED.proposed_at,
       decided_by = EXCLUDED.decided_by, decided_at = EXCLUDED.decided_at, rationale = EXCLUDED.rationale
"""


def to_tracked(row: tuple) -> Tracked:
    (request_id, control_id, control_name, asset_id, cwe_ids, technique, attempt, pass_when, reason, status,
     provenance, proposed_by, proposed_at, decided_by, decided_at, rationale) = row
    request = TestRequest(request_id, control_id, control_name, asset_id, tuple(cwe_ids), technique, attempt,
                          pass_when, reason, status, provenance)
    return Tracked(request, proposed_by, proposed_at, decided_by, decided_at, rationale)


def to_row(tracked: Tracked) -> tuple:
    r = tracked.request
    return (r.request_id, r.control_id, r.control_name, r.asset_id, list(r.cwe_ids), r.mitre_technique_id, r.attempt,
            r.pass_when, r.reason, r.status, r.provenance, tracked.proposed_by, tracked.proposed_at,
            tracked.decided_by, tracked.decided_at, tracked.rationale)


class PostgresProofStore:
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

    def create_tables(self) -> None:
        with self._connect() as conn:
            conn.execute(CREATE_TABLE)

    def all(self) -> list[Tracked]:
        with self._connect() as conn:
            return [to_tracked(row) for row in conn.execute(SELECT_ALL)]

    def change(self, request_id: str, step: Step, create: bool = False) -> Tracked:
        with self._connect() as conn:  # one transaction; the lock is held until it ends
            conn.execute(LOCK, (request_id,))
            row = conn.execute(SELECT_ONE, (request_id,)).fetchone()
            if row is None and not create:
                raise UnknownRequest(request_id)
            new = step(to_tracked(row) if row else None)  # raises on a broken rule: rolled back, nothing saved
            conn.execute(SAVE, to_row(new))
        return new
