"""Postgres version of MemoryTreatmentStore (A-08): same methods, so the API does not change.

Table grc.risk_treatments: one row per risk, the current treatment state. The history of every proposal and
decision is in common.audit_log (hash chain), not here.
- create_tables() adds a row in state 'assessed' for every risk in the scenarios that has none yet.
- change() locks the risk's row (SELECT ... FOR UPDATE) in one transaction: a second request for the same risk
  waits until the first is saved, then sees the new state. Two clicks cannot both sign.
Limit: the audit entry is written by triad_common's AuditLog on its own connection, so it is committed even if
saving the row then fails (rare: same database). The log then shows a decision that did not take effect.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import astuple

import psycopg

from grc.risk.treatment import Treatment
from grc.risk.treatment_store import Step, UnknownRisk
from grc.store import StoreUnavailable

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS grc.risk_treatments (
    risk_id     text PRIMARY KEY,
    state       text NOT NULL CHECK (state IN ('assessed', 'treatment_proposed', 'treatment_approved')),
    treatment   text CHECK (treatment IN ('mitigate', 'transfer', 'avoid', 'accept')),
    plan        text,
    approval    text CHECK (approval IN ('PENDING_CISO_APPROVAL', 'APPROVED', 'REJECTED')),
    proposed_by text,
    proposed_at text,
    signed_by   text,
    signed_at   text,
    rationale   text
)
"""
ADD_RISK = "INSERT INTO grc.risk_treatments (risk_id, state) VALUES (%s, 'assessed') ON CONFLICT DO NOTHING"
# Columns in the order of the Treatment dataclass, so a row becomes Treatment(*row).
SELECT_ALL = """
SELECT risk_id, state, treatment, plan, approval, proposed_by, proposed_at, signed_by, signed_at, rationale
FROM grc.risk_treatments WHERE risk_id = ANY(%s) ORDER BY risk_id
"""
LOCK_ONE = """
SELECT risk_id, state, treatment, plan, approval, proposed_by, proposed_at, signed_by, signed_at, rationale
FROM grc.risk_treatments WHERE risk_id = %s FOR UPDATE
"""
SAVE = """
UPDATE grc.risk_treatments SET state = %s, treatment = %s, plan = %s, approval = %s, proposed_by = %s,
       proposed_at = %s, signed_by = %s, signed_at = %s, rationale = %s
WHERE risk_id = %s
"""


class PostgresTreatmentStore:
    def __init__(self, url: str, risk_ids: list[str]) -> None:
        self.url = url  # GRC_DATABASE_URL, role grc_svc
        self.risk_ids = list(risk_ids)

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
            with conn.cursor() as cur:
                cur.executemany(ADD_RISK, [(rid,) for rid in self.risk_ids])

    def all(self) -> list[Treatment]:
        with self._connect() as conn:
            return [Treatment(*row) for row in conn.execute(SELECT_ALL, (self.risk_ids,))]

    def change(self, risk_id: str, step: Step) -> Treatment:
        if risk_id not in self.risk_ids:
            raise UnknownRisk(risk_id)
        with self._connect() as conn:  # one transaction; the row lock is held until it ends
            row = conn.execute(LOCK_ONE, (risk_id,)).fetchone()
            if row is None:
                raise UnknownRisk(risk_id)
            new = step(Treatment(*row))  # raises on a broken rule: the transaction is rolled back, nothing saved
            risk, *fields = astuple(new)
            conn.execute(SAVE, (*fields, risk))
        return new
