"""blue.decisions: one row per gate decision, with the human answer and what blue-soar did about it (O-05)."""

import os
from datetime import datetime, timezone

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

# status: pending, approved, rejected (a human is or was asked), auto, denied.
# containment_status: requested (sent, no result stored yet), unknown, or the blue-soar status (SOAR_API.md).
CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS blue.decisions (
    decision_id        text PRIMARY KEY,
    created_at         timestamptz NOT NULL DEFAULT now(),
    status             text NOT NULL,
    incident_id        text,
    proposed_action    text NOT NULL,
    target             text NOT NULL,
    asset_id           text,
    asset_tier         int,
    confidence         double precision NOT NULL,
    reason             text NOT NULL,
    stale_context      boolean NOT NULL,
    explanation        jsonb,
    decided_by         text,
    decided_at         timestamptz,
    comment            text NOT NULL DEFAULT '',
    action_id          text,
    containment_status text,
    containment_detail text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS decisions_status ON blue.decisions (status, created_at);
"""
INSERT = """
INSERT INTO blue.decisions (decision_id, status, incident_id, proposed_action, target, asset_id, asset_tier,
                            confidence, reason, stale_context, explanation, containment_status)
VALUES (%(decision_id)s, %(status)s, %(incident_id)s, %(proposed_action)s, %(target)s, %(asset_id)s, %(asset_tier)s,
        %(confidence)s, %(reason)s, %(stale_context)s, %(explanation)s, %(containment_status)s)
RETURNING *
"""
# The WHERE makes the answer atomic: of two analysts who click at the same moment, only one gets the row.
CLAIM = """
UPDATE blue.decisions
SET status = %(status)s, decided_by = %(by)s, decided_at = %(at)s, comment = %(comment)s,
    containment_status = %(containment)s
WHERE decision_id = %(id)s AND status = 'pending' RETURNING *
"""
TO_PENDING = """
UPDATE blue.decisions
SET status = 'pending', reason = %s, decided_by = NULL, decided_at = NULL, comment = '', containment_status = NULL
WHERE decision_id = %s RETURNING *
"""
FINISH = """
UPDATE blue.decisions SET action_id = %s, containment_status = %s, containment_detail = %s
WHERE decision_id = %s RETURNING *
"""
SAME_PENDING = """
SELECT * FROM blue.decisions
WHERE status = 'pending' AND proposed_action = %s AND target = %s AND incident_id IS NOT DISTINCT FROM %s
ORDER BY created_at LIMIT 1
"""


class PostgresDecisions:
    """One short connection per call, like the ingest store."""

    def __init__(self, url: str | None = None):
        self.url = url or os.environ["BLUE_DATABASE_URL"]
        with psycopg.connect(self.url) as conn:
            conn.execute(CREATE_TABLE)

    def _one(self, sql: str, params) -> dict | None:
        with psycopg.connect(self.url, row_factory=dict_row, connect_timeout=5) as conn:
            return conn.execute(sql, params).fetchone()

    def add(self, row: dict) -> dict:
        explanation = None if row["explanation"] is None else Jsonb(row["explanation"])
        return self._one(INSERT, {**row, "explanation": explanation})

    def get(self, decision_id: str) -> dict | None:
        return self._one("SELECT * FROM blue.decisions WHERE decision_id = %s", (decision_id,))

    def same_pending(self, kind: str, target: str, incident_id: str | None) -> dict | None:
        return self._one(SAME_PENDING, (kind, target, incident_id))

    def listed(self, status: str, limit: int) -> list[dict]:
        with psycopg.connect(self.url, row_factory=dict_row, connect_timeout=5) as conn:
            return conn.execute("SELECT * FROM blue.decisions WHERE status = %s ORDER BY created_at LIMIT %s",
                                (status, limit)).fetchall()

    def claim(self, decision_id: str, status: str, by: str, comment: str) -> dict | None:
        """Record the human answer. None when the decision is not pending any more."""
        return self._one(CLAIM, {"id": decision_id, "status": status, "by": by, "comment": comment,
                                 "at": datetime.now(timezone.utc),
                                 "containment": "requested" if status == "approved" else None})

    def to_pending(self, decision_id: str, reason: str) -> dict | None:
        return self._one(TO_PENDING, (reason, decision_id))

    def finish(self, decision_id: str, action_id: str | None, status: str, detail: str) -> dict | None:
        return self._one(FINISH, (action_id, status, detail[:2000], decision_id))
