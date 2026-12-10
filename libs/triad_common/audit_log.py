"""Write and read the shared append-only audit log, common.audit_log (H-11, SRS M01-06, E04-01).

    from triad_common.audit_log import AuditLog
    AuditLog(url).record(actor="s.analyst", role="soc_analyst", action="containment.approve",
                         target="INC-20261215-0001", reason="spray from 10.10.30.50", source="console/soc")

The table, its hash chain and the append-only rules live in the database (lab/postgres-init/03_audit_log.sh), so they
hold for every writer: the console, Blue, GRC and Red. This module only adds input checks and simple queries.
Actions to record (SRS M01-06): approvals, sign-offs, run starts, containment, and console sign-ins.
"""

import re
from dataclasses import dataclass

import psycopg
from psycopg.types.json import Jsonb

ACTION = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$")   # dotted, e.g. containment.approve, console.sign_in
NAME = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,63}$")          # actor, role, source


class AuditError(ValueError):
    """The entry was refused before it reached the database."""


@dataclass(frozen=True)
class Entry:
    actor: str
    role: str
    action: str
    target: str = ""
    reason: str = ""
    details: dict | None = None
    source: str = "unknown"

    def check(self) -> None:
        for field, value in (("actor", self.actor), ("role", self.role), ("source", self.source)):
            if not NAME.match(value):
                raise AuditError(f"{field} must be a short lower-case name, got {value!r}")
        if not ACTION.match(self.action):
            raise AuditError(f"action must be dotted lower-case like 'containment.approve', got {self.action!r}")
        if len(self.target) > 200 or len(self.reason) > 2000:
            raise AuditError("target or reason too long")


INSERT = """
INSERT INTO common.audit_log (actor, role, action, target, reason, details, source)
VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id, occurred_at, row_hash
"""
RECENT = """
SELECT id, occurred_at, actor, role, action, target, reason, details, source, row_hash
FROM common.audit_log
WHERE (%(actor)s::text IS NULL OR actor = %(actor)s) AND (%(role)s::text IS NULL OR role = %(role)s)
  AND (%(action)s::text IS NULL OR action LIKE %(action)s || '%%')
ORDER BY id DESC LIMIT %(limit)s
"""
COLUMNS = ("id", "occurred_at", "actor", "role", "action", "target", "reason", "details", "source", "row_hash")


class AuditLog:
    def __init__(self, url: str):
        self.url = url

    def record(self, **fields) -> dict:
        """Append one entry; returns its id, time and hash. Raises AuditError on bad input."""
        entry = Entry(**fields)
        entry.check()
        with psycopg.connect(self.url) as conn:
            row = conn.execute(INSERT, (entry.actor, entry.role, entry.action, entry.target, entry.reason,
                                        Jsonb(entry.details or {}), entry.source)).fetchone()
        return {"id": row[0], "occurred_at": row[1], "row_hash": row[2]}

    def recent(self, *, limit: int = 100, actor: str | None = None, role: str | None = None,
               action: str | None = None) -> list[dict]:
        params = {"limit": max(1, min(limit, 1000)), "actor": actor, "role": role, "action": action}
        with psycopg.connect(self.url) as conn:
            return [dict(zip(COLUMNS, row, strict=True)) for row in conn.execute(RECENT, params).fetchall()]

    def verify(self) -> list[tuple[int, str]]:
        """Problems in the hash chain; an empty list means no row was changed, removed or inserted in between."""
        with psycopg.connect(self.url) as conn:
            return [(bad_id, problem) for bad_id, problem in conn.execute("SELECT * FROM common.audit_verify()")]
