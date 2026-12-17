"""Carry out one containment action: guard -> (dry-run | execute -> verify -> rollback if not verified) (H-07).

Every step is appended to blue.soar_actions with who, what and why (append-only; H-11 shows it in the console).
Result status values: denied, dry_run, contained, failed_containment, rolled_back.
"""

import logging
import os
from dataclasses import dataclass
from typing import Protocol

import psycopg

from blue.soar.base import Action, Adapter, AdapterError, Denied, check

log = logging.getLogger(__name__)

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS blue.soar_actions (
    id           bigserial PRIMARY KEY,
    logged_at    timestamptz NOT NULL DEFAULT now(),
    action_id    text NOT NULL,
    step         text NOT NULL,
    status       text NOT NULL,
    kind         text NOT NULL,
    target       text NOT NULL,
    adapter      text NOT NULL,
    requested_by text NOT NULL,
    reason       text NOT NULL,
    incident_id  text,
    detail       text NOT NULL DEFAULT '',
    expires_at   timestamptz            -- set on the 'contained' row when the action has a ttl
);
ALTER TABLE blue.soar_actions ADD COLUMN IF NOT EXISTS expires_at timestamptz;
CREATE INDEX IF NOT EXISTS soar_actions_action ON blue.soar_actions (action_id);
"""
INSERT = """
INSERT INTO blue.soar_actions
    (action_id, step, status, kind, target, adapter, requested_by, reason, incident_id, detail, expires_at)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now() + make_interval(mins => %s))
"""


STEP_FIELDS = ("logged_at", "step", "status", "kind", "target", "adapter", "requested_by", "reason", "incident_id",
               "detail", "expires_at")
STEPS = f"SELECT {', '.join(STEP_FIELDS)} FROM blue.soar_actions WHERE action_id = %s ORDER BY id"  # noqa: S608


class ActionLog(Protocol):
    def write(self, action: Action, adapter: str, step: str, status: str, detail: str) -> None: ...


class PostgresActionLog:
    def __init__(self, url: str | None = None):
        self.url = url or os.environ["BLUE_DATABASE_URL"]
        with psycopg.connect(self.url) as conn:
            conn.execute(CREATE_TABLE)

    def write(self, action: Action, adapter: str, step: str, status: str, detail: str) -> None:
        with psycopg.connect(self.url) as conn:
            conn.execute(INSERT, (action.action_id, step, status, action.kind, action.target, adapter,
                                  action.requested_by, action.reason, action.incident_id, detail[:2000],
                                  action.ttl_minutes if status == "contained" else None))

    def steps(self, action_id: str) -> list[dict]:
        """Every logged step of one action, oldest first (the blue-soar service reads it for rollback and status)."""
        with psycopg.connect(self.url) as conn:
            rows = conn.execute(STEPS, (action_id,)).fetchall()
        return [dict(zip(STEP_FIELDS, row, strict=True)) for row in rows]


@dataclass(frozen=True)
class Outcome:
    action_id: str
    status: str
    detail: str


def run(action: Action, adapter: Adapter, log_to: ActionLog, *, dry_run: bool = True,
        extra_protected: set[str] = frozenset()) -> Outcome:
    def step(name: str, status: str, detail: str) -> Outcome:
        log_to.write(action, adapter.name, name, status, detail)
        log.info("%s %s %s %s on %s: %s", action.action_id, name, status, action.kind, action.target, detail)
        return Outcome(action.action_id, status, detail)

    try:
        check(action, adapter, extra_protected)
    except Denied as error:
        return step("guard", "denied", str(error))
    if dry_run:
        return step("plan", "dry_run", f"would {action.kind} {action.target} with {adapter.name}; nothing sent")
    try:
        step("execute", "running", adapter.execute(action))
        if adapter.verify(action):
            return step("verify", "contained", "effect confirmed on the device")
        step("verify", "not_verified", "device does not show the change")
    except AdapterError as error:
        step("execute", "error", str(error))
    return undo(action, adapter, log_to, failed=True)


def undo(action: Action, adapter: Adapter, log_to: ActionLog, *, failed: bool = False) -> Outcome:
    """Rollback (analyst request, expiry, or a failed verify). Logged like every other step."""
    try:
        detail = adapter.rollback(action)
        still_there = adapter.verify(action)
    except AdapterError as error:
        detail, still_there = f"rollback error: {error}", True
    status = "failed_containment" if failed else ("rollback_failed" if still_there else "rolled_back")
    if still_there:
        detail += " (change may still be on the device: check by hand)"
    log_to.write(action, adapter.name, "rollback", status, detail)
    log.warning("%s rollback %s: %s", action.action_id, status, detail)
    return Outcome(action.action_id, status, detail)
