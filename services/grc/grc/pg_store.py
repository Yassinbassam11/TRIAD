"""Postgres store for GRC events (A-02.5). Same methods as MemoryStore, so the API does not change.

Tables live in schema grc; the service logs in as grc_svc, which can use only grc and common (D-004).
Duplicates are found by the database itself, with two unique keys:
  - event_id (primary key): the same event sent twice;
  - object_id (unique when set): a second 'create' event for the same finding_id / incident_id.
INSERT ... ON CONFLICT DO NOTHING then inserts 0 rows for a duplicate. This is safe even when two requests
arrive at the same moment, which a "SELECT first, then INSERT" check is not.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
from psycopg.types.json import Jsonb

from grc.store import StoreUnavailable, created_object_id

CREATE_TABLES = """
CREATE TABLE IF NOT EXISTS grc.events (
    event_id      text PRIMARY KEY,
    event_type    text NOT NULL,
    object_id     text,
    source_system text NOT NULL,
    received_at   timestamptz NOT NULL DEFAULT now(),
    envelope      jsonb NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS events_object_id ON grc.events (object_id) WHERE object_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS grc.dead_letter (
    id          bigserial PRIMARY KEY,
    received_at timestamptz NOT NULL DEFAULT now(),
    path        text NOT NULL,
    errors      jsonb NOT NULL,
    body        jsonb
);
"""
INSERT_EVENT = """
INSERT INTO grc.events (event_id, event_type, object_id, source_system, envelope)
VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING
"""
INSERT_DEAD = "INSERT INTO grc.dead_letter (path, errors, body) VALUES (%s, %s, %s)"
# Newest by the producer's event_time (UTC ISO with ms and Z sorts as text), then by arrival.
LATEST_INCIDENT = """
SELECT envelope->'payload' FROM grc.events
WHERE event_type LIKE 'incident.%%' AND envelope->'payload'->>'incident_id' = %s
ORDER BY envelope->>'event_time' DESC, received_at DESC LIMIT 1
"""
SELECT_EVENTS = "SELECT envelope FROM grc.events ORDER BY received_at, event_id"


class PostgresStore:
    """One short connection per call, like Blue's ingest store: simple, and enough for the lab's event rate."""

    def __init__(self, url: str):
        self.url = url  # GRC_DATABASE_URL, role grc_svc

    @contextmanager
    def _connect(self) -> Iterator[psycopg.Connection]:
        """A connection that turns 'database down' into StoreUnavailable (503), not a 500 that loses the event."""
        try:
            with psycopg.connect(self.url, connect_timeout=3) as conn:
                yield conn
        except psycopg.OperationalError as error:
            raise StoreUnavailable(f"database unavailable: {type(error).__name__}") from error

    def create_tables(self) -> None:
        with self._connect() as conn:
            conn.execute(CREATE_TABLES)

    def ping(self) -> None:
        with self._connect() as conn:
            conn.execute("SELECT 1")

    def save_event(self, envelope: dict) -> bool:
        """Return False for a duplicate (no row inserted)."""
        row = (envelope["event_id"], envelope["event_type"], created_object_id(envelope),
               envelope["source_system"], Jsonb(envelope))
        with self._connect() as conn:
            return conn.execute(INSERT_EVENT, row).rowcount == 1

    def latest_incident(self, incident_id: str) -> dict | None:
        """Same rule as MemoryStore.latest_incident."""
        with self._connect() as conn:
            row = conn.execute(LATEST_INCIDENT, (incident_id,)).fetchone()
        return row[0] if row else None

    def events(self) -> list[dict]:
        """Every accepted event in the order it arrived (event_id breaks ties). Used to replay live risk."""
        with psycopg.connect(self.url) as conn:
            return [row[0] for row in conn.execute(SELECT_EVENTS)]

    def save_dead_letter(self, path: str, errors: list[str], body: object) -> None:
        with self._connect() as conn:
            conn.execute(INSERT_DEAD, (path, Jsonb(errors), Jsonb(body)))
