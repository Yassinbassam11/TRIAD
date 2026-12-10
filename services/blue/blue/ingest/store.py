"""blue.raw_events: every record exactly as Fluent Bit sent it (H-05). Read by the normalizer (H-06)."""

import os

import psycopg
from psycopg.types.json import Jsonb

from blue.ingest.records import RawRow

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS blue.raw_events (
    id          bigserial PRIMARY KEY,
    received_at timestamptz NOT NULL DEFAULT now(),
    tag         text NOT NULL,
    source      text NOT NULL,
    record      jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS raw_events_received_at ON blue.raw_events (received_at);
"""
INSERT = "INSERT INTO blue.raw_events (tag, source, record) VALUES (%s, %s, %s)"
COUNTS = """
SELECT source, count(*), max(received_at)
FROM blue.raw_events
WHERE received_at > now() - make_interval(mins => %s)
GROUP BY source ORDER BY source
"""


class PostgresStore:
    """One short connection per call: simple, and enough for the lab's event rate."""

    def __init__(self, url: str | None = None):
        self.url = url or os.environ["BLUE_DATABASE_URL"]  # blue_svc role: schema blue only (D-004)

    def create_table(self) -> None:
        with psycopg.connect(self.url) as conn:
            conn.execute(CREATE_TABLE)

    def save(self, rows: list[RawRow]) -> None:
        with psycopg.connect(self.url) as conn, conn.cursor() as cur:  # one transaction: all rows or none
            cur.executemany(INSERT, [(r.tag, r.source, Jsonb(r.record)) for r in rows])

    def counts(self, minutes: int) -> list[dict]:
        with psycopg.connect(self.url) as conn:
            rows = conn.execute(COUNTS, (minutes,)).fetchall()
        return [{"source": s, "events": n, "last_received_at": last.isoformat()} for s, n, last in rows]
