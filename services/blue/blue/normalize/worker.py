"""Normalizer worker (H-06): blue.raw_events -> normalize -> enrich -> blue.events.

Run: python -m blue.normalize.worker   (env BLUE_DATABASE_URL, GRC_BASE_URL; NORMALIZER_INTERVAL seconds, default 2)

- Reads raw rows in id order after the saved cursor (blue.normalizer_state), so a restart continues where it stopped
  and every raw row is read once.
- Rows, events and the new cursor are written in one transaction: a crash never loses or skips a batch.
- event_id is the primary key of blue.events, so the same raw line sent twice is stored once.
- A row no parser understands, or one whose parser fails, is counted as unparsed and logged; it stays in raw_events.
"""

import logging
import os
import time
from dataclasses import dataclass, field

import psycopg
from psycopg.types.json import Jsonb

from blue.normalize.enrich import AssetEnricher, fetch_profiles
from blue.normalize.pipeline import normalize

log = logging.getLogger(__name__)
BATCH = 500

CREATE_TABLES = """
CREATE TABLE IF NOT EXISTS blue.events (
    event_id      text PRIMARY KEY,
    raw_id        bigint NOT NULL,
    timestamp_utc timestamptz NOT NULL,
    source        text NOT NULL,
    host_id       text NOT NULL,
    asset_id      text,
    event         jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS events_timestamp ON blue.events (timestamp_utc);
CREATE TABLE IF NOT EXISTS blue.normalizer_state (
    name        text PRIMARY KEY,
    last_raw_id bigint NOT NULL
);
"""
READ_RAW = "SELECT id, tag, source, record FROM blue.raw_events WHERE id > %s ORDER BY id LIMIT %s"
INSERT_EVENT = """
INSERT INTO blue.events (event_id, raw_id, timestamp_utc, source, host_id, asset_id, event)
VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (event_id) DO NOTHING
"""
SAVE_CURSOR = """
INSERT INTO blue.normalizer_state (name, last_raw_id) VALUES ('normalizer', %s)
ON CONFLICT (name) DO UPDATE SET last_raw_id = EXCLUDED.last_raw_id
"""


@dataclass
class BatchResult:
    read: int = 0
    normalized: int = 0
    unparsed: int = 0
    last_raw_id: int = 0
    events: list[tuple[int, dict]] = field(default_factory=list)


def process(rows: list[tuple], enricher: AssetEnricher, after: int) -> BatchResult:
    """rows = (id, tag, source, record). Pure function: no database, easy to test."""
    result = BatchResult(last_raw_id=after)
    for raw_id, tag, source, record in rows:
        result.read += 1
        result.last_raw_id = raw_id
        host = tag.split(".", 1)[1] if "." in tag else tag
        try:
            event = normalize(source, host, record)
        except (ValueError, KeyError, TypeError) as error:     # a parser bug must not stop the pipeline
            log.warning("raw_id=%s source=%s parser error: %s", raw_id, source, error)
            event = None
        if event is None:
            result.unparsed += 1
            continue
        result.events.append((raw_id, enricher.enrich(event)))
        result.normalized += 1
    return result


class PostgresEvents:
    def __init__(self, url: str | None = None):
        self.url = url or os.environ["BLUE_DATABASE_URL"]

    def create_tables(self) -> None:
        with psycopg.connect(self.url) as conn:
            conn.execute(CREATE_TABLES)

    def run_once(self, enricher: AssetEnricher, batch: int = BATCH) -> BatchResult:
        with psycopg.connect(self.url) as conn, conn.cursor() as cur:   # one transaction
            row = cur.execute("SELECT last_raw_id FROM blue.normalizer_state WHERE name = 'normalizer'").fetchone()
            after = row[0] if row else 0
            rows = cur.execute(READ_RAW, (after, batch)).fetchall()
            result = process(rows, enricher, after)
            cur.executemany(INSERT_EVENT, [
                (e["event_id"], raw_id, e["timestamp_utc"], e["source"], e["host_id"], e["asset_id"], Jsonb(e))
                for raw_id, e in result.events])
            if result.read:
                cur.execute(SAVE_CURSOR, (result.last_raw_id,))
        return result


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    interval = float(os.environ.get("NORMALIZER_INTERVAL", "2"))
    grc = os.environ["GRC_BASE_URL"]
    store = PostgresEvents()
    store.create_tables()
    enricher = AssetEnricher(lambda: fetch_profiles(grc))
    while True:
        result = store.run_once(enricher)
        if result.read:
            log.info("read=%d normalized=%d unparsed=%d last_raw_id=%d stale_context=%s",
                     result.read, result.normalized, result.unparsed, result.last_raw_id, enricher.stale)
        if result.read < BATCH:
            time.sleep(interval)


if __name__ == "__main__":
    main()
