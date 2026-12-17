"""Normalizer worker (H-06, H-08): blue.raw_events -> normalize -> enrich -> check -> blue.events.

Run: python -m blue.normalize.worker
     env BLUE_DATABASE_URL, GRC_BASE_URL, BLUE_API_KEY (sent to GRC as X-TRIAD-Key); NORMALIZER_INTERVAL s, default 2

- Reads raw rows in id order after the saved cursor (blue.normalizer_state), so a restart continues where it stopped
  and every raw row is read once.
- Events, dead letters and the new cursor are written in one transaction: a crash never loses or skips a batch.
- Duplicates: event_id is the primary key of blue.events, so the same raw line sent twice is stored once and counted.
- Bad events go to blue.dead_letter with the reason: no parser for the source, a format the parser does not know, a
  parser error, or an event that fails normalized_event.schema.json. The raw row stays in blue.raw_events.
- A line the parser recognised but that is not an event on purpose (IGNORED, for example a ModSecurity transaction
  below CRS's anomaly threshold) is only counted; it is neither an event nor a dead letter.
- Late or out-of-order events keep their own timestamp_utc; ingested_at says when we saw them. Later steps (rules,
  windows, timelines) order by timestamp_utc, never by arrival.
- If Postgres or GRC is down the worker waits with back-off instead of crashing (H-08).
- Agent heartbeats (source other, key triad_heartbeat, every 60 s) are counted and dropped: they only feed the
  silence monitor (blue.normalize.silence), which runs every SILENCE_CHECK_SECONDS in this same loop.
"""

import json
import logging
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import httpx
import psycopg
from jsonschema import Draft202012Validator
from psycopg.types.json import Jsonb

from blue.normalize.enrich import AssetEnricher, fetch_profiles
from blue.normalize.event import IGNORED, Ignored, utc_text
from blue.normalize.pipeline import PARSERS, normalize
from blue.normalize.silence import CREATE_TABLE as CREATE_SILENCE_TABLE
from blue.normalize.silence import Settings, SilenceMonitor, is_heartbeat
from triad_common.reliability import backoff_delay, retry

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
CREATE TABLE IF NOT EXISTS blue.dead_letter (
    id         bigserial PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now(),
    consumer   text NOT NULL,
    raw_id     bigint,
    source     text,
    reason     text NOT NULL,
    body       jsonb
);
"""
READ_RAW = "SELECT id, tag, source, record FROM blue.raw_events WHERE id > %s ORDER BY id LIMIT %s"
INSERT_EVENT = """
INSERT INTO blue.events (event_id, raw_id, timestamp_utc, source, host_id, asset_id, event)
VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (event_id) DO NOTHING
"""
INSERT_DEAD = """
INSERT INTO blue.dead_letter (consumer, raw_id, source, reason, body) VALUES ('normalizer', %s, %s, %s, %s)
"""
SAVE_CURSOR = """
INSERT INTO blue.normalizer_state (name, last_raw_id) VALUES ('normalizer', %s)
ON CONFLICT (name) DO UPDATE SET last_raw_id = EXCLUDED.last_raw_id
"""


def find_schema() -> Path:
    """contracts/ is next to services/ in the repo and at /app/contracts in the image."""
    for folder in Path(__file__).resolve().parents:
        candidate = folder / "contracts" / "schemas" / "normalized_event.schema.json"
        if candidate.exists():
            return candidate
    raise FileNotFoundError("contracts/schemas/normalized_event.schema.json")


VALIDATOR = Draft202012Validator(json.loads(find_schema().read_text(encoding="utf-8")))


@dataclass
class BatchResult:
    read: int = 0
    normalized: int = 0
    duplicates: int = 0
    ignored: int = 0
    heartbeats: int = 0
    dead: list[tuple[int, str, str, dict | None]] = field(default_factory=list)   # raw_id, source, reason, body
    last_raw_id: int = 0
    events: list[tuple[int, dict]] = field(default_factory=list)


def run_parser(source: str, host: str, record: dict) -> tuple[str, dict | Ignored | None]:
    """Run the parser; return (reason, None) if it gives no event, ('', event) or ('', IGNORED) if it does."""
    if source not in PARSERS:
        return f"no parser for source {source}", None
    try:
        event = normalize(source, host, record)
    except (ValueError, KeyError, TypeError) as error:     # a parser bug must not stop the pipeline
        return f"parser error: {type(error).__name__}: {error}", None
    return ("format not recognised", None) if event is None else ("", event)


def process(rows: list[tuple], enricher: AssetEnricher, after: int,
            now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> BatchResult:
    """rows = (id, tag, source, record). No database here, so every rule is easy to test."""
    result = BatchResult(last_raw_id=after)
    seen: set[str] = set()
    for raw_id, tag, source, record in rows:
        result.read += 1
        result.last_raw_id = raw_id
        host = tag.split(".", 1)[1] if "." in tag else tag
        if is_heartbeat(source, record):
            result.heartbeats += 1
            continue
        reason, event = run_parser(source, host, record)
        if event is IGNORED:
            result.ignored += 1
            continue
        if event is None:
            result.dead.append((raw_id, source, reason, None))
            continue
        event = enricher.enrich(event)
        event["ingested_at"] = utc_text(now())
        if errors := sorted(e.message for e in VALIDATOR.iter_errors(event)):
            result.dead.append((raw_id, source, "schema: " + "; ".join(errors)[:500], event))
            continue
        if event["event_id"] in seen:
            result.duplicates += 1
            continue
        seen.add(event["event_id"])
        result.events.append((raw_id, event))
        result.normalized += 1
    return result


class PostgresEvents:
    def __init__(self, url: str | None = None):
        self.url = url or os.environ["BLUE_DATABASE_URL"]

    def create_tables(self) -> None:
        with psycopg.connect(self.url) as conn:
            conn.execute(CREATE_TABLES)
            conn.execute(CREATE_SILENCE_TABLE)

    def check_silence(self, monitor: SilenceMonitor) -> None:
        with psycopg.connect(self.url) as conn:   # one transaction: signals and state together
            monitor.check(conn)

    def run_once(self, enricher: AssetEnricher, batch: int = BATCH) -> BatchResult:
        with psycopg.connect(self.url) as conn, conn.cursor() as cur:   # one transaction
            row = cur.execute("SELECT last_raw_id FROM blue.normalizer_state WHERE name = 'normalizer'").fetchone()
            after = row[0] if row else 0
            result = process(cur.execute(READ_RAW, (after, batch)).fetchall(), enricher, after)
            for raw_id, e in result.events:
                cur.execute(INSERT_EVENT, (e["event_id"], raw_id, e["timestamp_utc"], e["source"], e["host_id"],
                                           e["asset_id"], Jsonb(e)))
                if cur.rowcount == 0:                                    # already stored by an earlier batch
                    result.duplicates += 1
                    result.normalized -= 1
            cur.executemany(INSERT_DEAD, [(r, s, why, Jsonb(b) if b else None) for r, s, why, b in result.dead])
            if result.read:
                cur.execute(SAVE_CURSOR, (result.last_raw_id,))
        return result


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    interval = float(os.environ.get("NORMALIZER_INTERVAL", "2"))
    grc = os.environ["GRC_BASE_URL"]
    key = os.environ.get("BLUE_API_KEY", "")
    if not key:
        log.warning("BLUE_API_KEY is empty: asset profiles are requested without X-TRIAD-Key")
    store = PostgresEvents()
    retry(store.create_tables, retry_on=(psycopg.OperationalError,), attempts=8, base=1)
    monitor = SilenceMonitor(Settings.from_env())
    if monitor.settings.enabled:
        log.info("silence monitor on: %s", monitor.settings)
    enricher = AssetEnricher(lambda: retry(lambda: fetch_profiles(grc, key), retry_on=(httpx.TransportError,)))
    failures = 0
    while True:
        try:
            result = store.run_once(enricher)
            if monitor.due(time.monotonic()):
                store.check_silence(monitor)
        except psycopg.OperationalError as error:                       # Postgres restarting: wait, do not crash
            failures += 1
            delay = backoff_delay(failures, base=1, max_delay=30)
            log.warning("database unavailable (%s), retry in %.0fs", error, delay)
            time.sleep(delay)
            continue
        failures = 0
        if result.read:
            log.info("read=%d normalized=%d duplicates=%d ignored=%d heartbeats=%d dead_letter=%d "
                     "last_raw_id=%d stale_context=%s", result.read, result.normalized, result.duplicates,
                     result.ignored, result.heartbeats, len(result.dead), result.last_raw_id, enricher.stale)
        if result.read < BATCH:
            time.sleep(interval)


if __name__ == "__main__":
    main()
