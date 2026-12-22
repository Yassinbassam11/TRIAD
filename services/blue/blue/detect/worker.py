"""blue-detector: reads new rows of blue.events, runs the rules, writes blue.detections (O-03, D-031).

    python -m blue.detect.worker

- The cursor (blue.detector_state) and the detections are saved in one transaction.
- The engine counts in memory. After a restart or a database error it is filled again by replaying the last hour
  before the cursor. A detection's ID is a hash of its rule and evidence, so a replay cannot store it twice.
"""

import logging
import os
import time
from dataclasses import asdict

import psycopg
from psycopg.types.json import Jsonb

from blue.detect.engine import Detection, Engine, load_rules
from blue.detect.runs import RunTracker
from triad_common.reliability import backoff_delay, retry

log = logging.getLogger("blue.detect")
BATCH = 500
CREATE_TABLES = """
CREATE TABLE IF NOT EXISTS blue.detections (
    detection_id       text PRIMARY KEY,
    detected_at        timestamptz NOT NULL DEFAULT now(),
    method             text NOT NULL,
    rule_id            text NOT NULL,
    mitre_technique_id text,
    severity           text NOT NULL,
    confidence         double precision NOT NULL,
    entity             text NOT NULL,
    asset_id           text,
    asset_tier         int,
    stale_context      boolean NOT NULL,
    first_event_at     timestamptz NOT NULL,
    last_event_at      timestamptz NOT NULL,
    evidence_event_ids text[] NOT NULL,
    explanation        jsonb NOT NULL,
    response_kind      text,
    response_target    text,
    incident_id        text,
    exercise_run_id    text
);
CREATE INDEX IF NOT EXISTS detections_detected_at ON blue.detections (detected_at);
CREATE TABLE IF NOT EXISTS blue.detector_state (name text PRIMARY KEY, last_raw_id bigint NOT NULL);
"""
COLUMNS = ("detection_id", "rule_id", "mitre_technique_id", "severity", "confidence", "entity", "asset_id",
           "asset_tier", "stale_context", "first_event_at", "last_event_at", "evidence_event_ids", "explanation",
           "response_kind", "response_target")
INSERT = (f"INSERT INTO blue.detections (method, exercise_run_id, {', '.join(COLUMNS)}) "        # noqa: S608
          f"VALUES ('rule', %(exercise_run_id)s, {', '.join(f'%({c})s' for c in COLUMNS)}) "
          "ON CONFLICT (detection_id) DO NOTHING")
READ_NEW = "SELECT raw_id, event FROM blue.events WHERE raw_id > %s ORDER BY raw_id LIMIT %s"
READ_WARM = """
SELECT event FROM blue.events
WHERE raw_id <= %(cursor)s AND timestamp_utc > (
    SELECT timestamp_utc FROM blue.events WHERE raw_id <= %(cursor)s ORDER BY raw_id DESC LIMIT 1) - interval '1 hour'
ORDER BY raw_id
"""
SAVE_CURSOR = """
INSERT INTO blue.detector_state (name, last_raw_id) VALUES ('rules', %s)
ON CONFLICT (name) DO UPDATE SET last_raw_id = EXCLUDED.last_raw_id
"""


def to_row(detection: Detection, run_id: str | None) -> dict:
    return {**asdict(detection), "explanation": Jsonb(detection.explanation), "exercise_run_id": run_id}


class Detector:
    def __init__(self, url: str | None = None):
        self.url = url or os.environ["BLUE_DATABASE_URL"]
        self.rules = load_rules()
        self.engine: Engine | None = None        # None = must be filled from the database first
        self.runs = RunTracker()

    def create_tables(self) -> None:
        with psycopg.connect(self.url) as conn:
            conn.execute(CREATE_TABLES)

    def _warm_up(self, conn, cursor: int) -> None:
        self.engine, self.runs = Engine(self.rules), RunTracker()
        for (event,) in conn.execute(READ_WARM, {"cursor": cursor}).fetchall():
            self.engine.process(event)
            self.runs.observe(event)

    def run_once(self, batch: int = BATCH) -> tuple[int, list[Detection]]:
        """One batch: (events read, detections)."""
        try:
            with psycopg.connect(self.url) as conn:       # one transaction
                saved = conn.execute("SELECT last_raw_id FROM blue.detector_state WHERE name = 'rules'").fetchone()
                cursor = saved[0] if saved else 0
                if self.engine is None:
                    self._warm_up(conn, cursor)
                rows = conn.execute(READ_NEW, (cursor, batch)).fetchall()
                for _, event in rows:                     # markers first: a run's start may be in this same batch
                    self.runs.observe(event)
                found = [d for _, event in rows for d in self.engine.process(event)]
                for detection in found:
                    run_id = self.runs.of(detection.evidence_event_ids, detection.first_event_at)
                    conn.execute(INSERT, to_row(detection, run_id))
                if rows:
                    conn.execute(SAVE_CURSOR, (rows[-1][0],))
            return len(rows), found
        except Exception:
            self.engine = None                            # the memory is ahead of the database now: fill it again
            raise


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    interval = float(os.environ.get("DETECTOR_INTERVAL", "2"))
    detector = Detector()
    log.info("%d rules loaded: %s", len(detector.rules), ", ".join(r.id for r in detector.rules))
    retry(detector.create_tables, retry_on=(psycopg.OperationalError,), attempts=8, base=1)
    failures = 0
    while True:
        try:
            read, found = detector.run_once()
        except (psycopg.OperationalError, psycopg.errors.UndefinedTable) as error:   # no blue.events yet, or restart
            failures += 1
            delay = backoff_delay(failures, base=1, max_delay=30)
            log.warning("database not ready (%s), retry in %.0fs", str(error).splitlines()[0], delay)
            time.sleep(delay)
            continue
        failures = 0
        for d in found:
            log.info("%s %s %s severity=%s entity=%s: %s", d.detection_id, d.rule_id, d.mitre_technique_id,
                     d.severity, d.entity, d.explanation["summary"])
        if read < BATCH:
            time.sleep(interval)




if __name__ == "__main__":
    main()
