"""blue-triage: writes one brief per new detection into blue.triage (O-04, D-031).

    python -m blue.triage.worker

It only reads blue.detections and blue.events. Detection, the gate and containment never wait for it. To have a brief
written again (for example after the model was down), delete its row.
"""

import logging
import os
import time

import httpx
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from blue.normalize.enrich import fetch_profiles
from blue.triage.brief import Triage, triage
from blue.triage.rag import NoteRetriever
from triad_common.llm import LLMClient
from triad_common.reliability import backoff_delay, retry

log = logging.getLogger("blue.triage")
PROFILE_AGE = 300        # seconds
CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS blue.triage (
    detection_id    text PRIMARY KEY,
    created_at      timestamptz NOT NULL DEFAULT now(),
    verdict         text NOT NULL,
    lines           jsonb NOT NULL,
    cited_event_ids text[] NOT NULL,
    provenance      text NOT NULL,
    model           text,
    latency_s       double precision,
    notes           text[] NOT NULL,
    fallback_reason text NOT NULL DEFAULT ''
);
"""
# Worst severity first, then oldest. R-HEALTH-01 has no technique: it is a notice about our own pipeline.
NEXT = """
SELECT d.* FROM blue.detections d LEFT JOIN blue.triage t USING (detection_id)
WHERE t.detection_id IS NULL AND d.mitre_technique_id IS NOT NULL
ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low', 'info'], d.severity), d.detected_at LIMIT 1
"""
EVENTS = "SELECT event FROM blue.events WHERE event_id = ANY(%s) ORDER BY timestamp_utc, event_id"
INSERT = """
INSERT INTO blue.triage (detection_id, verdict, lines, cited_event_ids, provenance, model, latency_s, notes,
                         fallback_reason)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (detection_id) DO NOTHING
"""


class Assets:
    """GRC asset profiles by asset ID. GRC down: the last ones, or none."""

    def __init__(self, fetch):
        self.fetch, self.by_id, self.read_at = fetch, {}, None

    def get(self, asset_id: str | None) -> dict | None:
        if self.read_at is None or time.monotonic() - self.read_at > PROFILE_AGE:
            self.read_at = time.monotonic()
            try:
                self.by_id = {p["asset_id"]: p for p in self.fetch()["profiles"]}
            except (httpx.HTTPError, ValueError, KeyError) as error:
                log.warning("GRC asset profiles unavailable, using %d old ones: %s", len(self.by_id), error)
        return self.by_id.get(asset_id or "")


class Worker:
    def __init__(self, url: str, client: LLMClient, assets: Assets):
        self.url, self.client, self.assets = url, client, assets
        self.retriever = NoteRetriever(lambda texts: client.embed(texts, data_class="lab"))

    def create_table(self) -> None:
        with psycopg.connect(self.url) as conn:
            conn.execute(CREATE_TABLE)

    def run_once(self) -> Triage | None:
        """Triage one detection. No database connection is held while the model works (it can take a minute)."""
        with psycopg.connect(self.url, row_factory=dict_row, options="-c timezone=UTC") as conn:
            detection = conn.execute(NEXT).fetchone()
            if detection is None:
                return None
            events = [r["event"] for r in conn.execute(EVENTS, (detection["evidence_event_ids"],)).fetchall()]
        for name in ("first_event_at", "last_event_at"):
            detection[name] = f"{detection[name]:%Y-%m-%d %H:%M:%S} UTC"
        result = triage(detection, events, self.assets.get(detection["asset_id"]), self.client, self.retriever)
        with psycopg.connect(self.url) as conn:
            conn.execute(INSERT, (detection["detection_id"], result.verdict, Jsonb(result.lines), result.cited,
                                  result.provenance, result.model, result.latency_s, result.notes,
                                  result.fallback_reason))
        log.info("%s %s: %s (%s, %s s) %s", detection["detection_id"], detection["rule_id"], result.verdict,
                 result.model or "no model", result.latency_s, result.fallback_reason)
        return result


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    env = os.environ
    grc, key = env.get("GRC_BASE_URL", "http://grc-api:8000"), env.get("BLUE_API_KEY", "")
    worker = Worker(env["BLUE_DATABASE_URL"], LLMClient.from_env(), Assets(lambda: fetch_profiles(grc, key)))
    retry(worker.create_table, retry_on=(psycopg.OperationalError,), attempts=8, base=1)
    failures = 0
    while True:
        try:
            done = worker.run_once()
        except (psycopg.OperationalError, psycopg.errors.UndefinedTable) as error:   # no blue.detections yet, restart
            failures += 1
            delay = backoff_delay(failures, base=1, max_delay=30)
            log.warning("database not ready (%s), retry in %.0fs", str(error).splitlines()[0], delay)
            time.sleep(delay)
            continue
        failures = 0
        if done is None:
            time.sleep(3)


if __name__ == "__main__":
    main()
