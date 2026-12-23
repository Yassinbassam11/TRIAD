"""One pass of the incident manager: group -> propose -> build -> report. Called every few seconds by api.py.

Everything it needs is in the database, so it can stop and start at any point:
- A detection belongs to an incident as soon as its incident_id is set.
- An action was proposed if blue.decisions has a row for it (the gate stores its decision before it acts).
- Each incident holds at most one unsent event for GRC (`unsent`), with its event_id. The same event is tried again
  until GRC answers. A newer state is sent after it. So a retry is never counted twice, also after a restart.
"""

import logging
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from blue.incidents.contracts import errors_in, utc
from blue.incidents.record import Facts, build, main_detection

log = logging.getLogger("blue.incidents")
QUIET = timedelta(minutes=30)       # outside a run: a new alert after this long is a new incident
FOLLOW = timedelta(hours=24)        # how long an incident is still updated
CREATE_TABLES = """
CREATE TABLE IF NOT EXISTS blue.incidents (
    incident_id     text PRIMARY KEY,
    created_at      timestamptz NOT NULL DEFAULT now(),
    exercise_run_id text,                       -- null: outside a run, reported as EXR-<date>-LIVE
    asset_id        text,
    last_event_at   timestamptz NOT NULL,
    incident        jsonb,                      -- the newest contract document
    answered        jsonb,                      -- the last document GRC answered (accepted or refused)
    known_to_grc    boolean NOT NULL DEFAULT false,
    unsent          jsonb                       -- the envelope that still has to reach GRC
);
CREATE TABLE IF NOT EXISTS blue.red_findings (
    finding_id      text PRIMARY KEY,
    event_id        text NOT NULL UNIQUE,
    received_at     timestamptz NOT NULL DEFAULT now(),
    exercise_run_id text NOT NULL,
    target_asset    text NOT NULL,
    exploit_status  text NOT NULL,
    envelope        jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS blue.virtual_patches (
    finding_id  text PRIMARY KEY,
    poc_blocked boolean NOT NULL,
    approved_by text NOT NULL,
    finished_at timestamptz NOT NULL,
    validation  jsonb NOT NULL
);
ALTER TABLE blue.virtual_patches ADD COLUMN IF NOT EXISTS removed_at timestamptz;  -- taken away after it was validated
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
NEW_DETECTIONS = """
SELECT * FROM blue.detections WHERE incident_id IS NULL AND mitre_technique_id IS NOT NULL
ORDER BY first_event_at, detection_id
"""
SAME_INCIDENT = """
SELECT incident_id FROM blue.incidents
WHERE exercise_run_id IS NOT DISTINCT FROM %(run)s AND asset_id IS NOT DISTINCT FROM %(asset)s
  AND (exercise_run_id IS NOT NULL OR %(first)s BETWEEN last_event_at - %(quiet)s AND last_event_at + %(quiet)s)
ORDER BY created_at DESC LIMIT 1
"""
RUN_START = """
SELECT min(timestamp_utc) AS at FROM blue.events
WHERE event->>'action' = 'run_marker' AND event->>'event_code' = 'run_start'
  AND event->'labels'->>'exercise_run_id' = %s
"""


def reported_run(row: dict) -> str:
    """The run ID in the contract. Outside a run: EXR-<date>-LIVE, with the UTC date that is in the incident ID, so it
    never changes for one incident (CONVENTIONS.md section 1)."""
    return row["exercise_run_id"] or f"EXR-{row['incident_id'].split('-')[1]}-LIVE"


class Database:
    def __init__(self, url: str):
        self.url = url

    def connect(self) -> psycopg.Connection:
        return psycopg.connect(self.url, row_factory=dict_row, connect_timeout=5)

    def create_tables(self) -> None:
        with self.connect() as conn:
            conn.execute(CREATE_TABLES)


def rows(conn: psycopg.Connection, table: str, sql: str, params=()) -> list[dict]:
    """The rows, or none when the service that owns the table has not started yet."""
    if conn.execute("SELECT to_regclass(%s) AS t", (table,)).fetchone()["t"] is None:
        return []
    return conn.execute(sql, params).fetchall()


class Manager:
    def __init__(self, database: Database, gate_url: str, grc_url: str, key: str,
                 transport: httpx.BaseTransport | None = None, clock=time.monotonic):
        self.db, self.key, self.transport, self.clock = database, key, transport, clock
        self.gate_url = gate_url.rstrip("/") + "/internal/v1/proposals"
        self.grc_url = grc_url.rstrip("/") + "/api/v1/incidents"
        self.wait_until = {"gate": 0.0, "grc": 0.0}
        self.refused: set[tuple] = set()                 # proposals the gate called invalid: not asked again

    def run_once(self) -> None:
        self.group()
        self.propose()
        self.refresh()
        self.report()

    # ---- 1. detections -> incidents
    def group(self) -> None:
        """One incident per run and asset. Outside a run: per asset, while alerts are less than 30 minutes apart."""
        with self.db.connect() as conn:
            for d in rows(conn, "blue.detections", NEW_DETECTIONS):
                found = conn.execute(SAME_INCIDENT, {"run": d["exercise_run_id"], "asset": d["asset_id"],
                                                     "first": d["first_event_at"], "quiet": QUIET}).fetchone()
                incident_id = found["incident_id"] if found else self._create(conn, d)
                conn.execute("UPDATE blue.detections SET incident_id = %s WHERE detection_id = %s",
                             (incident_id, d["detection_id"]))
                conn.execute("UPDATE blue.incidents SET last_event_at = greatest(last_event_at, %s) "
                             "WHERE incident_id = %s", (d["last_event_at"], incident_id))
                log.info("%s %s -> %s", d["detection_id"], d["rule_id"], incident_id)

    @staticmethod
    def _create(conn: psycopg.Connection, d: dict) -> str:
        """INC-<run ID or date>-<nn> (CONVENTIONS.md section 1)."""
        base = f"INC-{d['exercise_run_id'] or format(d['first_event_at'].astimezone(timezone.utc), '%Y%m%d')}-"
        used = conn.execute("SELECT count(*) AS n FROM blue.incidents WHERE starts_with(incident_id, %s)",
                            (base,)).fetchone()["n"]
        incident_id = f"{base}{used + 1:02d}"
        conn.execute("INSERT INTO blue.incidents (incident_id, exercise_run_id, asset_id, last_event_at) "
                     "VALUES (%s, %s, %s, %s)",
                     (incident_id, d["exercise_run_id"], d["asset_id"], d["last_event_at"]))
        return incident_id

    # ---- 2. proposed actions -> policy gate
    def propose(self) -> None:
        """Each action once per incident. The gate decides; this service cannot act or approve."""
        if self.clock() < self.wait_until["gate"]:
            return
        with self.db.connect() as conn:
            wanted = rows(conn, "blue.detections", "SELECT * FROM blue.detections WHERE incident_id IS NOT NULL AND "
                          "response_kind IS NOT NULL AND detected_at > now() - %s ORDER BY detected_at", (FOLLOW,))
            asked = {(r["incident_id"], r["proposed_action"], r["target"]) for r in rows(
                conn, "blue.decisions", "SELECT incident_id, proposed_action, target FROM blue.decisions")}
        for d in wanted:
            action = (d["incident_id"], d["response_kind"], d["response_target"])
            if action in asked or action in self.refused:
                continue
            body = {"kind": d["response_kind"], "target": d["response_target"], "asset_id": d["asset_id"],
                    "asset_tier": d["asset_tier"], "stale_context": d["stale_context"],
                    "rule_confidence": d["confidence"], "explanation": d["explanation"],
                    "incident_id": d["incident_id"]}
            answer = self._post("gate", self.gate_url, body, timeout=60)      # it may run the action before it answers
            if answer is None:
                return                                    # try later; blue.decisions then shows if it got through
            asked.add(action)
            if answer.status_code == 200:
                log.info("%s: gate says %s for %s %s", d["incident_id"], answer.json()["decision"], *action[1:])
            else:
                self.refused.add(action)
                log.error("%s: gate refused the proposal (%d): %s", d["incident_id"], answer.status_code,
                          answer.text[:300])

    # ---- 3. the contract document
    def refresh(self) -> None:
        with self.db.connect() as conn:
            for row in conn.execute("SELECT * FROM blue.incidents WHERE last_event_at > now() - %s OR "
                                    "created_at > now() - %s", (FOLLOW, FOLLOW)).fetchall():
                try:
                    facts = self._facts(conn, row)
                    if facts is None:
                        continue
                    document = build(facts)
                except (ValueError, KeyError, TypeError):         # one odd incident must not stop the others
                    log.exception("%s could not be built", row["incident_id"])
                    continue
                if document != row["incident"]:
                    conn.execute("UPDATE blue.incidents SET incident = %s WHERE incident_id = %s",
                                 (Jsonb(document), row["incident_id"]))

    @staticmethod
    def _facts(conn: psycopg.Connection, row: dict) -> Facts | None:
        incident_id, run_id = row["incident_id"], row["exercise_run_id"]
        detections = conn.execute("SELECT * FROM blue.detections WHERE incident_id = %s "
                                  "ORDER BY first_event_at, detection_id", (incident_id,)).fetchall()
        if not detections:                 # someone emptied blue.detections between two rehearsals: keep it as it is
            return None
        findings = conn.execute("SELECT finding_id FROM blue.red_findings WHERE exercise_run_id = %s AND "
                                "target_asset = %s AND exploit_status = 'verified'",
                                (run_id, row["asset_id"])).fetchall()
        start = rows(conn, "blue.events", RUN_START, (run_id,)) if run_id else []
        triage = rows(conn, "blue.triage", "SELECT lines, provenance FROM blue.triage WHERE detection_id = %s",
                      (main_detection(detections)["detection_id"],))
        patch = conn.execute("SELECT * FROM blue.virtual_patches WHERE finding_id = ANY(%s) ORDER BY "
                             "(poc_blocked AND removed_at IS NULL) DESC, finished_at LIMIT 1",
                             ([f["finding_id"] for f in findings],)).fetchone()
        return Facts(
            incident_id, reported_run(row), detections, start[0]["at"] if start else None,
            rows(conn, "blue.decisions", "SELECT * FROM blue.decisions WHERE incident_id = %s", (incident_id,)),
            rows(conn, "blue.soar_actions", "SELECT * FROM blue.soar_actions WHERE incident_id = %s ORDER BY id",
                 (incident_id,)),
            findings, triage[0] if triage else None, patch)

    # ---- 4. GRC
    def report(self) -> None:
        if self.clock() < self.wait_until["grc"]:
            return
        with self.db.connect() as conn:
            todo = conn.execute("SELECT * FROM blue.incidents WHERE incident->>'exercise_run_id' <> '' AND (unsent "
                                "IS NOT NULL OR incident IS DISTINCT FROM answered) ORDER BY created_at").fetchall()
        for row in todo:
            envelope = row["unsent"] or self._envelope(row)
            if envelope is None:
                continue
            answer = self._post("grc", self.grc_url, envelope)
            if answer is None:
                return                                    # still stored in `unsent`: the same event goes out later
            accepted = answer.status_code in (200, 202)
            if not accepted:
                self._dead_letter(envelope, f"GRC answered {answer.status_code}: {answer.text[:500]}")
            with self.db.connect() as conn:
                conn.execute("UPDATE blue.incidents SET unsent = NULL, answered = %s, "
                             "known_to_grc = known_to_grc OR %s WHERE incident_id = %s",
                             (Jsonb(envelope["payload"]), accepted, row["incident_id"]))
            log.info("%s %s -> GRC %d", row["incident_id"], envelope["event_type"], answer.status_code)

    def _envelope(self, row: dict) -> dict | None:
        """Give the newest document an event ID and store it before the first try."""
        envelope = {
            "event_id": str(uuid.uuid4()), "schema_version": "1.0.0", "source_system": "blue",
            "event_type": "incident.updated" if row["known_to_grc"] else "incident.opened",
            "exercise_run_id": row["incident"]["exercise_run_id"], "event_time": utc(datetime.now(timezone.utc)),
            "provenance": "deterministic", "correlation": {"incident_id": row["incident_id"]},
            "payload": row["incident"]}
        problems = errors_in(envelope, "envelope.schema.json") + errors_in(row["incident"], "incident.schema.json")
        with self.db.connect() as conn:
            if not problems:
                conn.execute("UPDATE blue.incidents SET unsent = %s WHERE incident_id = %s",
                             (Jsonb(envelope), row["incident_id"]))
                return envelope
            conn.execute("UPDATE blue.incidents SET answered = %s WHERE incident_id = %s",
                         (Jsonb(row["incident"]), row["incident_id"]))
        self._dead_letter(envelope, "does not meet the contract: " + "; ".join(problems[:5]))
        return None

    def _dead_letter(self, envelope: dict, reason: str) -> None:
        log.error("%s not accepted, kept in blue.dead_letter: %s", envelope["correlation"]["incident_id"], reason)
        with self.db.connect() as conn:
            conn.execute("INSERT INTO blue.dead_letter (consumer, source, reason, body) VALUES ('grc-incidents', "
                         "'blue-incidents', %s, %s)", (reason, Jsonb(envelope)))

    def _post(self, name: str, url: str, body: dict, timeout: float = 10) -> httpx.Response | None:
        """None = try again later: no answer, or 503 (CONTRACTS.md retry rule). For the gate also 401, because the
        action has not been decided yet and only the key is wrong."""
        delay = 10.0
        try:
            with httpx.Client(timeout=timeout, transport=self.transport) as client:
                answer = client.post(url, json=body, headers={"X-TRIAD-Key": self.key})
            if answer.status_code != 503 and not (name == "gate" and answer.status_code in (401, 500)):
                return answer
            wait = answer.headers.get("Retry-After", "")
            delay = min(float(wait), 60.0) if wait.isdecimal() else delay
            log.warning("%s answered %d, next try in %.0f s: %s", name, answer.status_code, delay, answer.text[:200])
        except httpx.HTTPError as error:
            log.warning("%s gave no answer (%s), next try in %.0f s", name, type(error).__name__, delay)
        self.wait_until[name] = self.clock() + delay
        return None
