"""Log-source silence monitor (H-08, agreed with Omar for his O-03 rules R-SILENT-01 and R-HEALTH-01).

An attacker who stops a log agent leaves a gap, not an event. This monitor turns the gap into events:

- `source_silent`  : a watched source sent nothing for longer than its threshold (mitre_hint T1562.006).
- `source_resumed` : it sends again.
- `pipeline_silent` / `pipeline_resumed`: every watched source is quiet at once. That is the cable, the collector or
  the services host, not an attack on one host, so it is ONE event instead of one per host, and no hint.

Omar's rules: R-SILENT-01 matches only `source_silent` (security alert); R-HEALTH-01 matches `pipeline_silent` as a
pipeline-health notice, kept out of the detection metrics so a cable test is never a "detected attack".

What is watched (settings, all in .env):
- Hosts with a Fluent Bit heartbeat every 60 s (SILENCE_HEARTBEAT_HOSTS, the host part of the tag, e.g. dc01):
  silent after SILENCE_HEARTBEAT_MINUTES (default 3) with no row at all from that host.
- Syslog-only devices (SILENCE_SYSLOG_SOURCES, the source part of the tag, e.g. opnsense): they only log when there
  is traffic, so they get the longer SILENCE_SYSLOG_MINUTES (default 15).
- A source is watched only after its first row: one that never sent is not "quiet", it was never set up.
- pipeline_silent needs at least two heartbeat hosts, all quiet for the heartbeat time, and no row from any
  watched source in that time. After pipeline_resumed every source gets the heartbeat time again before it can be
  called silent on its own, so agents that resend their backlog a little later do not raise false alarms.

The monitor writes its findings as rows in blue.raw_events (tag other.<host>, record key `triad_monitor`), so they go
through the same normalizer, GRC enrichment and schema check as every other event. Its own rows are never counted
as "the source sent something". Contract 1.0.0 is unchanged: source "other", event_code, short text in raw_log.
"""

import logging
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from psycopg.types.json import Jsonb

from blue.normalize.event import make_event, parse_time, utc_text

log = logging.getLogger(__name__)

PIPELINE = "pipeline"
SILENT_HINT = "T1562.006"   # Impair Defenses: Indicator Blocking. One technique only (schema pattern).
HEARTBEAT_KEY = "triad_heartbeat"
MONITOR_KEY = "triad_monitor"

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS blue.silence_state (
    unit    text PRIMARY KEY,          -- 'host:dc01', 'source:opnsense' or 'pipeline'
    silent  boolean NOT NULL,
    since   timestamptz NOT NULL       -- when it became silent or came back
);
"""
# Last row per heartbeat host and per syslog source in the last day, without the monitor's own rows.
LAST_BY_HOST = """
SELECT substr(tag, strpos(tag, '.') + 1) AS host, max(received_at) FROM blue.raw_events
WHERE received_at > now() - interval '1 day' AND NOT record ? 'triad_monitor'
  AND substr(tag, strpos(tag, '.') + 1) = ANY(%s)
GROUP BY 1
"""
LAST_BY_SOURCE = """
SELECT source, max(received_at) FROM blue.raw_events
WHERE received_at > now() - interval '1 day' AND NOT record ? 'triad_monitor' AND source = ANY(%s)
GROUP BY 1
"""
LAST_HOST_ID = "SELECT host_id FROM blue.events WHERE source = %s ORDER BY timestamp_utc DESC LIMIT 1"
INSERT_RAW = "INSERT INTO blue.raw_events (tag, source, record) VALUES (%s, 'other', %s)"
SAVE_STATE = """
INSERT INTO blue.silence_state (unit, silent, since) VALUES (%s, %s, %s)
ON CONFLICT (unit) DO UPDATE SET silent = EXCLUDED.silent, since = EXCLUDED.since
"""


@dataclass(frozen=True)
class Settings:
    heartbeat_hosts: tuple[str, ...] = ()
    syslog_sources: tuple[str, ...] = ()
    heartbeat_minutes: float = 3
    syslog_minutes: float = 15
    check_seconds: float = 30

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env

        def names(key: str) -> tuple[str, ...]:
            return tuple(n.strip().lower() for n in env.get(key, "").split(",") if n.strip())

        return cls(heartbeat_hosts=names("SILENCE_HEARTBEAT_HOSTS"), syslog_sources=names("SILENCE_SYSLOG_SOURCES"),
                   heartbeat_minutes=float(env.get("SILENCE_HEARTBEAT_MINUTES") or 3),
                   syslog_minutes=float(env.get("SILENCE_SYSLOG_MINUTES") or 15),
                   check_seconds=float(env.get("SILENCE_CHECK_SECONDS") or 30))

    @property
    def enabled(self) -> bool:
        return bool(self.heartbeat_hosts or self.syslog_sources)

    def limit(self, unit: str) -> timedelta:
        return timedelta(minutes=self.heartbeat_minutes if unit.startswith("host:") else self.syslog_minutes)


@dataclass(frozen=True)
class State:
    silent: bool
    since: datetime


@dataclass(frozen=True)
class Signal:
    code: str                 # source_silent | source_resumed | pipeline_silent | pipeline_resumed
    unit: str
    last_seen: datetime | None
    minutes: float


# ---------------------------------------------------------------- decision (pure, unit tested)

def decide(now: datetime, settings: Settings, last_seen: dict[str, datetime | None],
           state: dict[str, State]) -> tuple[dict[str, State], list[Signal]]:
    """last_seen: unit -> last row time (None = nothing in the last day). state: what we said last time."""
    new = dict(state)
    signals: list[Signal] = []
    for unit, seen in last_seen.items():          # first row ever: start watching, nothing to say yet
        if seen is not None and unit not in new:
            new[unit] = State(silent=False, since=seen)
    watched = [u for u in new if u != PIPELINE]
    hosts = [u for u in watched if u.startswith("host:")]
    hb_limit = timedelta(minutes=settings.heartbeat_minutes)

    def quiet_for(unit: str, limit: timedelta, grace: bool) -> bool:
        seen = last_seen.get(unit)
        pipe = new.get(PIPELINE)
        if grace and pipe is not None and not pipe.silent:   # after the pipeline came back, before a NEW silence
            seen = max(seen, pipe.since) if seen else pipe.since
        return seen is None or now - seen > limit

    pipeline_quiet = len(hosts) >= 2 and all(
        last_seen.get(u) is None or now - last_seen[u] > hb_limit for u in watched)
    was = new.get(PIPELINE, State(False, now)).silent
    if pipeline_quiet and not was:
        newest = max((last_seen[u] for u in watched if last_seen.get(u)), default=None)
        new[PIPELINE] = State(True, now)
        signals.append(Signal("pipeline_silent", PIPELINE, newest, settings.heartbeat_minutes))
    elif not pipeline_quiet and was:
        newest = max((last_seen[u] for u in watched if last_seen.get(u)), default=None)
        new[PIPELINE] = State(False, now)
        signals.append(Signal("pipeline_resumed", PIPELINE, newest, settings.heartbeat_minutes))
    if new.get(PIPELINE, State(False, now)).silent:
        return new, signals                       # one pipeline event, never one per host
    for unit in watched:
        limit = settings.limit(unit)
        if not new[unit].silent and quiet_for(unit, limit, grace=True):
            new[unit] = State(True, now)
            signals.append(Signal("source_silent", unit, last_seen.get(unit), limit.total_seconds() / 60))
        elif new[unit].silent and not quiet_for(unit, limit, grace=False):   # only a real new row ends it
            new[unit] = State(False, now)
            signals.append(Signal("source_resumed", unit, last_seen.get(unit), limit.total_seconds() / 60))
    return new, signals


def monitor_record(signal: Signal, host_id: str, now: datetime) -> dict:
    """The raw record the monitor writes; parse_monitor turns it into the normalized event."""
    return {MONITOR_KEY: signal.code, "unit": signal.unit, "host_id": host_id,
            "last_seen": utc_text(signal.last_seen) if signal.last_seen else None,
            "threshold_minutes": signal.minutes, "detected_at": utc_text(now)}


def parse_monitor(record: dict, host: str) -> dict | None:
    """Parser for source 'other': monitor rows become events; anything else stays unrecognised."""
    code = record.get(MONITOR_KEY)
    if code not in ("source_silent", "source_resumed", "pipeline_silent", "pipeline_resumed"):
        return None
    host_id = record["host_id"]
    seen = record.get("last_seen") or "never in the last day"
    verb = "sends again" if code.endswith("resumed") else f"sent nothing for {record['threshold_minutes']:g} min"
    # detected_at is in the text: event_id is a hash of the text, and two outages must never look like duplicates
    text = (f"TRIAD silence monitor at {record['detected_at']}: {code} {host_id} ({record['unit']}) {verb}; "
            f"last row {seen}")
    return make_event(source="other", host_id=host_id, timestamp=parse_time(record["detected_at"]), raw_log=text,
                      event_code=code, mitre_hint=SILENT_HINT if code == "source_silent" else None)


def is_heartbeat(source: str, record: dict) -> bool:
    return source == "other" and HEARTBEAT_KEY in record


# ---------------------------------------------------------------- Postgres

class SilenceMonitor:
    def __init__(self, settings: Settings, now=lambda: datetime.now(timezone.utc)):
        self.settings, self.now, self.next_check = settings, now, 0.0

    def create_table(self, conn) -> None:
        conn.execute(CREATE_TABLE)

    def due(self, clock: float) -> bool:
        if not self.settings.enabled or clock < self.next_check:
            return False
        self.next_check = clock + self.settings.check_seconds
        return True

    def check(self, conn) -> list[Signal]:
        """Read last rows and state, decide, write signals and state in the caller's transaction."""
        s = self.settings
        last: dict[str, datetime | None] = {f"host:{h}": None for h in s.heartbeat_hosts}
        last |= {f"source:{x}": None for x in s.syslog_sources}
        for host, seen in conn.execute(LAST_BY_HOST, (list(s.heartbeat_hosts),)).fetchall():
            last[f"host:{host}"] = seen
        for source, seen in conn.execute(LAST_BY_SOURCE, (list(s.syslog_sources),)).fetchall():
            last[f"source:{source}"] = seen
        state = {u: State(silent, since) for u, silent, since in
                 conn.execute("SELECT unit, silent, since FROM blue.silence_state").fetchall()}
        now = self.now()
        new, signals = decide(now, s, last, state)
        for signal in signals:
            host_id = self.host_id(conn, signal.unit)
            conn.execute(INSERT_RAW, (f"other.{host_id.lower()}", Jsonb(monitor_record(signal, host_id, now))))
            log.warning("%s %s (%s), last row %s", signal.code, host_id, signal.unit, signal.last_seen)
        for unit, st in new.items():
            if state.get(unit) != st:
                conn.execute(SAVE_STATE, (unit, st.silent, st.since))
        return signals

    @staticmethod
    def host_id(conn, unit: str) -> str:
        """host:dc01 -> DC01; source:opnsense -> the host_id of its last event (OPNSENSE if none)."""
        kind, _, name = unit.partition(":")
        if kind == "source":
            row = conn.execute(LAST_HOST_ID, (name,)).fetchone()
            return row[0] if row else name.upper()
        return (name or unit).upper()
