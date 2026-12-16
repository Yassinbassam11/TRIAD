"""H-08: log-source silence monitor (rules agreed with Omar for R-SILENT-01). No database needed."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from blue.normalize.enrich import AssetEnricher
from blue.normalize.silence import PIPELINE, Settings, Signal, State, decide, monitor_record, parse_monitor
from blue.normalize.worker import process
from jsonschema import Draft202012Validator

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
VALIDATOR = Draft202012Validator(
    json.loads((ROOT / "contracts/schemas/normalized_event.schema.json").read_text(encoding="utf-8")))
PROFILES = json.loads((ROOT / "contracts/examples/valid/asset_profiles.json").read_text(encoding="utf-8"))
T0 = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
LAB = Settings(heartbeat_hosts=("dc01", "lnx-app01"), syslog_sources=("opnsense",))
DC, LNX, FW = "host:dc01", "host:lnx-app01", "source:opnsense"


def at(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


def watching(*units, silent=()):
    return {u: State(u in silent, T0) for u in units}


def codes(signals: list[Signal]) -> list[tuple[str, str]]:
    return [(s.code, s.unit) for s in signals]


def test_first_row_starts_watching_and_says_nothing():
    state, signals = decide(at(0), LAB, {DC: at(0), LNX: None, FW: None}, {})
    assert signals == [] and set(state) == {DC}


def test_a_source_that_never_sent_is_not_called_silent():
    _, signals = decide(at(60), LAB, {DC: None, LNX: None, FW: None}, {})
    assert signals == []


def test_host_without_heartbeat_for_3_minutes_is_silent_once():
    state, signals = decide(at(4), LAB, {DC: at(0.5), LNX: at(3.9), FW: at(3)}, watching(DC, LNX, FW))
    assert codes(signals) == [("source_silent", DC)]
    _, again = decide(at(5), LAB, {DC: at(0.5), LNX: at(4.9), FW: at(3)}, state)
    assert again == []                                              # one event, not one per check


def test_host_back_gives_source_resumed():
    _, signals = decide(at(6), LAB, {DC: at(5.8), LNX: at(5.9), FW: at(3)}, watching(DC, LNX, FW, silent=[DC]))
    assert codes(signals) == [("source_resumed", DC)]


def test_syslog_device_gets_the_longer_threshold():
    quiet_fw = {DC: at(9.9), LNX: at(9.9), FW: at(0)}
    assert decide(at(10), LAB, quiet_fw, watching(DC, LNX, FW))[1] == []          # no traffic is normal
    assert codes(decide(at(16), LAB, {**quiet_fw, DC: at(15.9), LNX: at(15.9)}, watching(DC, LNX, FW))[1]) == [
        ("source_silent", FW)]


def test_everything_quiet_is_one_pipeline_event_not_one_per_host():
    state, signals = decide(at(4), LAB, {DC: at(0.5), LNX: at(0.6), FW: at(0.2)}, watching(DC, LNX, FW))
    assert codes(signals) == [("pipeline_silent", PIPELINE)]
    assert not state[DC].silent and not state[LNX].silent
    later, again = decide(at(20), LAB, {DC: at(0.5), LNX: at(0.6), FW: at(0.2)}, state)
    assert again == []                                              # even past the 15 min syslog limit
    assert later[PIPELINE].silent


def test_pipeline_back_gives_grace_to_agents_that_resend_later():
    state = {**watching(DC, LNX, FW), PIPELINE: State(True, at(4))}
    state, signals = decide(at(10), LAB, {DC: at(0.5), LNX: at(9.9), FW: at(0.2)}, state)
    assert codes(signals) == [("pipeline_resumed", PIPELINE)]       # DC01 not called silent yet
    _, signals = decide(at(12), LAB, {DC: at(11), LNX: at(11.9), FW: at(0.2)}, state)
    assert signals == []                                            # DC01 resent its backlog in time
    _, signals = decide(at(13.5), LAB, {DC: at(0.5), LNX: at(13.4), FW: at(0.2)}, state)
    assert codes(signals) == [("source_silent", DC)]                # still nothing 3 min after the pipeline


def test_pipeline_back_does_not_end_a_host_silence_without_a_new_row():
    state = {**watching(DC, LNX, FW, silent=[DC]), PIPELINE: State(True, at(4))}
    _, signals = decide(at(10), LAB, {DC: at(0.5), LNX: at(9.9), FW: at(0.2)}, state)
    assert codes(signals) == [("pipeline_resumed", PIPELINE)]


def test_pipeline_rule_needs_two_heartbeat_hosts():
    one_host = Settings(heartbeat_hosts=("dc01",), syslog_sources=("opnsense",))
    _, signals = decide(at(4), one_host, {DC: at(0.5), FW: at(0.2)}, watching(DC, FW))
    assert codes(signals) == [("source_silent", DC)]


def test_settings_from_env_and_off_by_default():
    assert not Settings.from_env({}).enabled
    s = Settings.from_env({"SILENCE_HEARTBEAT_HOSTS": " DC01, lnx-app01 ,", "SILENCE_SYSLOG_SOURCES": "opnsense",
                           "SILENCE_HEARTBEAT_MINUTES": "1.5", "SILENCE_CHECK_SECONDS": "10"})
    assert s.heartbeat_hosts == ("dc01", "lnx-app01") and s.syslog_sources == ("opnsense",)
    assert (s.heartbeat_minutes, s.syslog_minutes, s.check_seconds) == (1.5, 15, 10)


@pytest.mark.parametrize("code, unit, host, hint", [
    ("source_silent", DC, "DC01", "T1562.006"),
    ("source_resumed", DC, "DC01", None),
    ("pipeline_silent", PIPELINE, "PIPELINE", None),       # the cable or collector, not an attack
    ("pipeline_resumed", PIPELINE, "PIPELINE", None),
])
def test_monitor_rows_become_valid_events(code, unit, host, hint):
    record = monitor_record(Signal(code, unit, at(0.5), 3), host, at(4))
    event = parse_monitor(record, host.lower())
    assert list(VALIDATOR.iter_errors(event)) == []
    assert (event["source"], event["event_code"], event["host_id"], event["mitre_hint"]) == ("other", code, host, hint)
    assert event["timestamp_utc"] == "2026-12-15T12:04:00.000Z"
    assert code in event["raw_log"] and len(event["raw_log"]) < 200


def test_other_records_that_are_not_ours_stay_unrecognised():
    assert parse_monitor({"message": "anything"}, "x") is None
    assert parse_monitor({"triad_monitor": "made_up"}, "x") is None


def test_worker_drops_heartbeats_and_normalizes_monitor_rows():
    monitor = monitor_record(Signal("source_silent", DC, at(0.5), 3), "DC01", at(4))
    rows = [(1, "other.dc01", "other", {"triad_heartbeat": "dc01", "collected_at": "2026-12-15T12:00:00Z"}),
            (2, "other.dc01", "other", monitor),
            (3, "other.dc01", "other", {"message": "something else"})]
    result = process(rows, AssetEnricher(lambda: PROFILES, lambda: T0), 0)
    assert (result.read, result.heartbeats, result.normalized, result.last_raw_id) == (3, 1, 1, 3)
    (_, event), = result.events
    assert event["event_code"] == "source_silent" and event["asset_id"]   # DC01 enriched from GRC like any event
    assert [(raw_id, reason) for raw_id, _, reason, _ in result.dead] == [(3, "format not recognised")]


def test_two_outages_of_the_same_kind_are_two_events_not_duplicates():
    """Found in the live test: the same text twice gave the same event_id and the second was dropped."""
    first = parse_monitor(monitor_record(Signal("pipeline_resumed", PIPELINE, at(3), 3), "PIPELINE", at(4)), "x")
    second = parse_monitor(monitor_record(Signal("pipeline_resumed", PIPELINE, at(3), 3), "PIPELINE", at(9)), "x")
    assert first["event_id"] != second["event_id"]


def test_pipeline_resumed_says_when_the_newest_row_came():
    state = {**watching(DC, LNX, FW), PIPELINE: State(True, at(4))}
    _, signals = decide(at(10), LAB, {DC: at(0.5), LNX: at(9.9), FW: at(0.2)}, state)
    assert signals[0].last_seen == at(9.9)
