"""H-08 acceptance: duplicate, malformed, out-of-order and GRC-down cases in the normalizer batch logic."""

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from blue.normalize.enrich import AssetEnricher
from blue.normalize.worker import VALIDATOR, process

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
PROFILES = json.loads((ROOT / "contracts/examples/valid/asset_profiles.json").read_text(encoding="utf-8"))
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)           # before the example's valid_until
RECORDS = [json.loads(line) for line in
           (ROOT / "tests/fixtures/windows/DC01_h03-verify_security.jsonl").read_text(encoding="utf-8").splitlines()]


def grc(response):
    def fetch():
        if isinstance(response, Exception):
            raise response
        return response
    return fetch


def rows(*records):
    return [(i, "windows_security.dc01", "windows_security", r) for i, r in enumerate(records, start=1)]


def run(batch, profiles=PROFILES):
    return process(batch, AssetEnricher(grc(profiles), lambda: NOW), after=0, now=lambda: NOW)


def test_duplicate_line_is_stored_once():
    result = run(rows(RECORDS[0], RECORDS[0], RECORDS[1]))
    assert (result.read, result.normalized, result.duplicates) == (3, 2, 1)
    assert [raw_id for raw_id, _ in result.events] == [1, 3]


def test_malformed_raw_lines_go_to_dead_letter():
    batch = [(1, "opnsense.syslog", "opnsense", {"message": "\x00\x01 not syslog"}),
             (2, "windows_security.dc01", "windows_security", {"event_id": 4624}),          # no data part
             (3, "windows_security.dc01", "windows_security", RECORDS[0])]
    result = run(batch)
    assert [(raw_id, reason) for raw_id, _, reason, _ in result.dead] == [
        (1, "format not recognised"), (2, "format not recognised")]
    assert result.normalized == 1


def test_event_failing_the_schema_goes_to_dead_letter_with_the_event():
    bad_profiles = copy.deepcopy(PROFILES)
    next(p for p in bad_profiles["profiles"] if p["asset_id"] == "AST-DC01")["criticality_tier"] = 7   # tier is 1-4
    result = run(rows(RECORDS[0]), bad_profiles)
    (raw_id, source, reason, body), = result.dead
    assert (raw_id, source, result.normalized) == (1, "windows_security", 0)
    assert reason == "schema: 7 is greater than the maximum of 4"
    assert body["criticality_tier"] == 7                  # kept for the analyst, never stored as an event


def test_late_events_keep_their_own_time():
    late, early = sorted(RECORDS[:2], key=lambda r: r["@timestamp"])  # `late` happened first ...
    result = run(rows(early, late))                                     # ... but arrives second
    events = [e for _, e in result.events]
    assert [e["timestamp_utc"] for e in events] == [early["@timestamp"], late["@timestamp"]]
    by_event_time = sorted(events, key=lambda e: e["timestamp_utc"])
    assert by_event_time[0]["timestamp_utc"] == late["@timestamp"]     # ordering by event time puts it first
    assert all(e["ingested_at"] == "2026-12-15T12:00:00.000Z" for e in events)
    assert all(VALIDATOR.is_valid(e) for e in events)


def test_grc_down_uses_cached_profile_and_marks_stale():
    clock = {"now": NOW}
    answers = [PROFILES, httpx.ConnectError("grc-api down")]

    def fetch():
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer

    enricher = AssetEnricher(fetch, lambda: clock["now"])
    first = process(rows(RECORDS[0]), enricher, 0, now=lambda: clock["now"]).events[0][1]
    clock["now"] = NOW + timedelta(days=1)                               # profiles expired, GRC now down
    second = process(rows(RECORDS[1]), enricher, 0, now=lambda: clock["now"]).events[0][1]
    assert (first["asset_id"], first["stale_context"]) == ("AST-DC01", False)
    assert (second["asset_id"], second["criticality_tier"], second["stale_context"]) == ("AST-DC01", 1, True)
