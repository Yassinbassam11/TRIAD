"""Unit tests for scripts/lab/export_events.py (blue.events -> JSON lines for G-03). No Docker needed."""

import importlib.util
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "lab" / "export_events.py"
spec = importlib.util.spec_from_file_location("export_events", SCRIPT)
export_events = importlib.util.module_from_spec(spec)
sys.modules["export_events"] = export_events
spec.loader.exec_module(export_events)

pytestmark = pytest.mark.unit
T0 = datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc)
T1 = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("text, expected", [
    ("2026-12-16", datetime(2026, 12, 16, tzinfo=timezone.utc)),            # a date alone = midnight UTC
    ("2026-12-16T10:00Z", T0),
    ("2026-12-16T12:00:00+02:00", T0),                                        # Cairo time is converted
])
def test_times_are_utc(text, expected):
    assert export_events.utc(text) == expected


def test_query_orders_and_filters():
    query = export_events.build_query(T0, T1, ["sysmon", "opnsense", "sysmon"])
    assert "timestamp_utc >= '2026-12-16T10:00:00+00:00' AND timestamp_utc < '2026-12-16T12:00:00+00:00'" in query
    assert "source IN ('opnsense', 'sysmon')" in query
    assert query.endswith("ORDER BY timestamp_utc, event_id")                # same range, same file


@pytest.mark.parametrize("since, until, sources", [
    (T1, T0, []),                                   # empty range
    (T0, T1, ["sysmon'; DROP TABLE blue.events;--"]),   # only enum values reach the query
])
def test_bad_input_is_refused_before_any_query(since, until, sources):
    with pytest.raises(ValueError):
        export_events.build_query(since, until, sources)


def test_bad_time_text_is_refused():
    with pytest.raises(ValueError):
        export_events.utc("2026-12-16'; DROP TABLE x;--")
