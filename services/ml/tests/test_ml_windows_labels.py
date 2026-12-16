"""Windows and labels (G-03). Synthetic rows only."""

from datetime import datetime

import pytest
from ml.labels import label_windows
from ml.runs import parse_run
from ml.windows import make_windows

pytestmark = pytest.mark.unit
ATTACKER = "10.10.30.50"


def event(time, src_ip=ATTACKER, host="DC01", event_id=None) -> dict:
    return {"event_id": event_id or f"EVT-{time}-{src_ip}-{host}", "timestamp_utc": f"2026-01-01T{time}Z",
            "src_ip": src_ip, "host_id": host}


def run(number=1, start="10:00:00", end="10:05:00", kind="attack"):
    attack = kind == "attack"
    return parse_run({
        "run_id": f"EXR-20260101-RUN{number}", "kind": kind, "scenario": "ad", "variant": False,
        "start_utc": f"2026-01-01T{start}Z", "end_utc": f"2026-01-01T{end}Z",
        "attacker_ips": [ATTACKER] if attack else [], "target_hosts": ["dc01"] if attack else [],
        "status": "completed",
    })


def test_window_edges_are_aligned_to_the_minute():
    windows = make_windows([event("10:00:00.000"), event("10:00:59.999"), event("10:01:00.000")])
    assert [(w.start.strftime("%H:%M:%S"), len(w.events)) for w in windows] == [("10:00:00", 2), ("10:01:00", 1)]
    assert windows[0].end == datetime.fromisoformat("2026-01-01T10:01:00+00:00")


def test_entity_is_source_ip_else_host():
    windows = make_windows([event("10:00:01"), event("10:00:02", src_ip=None, host="LNX-APP01"),
                            event("10:00:03", src_ip="127.0.0.1"), event("10:00:04", src_ip="::1")])
    assert [(w.entity, len(w.events)) for w in windows] == [(ATTACKER, 1), ("DC01", 2), ("LNX-APP01", 1)]


def test_web_proxy_events_belong_to_the_target_not_the_docker_gateway():
    web = event("10:01:00", src_ip="172.17.0.1", host="juice-shop") | {"source": "web_proxy"}
    attack = parse_run({
        "run_id": "EXR-20260101-WEB1", "kind": "attack", "scenario": "network", "variant": False,
        "start_utc": "2026-01-01T10:00:00Z", "end_utc": "2026-01-01T10:05:00Z",
        "attacker_ips": [ATTACKER], "target_hosts": ["juice-shop"], "status": "completed",
    })
    labelled, _ = label_windows(make_windows([web]), [attack])
    assert [(w.window.entity, w.malicious) for w in labelled] == [("juice-shop", True)]


def test_silence_monitor_events_make_no_window():
    monitor = [event("10:00:01", src_ip=None, host=host) | {"source": "other", "event_code": code}
               for host, code in [("PIPELINE", "pipeline_silent"), ("DC01", "source_silent")]]
    assert make_windows(monitor) == []
    real = event("10:00:02", src_ip=None) | {"source": "windows_security"}
    assert [w.events for w in make_windows([*monitor, real])] == [(real,)]


def test_input_order_and_repeated_events_do_not_change_the_windows():
    events = [event("10:00:05"), event("10:00:01"), event("10:02:00", src_ip=None)]
    assert make_windows(events) == make_windows(events[::-1] + events)


def test_attacker_ip_or_target_host_in_an_attack_run_is_malicious():
    windows = make_windows([event("10:01:00"), event("10:01:00", src_ip=None),
                            event("10:01:00", src_ip="10.10.20.99")])
    labelled, dropped = label_windows(windows, [run()])
    assert {w.window.entity: w.malicious for w in labelled} == {ATTACKER: True, "DC01": True, "10.10.20.99": False}
    assert {w.run_id for w in labelled} == {"EXR-20260101-RUN1"} and not dropped


def test_every_window_of_a_benign_run_is_benign():
    labelled, _ = label_windows(make_windows([event("10:01:00")]), [run(kind="benign")])
    assert [w.malicious for w in labelled] == [False]


def test_a_window_that_only_partly_overlaps_the_run_belongs_to_it():
    windows = make_windows([event("10:00:05"), event("10:05:50")])
    labelled, dropped = label_windows(windows, [run(start="10:00:59", end="10:05:01")])
    assert len(labelled) == 2 and not dropped


@pytest.mark.parametrize(("start", "end", "reason"), [
    ("10:01:00", "10:05:00", "near_run"),       # window ends where the run starts
    ("10:01:30", "10:05:00", "near_run"),       # 30 s gap before the run
    ("10:01:31", "10:05:00", "outside_run"),    # 31 s gap before the run
    ("09:50:00", "09:59:30", "near_run"),       # 30 s gap after the run
    ("09:50:00", "09:59:29", "outside_run"),    # 31 s gap after the run
])
def test_30_second_zone_around_a_run(start, end, reason):
    labelled, dropped = label_windows(make_windows([event("10:00:10")]), [run(start=start, end=end)])
    assert not labelled and dict(dropped) == {reason: 1}


def test_a_benign_window_close_to_another_attack_run_is_dropped():
    benign = run(2, "10:05:10", "10:20:00", kind="benign")
    labelled, dropped = label_windows(make_windows([event("10:05:20"), event("10:06:00")]), [run(), benign])
    assert [w.window.start.minute for w in labelled] == [6] and dict(dropped) == {"near_run": 1}


def test_a_window_over_two_runs_is_dropped():
    runs = [run(1, "10:00:00", "10:00:20"), run(2, "10:00:40", "10:05:00")]
    labelled, dropped = label_windows(make_windows([event("10:00:30")]), runs)
    assert not labelled and dict(dropped) == {"two_runs": 1}
