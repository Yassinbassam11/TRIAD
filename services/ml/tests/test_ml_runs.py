"""Run list checks (G-03). Synthetic rows only."""

import json

import pytest
from ml.runs import RunFileError, load_runs

pytestmark = pytest.mark.unit


def row(number=1, start="10:00:00", end="10:05:00", **changes) -> dict:
    return {
        "run_id": f"EXR-20260101-RUN{number}", "kind": "attack", "scenario": "ad", "variant": False,
        "start_utc": f"2026-01-01T{start}Z", "end_utc": f"2026-01-01T{end}Z",
        "attacker_ips": ["10.10.30.50"], "target_hosts": ["DC01"], "status": "completed", **changes,
    }


def load(tmp_path, *rows):
    path = tmp_path / "runs.jsonl"
    path.write_text("\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows) + "\n\n", encoding="utf-8")
    return load_runs(path)


def test_completed_runs_are_loaded_oldest_first_and_aborted_runs_skipped(tmp_path):
    runs = load(tmp_path,
                row(2, "11:00:00", "11:05:00", kind="benign", attacker_ips=[], target_hosts=[]),
                row(3, "12:00:00", "12:05:00", status="aborted"),
                row(1, stages=["spray"]))
    assert [run.run_id for run in runs] == ["EXR-20260101-RUN1", "EXR-20260101-RUN2"]
    assert runs[0].target_hosts == {"dc01"}


@pytest.mark.parametrize("changes", [
    {"run_id": "RUN-1"}, {"kind": "normal"}, {"scenario": "web"}, {"status": "done"}, {"variant": "no"},
    {"start_utc": "2026-01-01T10:00:00"}, {"start_utc": "2026-13-01T10:00:00Z"},
    {"end_utc": "2026-01-01T09:00:00Z"}, {"end_utc": "2026-01-01T10:00:00Z"},
    {"attacker_ips": ["kali"]}, {"attacker_ips": "10.10.30.50"}, {"target_hosts": [""]},
    {"attacker_ips": [], "target_hosts": []}, {"kind": "benign"}, {"stages": "spray"}, {"extra": 1},
])
def test_a_bad_field_is_rejected(tmp_path, changes):
    with pytest.raises(RunFileError, match="line 1"):
        load(tmp_path, row(**changes))


def test_a_missing_field_and_a_broken_line_are_rejected(tmp_path):
    incomplete = row()
    del incomplete["end_utc"]
    with pytest.raises(RunFileError, match="missing fields"):
        load(tmp_path, incomplete)
    with pytest.raises(RunFileError, match="line 2"):
        load(tmp_path, row(), "{not json")


def test_duplicate_run_id_is_rejected(tmp_path):
    with pytest.raises(RunFileError, match="duplicate"):
        load(tmp_path, row(1), row(1, "11:00:00", "11:05:00"))


@pytest.mark.parametrize("status", ["completed", "aborted"])
def test_overlapping_runs_are_rejected(tmp_path, status):
    with pytest.raises(RunFileError, match="overlap"):
        load(tmp_path, row(1), row(2, "10:04:59", "10:09:00", status=status))


def test_runs_may_touch(tmp_path):
    assert len(load(tmp_path, row(1), row(2, "10:05:00", "10:09:00"))) == 2
