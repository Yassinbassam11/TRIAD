"""The real O-02 runs in tests/fixtures/lab_runs must load in the G-03 code, and their logs must be usable."""

import gzip
import json
from collections import Counter
from pathlib import Path

import pytest
from ml.runs import load_runs

pytestmark = pytest.mark.unit
FOLDER = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "lab_runs"


def test_every_run_loads_and_each_scenario_can_be_split():
    runs = load_runs(FOLDER / "runs.jsonl")
    counts = Counter((run.kind, run.scenario) for run in runs)
    assert len(runs) == 16
    assert all(counts["attack", s] >= 2 and counts["benign", s] >= 3 for s in ("ad", "linux", "network"))


def read(log):
    raw = log.read_bytes()
    text = (gzip.decompress(raw) if log.suffix == ".gz" else raw).decode("utf-8")
    return [json.loads(line) for line in text.splitlines()]


def logs():
    return {path.name.split(".")[0]: path for path in (FOLDER / "logs").iterdir()}


def test_every_log_belongs_to_a_run_and_has_no_label():
    known = {run.run_id for run in load_runs(FOLDER / "runs.jsonl")}
    assert logs() and set(logs()) <= known
    for log in logs().values():
        events = read(log)
        assert events and all(event["timestamp_utc"].endswith("Z") and "labels" not in event for event in events)


def test_benign_linux_logs_do_not_contain_the_runners_clean_up():
    """The runner restores the lab with the attack's own sudo command, right after the end of every Linux run."""
    benign = [log for run_id, log in logs().items() if "-BLNX" in run_id]
    assert len(benign) == 3
    for log in benign:
        assert not [event for event in read(log) if event["action"] in ("sudo_command", "cron_change")]
