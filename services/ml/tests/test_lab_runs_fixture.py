"""The real O-02 runs in tests/fixtures/lab_runs must load in the G-03 code, and their logs must be usable."""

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


def test_every_log_belongs_to_a_run_and_has_no_label():
    known = {run.run_id for run in load_runs(FOLDER / "runs.jsonl")}
    logs = list((FOLDER / "logs").glob("*.jsonl"))
    assert logs and {log.stem for log in logs} <= known
    for log in logs:
        events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        assert events and all(event["timestamp_utc"].endswith("Z") and "labels" not in event for event in events)
