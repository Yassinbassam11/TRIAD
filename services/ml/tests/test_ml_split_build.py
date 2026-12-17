"""Stages, .gz input, split and the whole build (G-03). Synthetic rows only."""

import csv
import gzip
import json

import pytest
from ml.build_dataset import main
from ml.features import FEATURE_COLUMNS
from ml.runs import parse_run
from ml.split import SplitError, split_runs
from synthetic import event, run_row

pytestmark = pytest.mark.unit
STAGE = {"name": "spray", "technique": "T1110.003",
         "start_utc": "2026-01-01T10:00:00Z", "end_utc": "2026-01-01T10:02:00Z"}


def runs_of(attack: int, benign: int = 0, variant: int = 0):
    kinds = [("attack", False)] * attack + [("benign", False)] * benign + [("attack", True)] * variant
    return [parse_run(run_row(n, kind, variant=is_variant)) for n, (kind, is_variant) in enumerate(kinds)]


def test_a_stage_is_read():
    stage, = parse_run(run_row(0, stages=[STAGE])).stages
    assert (stage.name, stage.technique, stage.end.minute) == ("spray", "T1110.003", 2)


@pytest.mark.parametrize("change", [
    {"end_utc": "2026-01-01T10:00:00Z"}, {"end_utc": "2026-01-01T10:06:00Z"},
    {"start_utc": "2026-01-01T09:59:59Z"}, {"start_utc": "10:00"}, {"technique": ""}, {"extra": 1},
])
def test_a_bad_stage_is_rejected(change):
    with pytest.raises(ValueError):
        parse_run(run_row(0, stages=[STAGE | change]))


def test_a_stage_with_a_missing_key_is_rejected():
    with pytest.raises(ValueError, match="exactly"):
        parse_run(run_row(0, stages=[{"name": "spray"}]))


def test_split_is_deterministic_and_keeps_both_kinds_on_both_sides():
    runs = runs_of(attack=5, benign=2, variant=1)
    split = split_runs(runs)
    assert split == split_runs(runs[::-1])
    assert set(split) == {run.run_id for run in runs}   # one side per run
    sides = [(run.kind, run.variant, split[run.run_id]) for run in runs]
    assert sides.count(("attack", False, "test")) == 2 and sides.count(("attack", False, "train")) == 3
    assert ("benign", False, "test") in sides and ("benign", False, "train") in sides
    assert ("attack", True, "test") in sides and ("attack", True, "train") not in sides
    assert any(split_runs(runs, seed=seed) != split for seed in range(10))


def test_a_scenario_with_too_few_attack_runs_fails():
    with pytest.raises(SplitError, match="'ad' has 1 completed attack run"):
        split_runs(runs_of(attack=1, benign=3, variant=2))


def test_build_from_gzipped_files(tmp_path, capsys):
    rows = [run_row(0, stages=[STAGE]), run_row(1), run_row(2, "benign"), run_row(3, "benign")]
    events = [event(600 * n + 30, "logon_failure", user="alice") for n in range(4)]
    paths = {"runs.jsonl.gz": rows, "events.jsonl.gz": events}
    for name, items in paths.items():
        with gzip.open(tmp_path / name, "wt", encoding="utf-8") as handle:
            handle.write("".join(json.dumps(item) + "\n" for item in items))
    args = ["--runs", str(tmp_path / "runs.jsonl.gz"), "--events", str(tmp_path / "events.jsonl.gz")]

    main([*args, "--out", str(tmp_path / "a")])
    main([*args, "--out", str(tmp_path / "b")])
    capsys.readouterr()
    for file in (tmp_path / "a").iterdir():
        assert file.read_bytes() == (tmp_path / "b" / file.name).read_bytes()

    stats = json.loads((tmp_path / "a" / "stats.json").read_text(encoding="utf-8"))
    labels = []
    for side in ("train", "test"):
        features = list(csv.reader((tmp_path / "a" / f"{side}_features.csv").open(encoding="utf-8")))
        side_labels = list(csv.DictReader((tmp_path / "a" / f"{side}_labels.csv").open(encoding="utf-8")))
        assert tuple(features[0]) == FEATURE_COLUMNS and len(features) - 1 == len(side_labels) == 2
        assert (stats["splits"][side]["malicious"], stats["splits"][side]["benign"]) == (1, 1)
        labels += side_labels
    assert sorted(row["stage"] for row in labels) == ["", "", "attack", "spray"]
    assert not stats["attack_runs_without_malicious_windows"]


def test_overlapping_event_files_count_each_event_once(tmp_path, capsys):
    events = [event(600 * n + 30 + i, "logon_failure", user="alice") for n in range(4) for i in range(3)]
    rows = [run_row(0), run_row(1), run_row(2, "benign"), run_row(3, "benign")]

    def write(name, items):
        opener = gzip.open if name.endswith(".gz") else open
        with opener(tmp_path / name, "wt", encoding="utf-8") as handle:
            handle.write("".join(json.dumps(item) + "\n" for item in items))
        return str(tmp_path / name)

    runs = write("runs.jsonl", rows)
    first, second = write("first.jsonl", events[:8]), write("second.jsonl.gz", events[4:])   # 4 events in both
    main(["--runs", runs, "--events", first, second, "--out", str(tmp_path / "two")])
    main(["--runs", runs, "--events", write("all.jsonl", events), "--out", str(tmp_path / "one")])
    capsys.readouterr()

    failures = []
    for side in ("train", "test"):
        for kind in ("features", "labels"):
            name = f"{side}_{kind}.csv"
            assert (tmp_path / "two" / name).read_bytes() == (tmp_path / "one" / name).read_bytes()
        table = csv.DictReader((tmp_path / "two" / f"{side}_features.csv").open(encoding="utf-8"))
        failures += [float(row["auth_failure_count"]) for row in table]
    assert failures == [3.0] * 4   # one window per run, nothing counted twice
    stats = json.loads((tmp_path / "two" / "stats.json").read_text(encoding="utf-8"))
    assert set(stats["sha256"]) == {"runs.jsonl", "first.jsonl", "second.jsonl.gz"}


def test_stats_count_ambiguous_windows_per_scenario_and_run(tmp_path, capsys):
    rows = [run_row(0), run_row(1), run_row(2, "benign")]
    events = [event(600 * n + 30, "logon_failure") for n in range(3)]
    events += [event(600 * n + 90, "process_start", src_ip=None) for n in (0, 1, 1)]   # background on DC01
    events += [event(150, "process_start", src_ip=None)]
    for name, items in (("runs.jsonl", rows), ("events.jsonl", events)):
        (tmp_path / name).write_text("".join(json.dumps(item) + "\n" for item in items), encoding="utf-8")
    main(["--runs", str(tmp_path / "runs.jsonl"), "--events", str(tmp_path / "events.jsonl"), "--out", str(tmp_path)])
    capsys.readouterr()
    stats = json.loads((tmp_path / "stats.json").read_text(encoding="utf-8"))
    assert stats["ambiguous_windows"] == {"ad": {"EXR-20260101-R000": 2, "EXR-20260101-R001": 1}}
    assert stats["dropped_windows"] == {"ambiguous": 3}
    assert sum(side["windows"] for side in stats["splits"].values()) == 3


def test_label_reason_is_written_and_counted(tmp_path, capsys):
    hinted = {"src_ip": None, "mitre_hint": "T1110.003"}
    events = []
    for n in (0, 1):   # two attack runs, so there is one on each side
        events += [event(600 * n + 30, "logon_failure"),                   # attacker IP
                   event(600 * n + 90, "logon_failure", **hinted),         # hint only
                   event(600 * n + 150, "logon_failure", mitre_hint="T1110.003")]   # both: "ip"
    events.append(event(1230, "logon_success", src_ip=None))               # benign run
    for name, items in (("runs.jsonl", [run_row(0), run_row(1), run_row(2, "benign")]), ("events.jsonl", events)):
        (tmp_path / name).write_text("".join(json.dumps(item) + "\n" for item in items), encoding="utf-8")
    main(["--runs", str(tmp_path / "runs.jsonl"), "--events", str(tmp_path / "events.jsonl"), "--out", str(tmp_path)])
    capsys.readouterr()

    stats = json.loads((tmp_path / "stats.json").read_text(encoding="utf-8"))
    for side, benign in (("train", 1), ("test", 0)):
        rows = list(csv.DictReader((tmp_path / f"{side}_labels.csv").open(encoding="utf-8")))
        assert sorted(row["label_reason"] for row in rows) == [""] * benign + ["hint", "ip", "ip"]
        assert all((row["label_reason"] == "") == (row["malicious"] == "0") for row in rows)
        assert stats["splits"][side]["label_reasons"] == {"ip": 2, "hint": 1}


def test_a_bad_event_line_is_reported_without_its_content(tmp_path):
    (tmp_path / "runs.jsonl").write_text("".join(json.dumps(run_row(n)) + "\n" for n in range(2)), encoding="utf-8")
    (tmp_path / "events.jsonl").write_text('{"secret": "value"}\n', encoding="utf-8")
    with pytest.raises(ValueError) as error:
        main(["--runs", str(tmp_path / "runs.jsonl"), "--events", str(tmp_path / "events.jsonl"),
              "--out", str(tmp_path / "out")])
    assert "line 1" in str(error.value) and "secret" not in str(error.value)
