"""Unit tests for the parts of the O-02 runner that need no lab: IDs, records, markers, DNS packets, lab guard."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lab" / "attack_runner"))

from attack_runner import runlog  # noqa: E402
from attack_runner.config import OutOfLabError, check_target, load_config  # noqa: E402

pytestmark = pytest.mark.unit


def test_run_ids_match_the_contract_pattern():
    assert runlog.make_run_id("network", "attack", 1, "20261219") == "EXR-20261219-NET01"
    assert runlog.make_run_id("linux", "benign", 12, "20261219") == "EXR-20261219-BLNX12"
    for scenario in ("network", "ad", "linux"):
        for kind in ("attack", "benign"):
            assert runlog.RUN_ID_RE.match(runlog.make_run_id(scenario, kind, 99, "20261219"))


def test_next_number_skips_used_ids(tmp_path):
    runs = tmp_path / "runs.jsonl"
    assert runlog.next_number(runs, "ad", "attack", "20261219") == 1
    for rid in ("EXR-20261219-AD01", "EXR-20261219-AD02", "EXR-20261219-BAD01"):
        runs.open("a").write(json.dumps({"run_id": rid}) + "\n")
    assert runlog.next_number(runs, "ad", "attack", "20261219") == 3
    assert runlog.next_number(runs, "ad", "benign", "20261219") == 2


def test_record_has_ganna_fields_and_stage_times(tmp_path):
    run = runlog.Run("EXR-20261219-AD01", "attack", "ad", "v1", ["10.10.30.50"], ["DC01"])
    run.start_utc = runlog.utc_now()
    with run.stage("kerberoasting", "T1558.003"):
        pass
    with pytest.raises(RuntimeError), run.stage("broken", "T1110.003"):
        raise RuntimeError("x")
    run.end_utc, run.status = runlog.utc_now(), "completed"
    runlog.append_run(tmp_path / "runs.jsonl", run)
    rec = json.loads((tmp_path / "runs.jsonl").read_text())
    assert {"run_id", "kind", "scenario", "variant", "start_utc", "end_utc", "attacker_ips", "target_hosts",
            "status", "stages"} <= set(rec)
    assert all(s["end_utc"] >= s["start_utc"] for s in rec["stages"])   # failed stage still gets an end time
    assert rec["start_utc"].endswith("Z") and len(rec["start_utc"]) == 24


def test_the_dataset_loader_accepts_every_kind_of_record(tmp_path, monkeypatch):
    """The labels come from this file, so it is checked with G-03's own loader."""
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "services" / "ml"))
    from ml.runs import load_runs

    runs = tmp_path / "runs.jsonl"
    for number, (kind, status) in enumerate([("attack", "completed"), ("benign", "completed"), ("attack", "failed")]):
        run = runlog.Run(runlog.make_run_id("ad", kind, number + 1, "20261223"), kind, "ad", "v1", ["10.10.30.50"],
                         ["DC01"], f"2026-12-23T1{number}:00:00.000Z", f"2026-12-23T1{number}:05:00.000Z", status,
                         note="a reason")
        runlog.append_run(runs, run)
    loaded = load_runs(runs)
    assert [(r.run_id, r.variant, len(r.attacker_ips)) for r in loaded] == [
        ("EXR-20261223-AD01", False, 1), ("EXR-20261223-BAD02", False, 0)]


def test_a_second_stage_waits_longer_than_one_label_window(monkeypatch):
    waits = []
    monkeypatch.setattr(runlog.time, "sleep", waits.append)
    run = runlog.Run("EXR-20261223-AD01", "attack", "ad", "v1", [], ["DC01"], stage_gap=runlog.STAGE_GAP_S)
    for name in ("password_spraying", "kerberoasting"):
        with run.stage(name, "T1110.003"):
            pass
    assert waits == [runlog.STAGE_GAP_S] and runlog.STAGE_GAP_S > 60


def test_marker_text_is_exactly_the_documented_line():
    line = runlog.marker_line("start", "EXR-20261219-NET01", "2026-12-19T10:00:00.000Z")
    assert line == "triad_run start EXR-20261219-NET01 2026-12-19T10:00:00.000Z"
    assert runlog.syslog_packet(line).decode().endswith(" " + line)
    with pytest.raises(ValueError):
        runlog.marker_line("begin", "EXR-20261219-NET01", "t")


def test_dns_tunnel_names_are_valid_and_carry_all_data():
    from attack_runner.scenarios.network import dns_query, tunnel_names

    names = tunnel_names(b"x" * 400, "cdn-sync.horusmart.lab")
    assert all(len(label) <= 63 for name in names for label in name.split("."))
    assert all(len(name) <= 253 for name in names)
    assert sum(len(n.split(".")[1]) for n in names) == 640          # base32 of 400 bytes, no padding
    packet = dns_query(names[0], "TXT")
    assert packet[2:4] == b"\x01\x00" and packet[-4:] == b"\x00\x10\x00\x01"


def test_lab_guard_rejects_addresses_outside_the_lab(tmp_path):
    assert check_target("10.10.20.10") == "10.10.20.10"
    for bad in ("8.8.8.8", "10.10.99.10", "192.168.253.128", "10.10.30.1"):
        with pytest.raises(OutOfLabError):
            check_target(bad)
    cfg_file = tmp_path / "c.yaml"
    cfg_file.write_text("dc_ip: 1.1.1.1\n")
    with pytest.raises(OutOfLabError):
        load_config(str(cfg_file))
    cfg_file.write_text("dc_ipp: 10.10.20.10\n")
    with pytest.raises(ValueError):
        load_config(str(cfg_file))


@pytest.mark.parametrize("kind, expected", [("attack", ["start", "attack", "reset", "end"]),
                                            ("benign", ["start", "benign", "end"])])
def test_the_reset_is_inside_an_attack_run_and_never_after_a_benign_one(tmp_path, monkeypatch, kind, expected):
    """On Linux the reset uses the attack's sudo command: after the end marker it would be an alert with no run."""
    from types import SimpleNamespace

    from attack_runner import cli
    from attack_runner.config import LabConfig

    steps = []
    scenario = SimpleNamespace(run_attack=lambda *_: steps.append("attack"), reset=lambda *_: steps.append("reset"),
                               run_benign=lambda *_, **__: steps.append("benign"))
    monkeypatch.setitem(cli.SCENARIOS, "linux", scenario)
    monkeypatch.setattr(cli, "sleep_until_quiet", lambda *_: None)
    markers = SimpleNamespace(send=lambda what, *_: steps.append(what))
    assert cli.one_run(LabConfig(), "linux", kind, 1, {}, markers, tmp_path / "runs.jsonl", False) == "completed"
    assert steps == expected
