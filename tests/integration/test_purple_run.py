"""Purple runner, standalone mode (G-12). Runs the real GRC code in-process; no Docker, no network."""

import importlib.util
import json
import os
from pathlib import Path

import pytest

pytest.importorskip("fastapi")  # from services/grc/requirements.txt

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("purple_run", ROOT / "scripts" / "purple_run.py")
purple_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(purple_run)

pytestmark = pytest.mark.unit

RUN_ID = "EXR-20261217-TEST01"


def run(tmp_path: Path) -> tuple[int, dict]:
    code = purple_run.main(["--mode", "standalone", "--run-id", RUN_ID, "--out", str(tmp_path)])
    return code, json.loads((tmp_path / f"purple_{RUN_ID}.json").read_text(encoding="utf-8"))


def statuses(report: dict) -> dict[str, str]:
    return {s["step"]: s["status"] for s in report["steps"]}


def test_run_completes_and_never_calls_a_stand_in_real(tmp_path):
    code, report = run(tmp_path)
    assert code == 0
    assert statuses(report) == {"asset profile": "PASS", "finding": "STAND-IN", "alert": "MISSING",
                                "incident contained": "STAND-IN", "containment": "STAND-IN", "risk update": "PASS"}
    assert "acceptance stays OPEN" in report["result"]
    assert (tmp_path / f"purple_{RUN_ID}.md").is_file()


def test_one_run_id_links_finding_incident_and_risk_history(tmp_path):
    _, report = run(tmp_path)
    assert RUN_ID in report["finding_id"] and RUN_ID in report["incident_id"]
    sources = {c["source_id"] for c in report["risk_changes"]}
    assert sources == {report["finding_id"], report["incident_id"]}
    finding, incident = purple_run.stand_in_payloads(RUN_ID, purple_run.datetime.now(purple_run.UTC))
    assert finding["exercise_run_id"] == incident["exercise_run_id"] == RUN_ID
    assert finding["verified_at"] < incident["contained_at"]


@pytest.mark.parametrize("broken_rule", ["apply_finding", "apply_incident"])
def test_risk_that_does_not_change_is_a_fail(tmp_path, monkeypatch, broken_rule):
    monkeypatch.setattr(f"grc.risk.live.{broken_rule}", lambda state, payload, event_id, at: (state, []))
    code, report = run(tmp_path)
    assert code == 1
    assert statuses(report)["risk update"] == "FAIL"


def test_no_key_text_in_console_or_evidence_and_env_is_restored(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(purple_run, "fake_key", lambda name: f"SECRET-{name}")
    monkeypatch.setenv("RED_API_KEY", "was-here-before")
    monkeypatch.delenv("BLUE_API_KEY", raising=False)
    code, _ = run(tmp_path)
    output = capsys.readouterr()
    written = "".join(p.read_text(encoding="utf-8") for p in tmp_path.iterdir())
    assert code == 0
    assert "SECRET-" not in output.out + output.err + written
    assert os.environ["RED_API_KEY"] == "was-here-before"
    assert "BLUE_API_KEY" not in os.environ


def test_integrated_mode_stops_with_a_message(tmp_path, capsys):
    assert purple_run.main(["--mode", "integrated", "--out", str(tmp_path)]) == 2
    assert "scripts/full_loop.py" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())
