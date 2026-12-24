"""scripts/demo_events.py: fresh, valid, recent-dated Red and Blue events for the live demo (A-11)."""
from __future__ import annotations

import importlib.util
import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("demo_events", ROOT / "scripts" / "demo_events.py")
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)
from validate_contracts import errors_for, load_registry  # noqa: E402  (scripts/ is on sys.path after the import above)

NOW = datetime(2027, 3, 1, 12, 0, 0, tzinfo=UTC)


def events(now=NOW, status="contained"):
    return demo.make_events(now, status)


def test_both_events_pass_the_contract_schemas():
    registry, schemas = load_registry()
    for event in events():
        assert errors_for(event, "envelope.schema.json", registry, schemas) == []


def test_the_incident_was_detected_a_few_minutes_ago_and_the_durations_are_kept():
    _, incident = events()
    p = incident["payload"]
    assert demo.parse(incident["event_time"]) == NOW - timedelta(minutes=5)
    assert timedelta(0) < NOW - demo.parse(p["detected_at"]) < timedelta(minutes=10)
    assert (demo.parse(p["detected_at"]) - demo.parse(p["first_attack_event_at"])).total_seconds() == p["mttd_sec"]
    assert (demo.parse(p["contained_at"]) - demo.parse(p["detected_at"])).total_seconds() == p["mttc_sec"]


def test_the_finding_comes_before_the_incident_and_the_proof_is_dated_too():
    finding, incident = events()
    f = finding["payload"]
    assert demo.parse(finding["event_time"]) < demo.parse(incident["event_time"])
    detected = demo.parse(incident["payload"]["detected_at"])
    assert demo.parse(f["discovered_at"]) < demo.parse(f["verified_at"]) < detected
    assert demo.parse(incident["payload"]["approval"]["approved_at"]) < demo.parse(incident["payload"]["contained_at"])


def test_ids_use_the_new_date_everywhere_and_agree_with_each_other():
    finding, incident = events()
    text = json.dumps([finding, incident])
    assert "20261215" not in text and "2026-12-15" not in text
    run = incident["payload"]["exercise_run_id"]
    assert run == finding["exercise_run_id"] == incident["exercise_run_id"] == finding["payload"]["exercise_run_id"]
    assert run.startswith("EXR-2027") and run.endswith("-001")
    assert finding["payload"]["finding_id"] == f"FND-{run}-001"
    assert incident["payload"]["incident_id"] == f"INC-{run}-01"
    assert incident["payload"]["related_finding_ids"] == [finding["payload"]["finding_id"]]
    assert incident["correlation"] == {"incident_id": incident["payload"]["incident_id"],
                                       "finding_id": finding["payload"]["finding_id"]}


def test_the_run_id_date_follows_the_shifted_time_across_midnight():
    finding, incident = events(datetime(2027, 3, 1, 0, 2, 0, tzinfo=UTC))
    assert demo.parse(finding["event_time"]).date().isoformat() == "2027-02-28"
    assert incident["payload"]["exercise_run_id"] == "EXR-20270228-001"          # one label, not two dates mixed


def test_every_call_makes_new_event_ids_and_never_reuses_the_example_ones():
    first, second = events(), events()
    ids = {e["event_id"] for e in (*first, *second)}
    assert len(ids) == 4
    assert not ids & {"6f1c2a1e-8a43-4c1d-9a6b-2f0d8e7b9c11", "0b8e5d1f-2c7a-4e9b-8f13-6d2a9c4e7b55"}


@pytest.mark.parametrize("status", demo.RESIDUAL)
def test_residual_status_is_set_and_stays_valid(status):
    registry, schemas = load_registry()
    _, incident = events(status=status)
    assert incident["payload"]["residual_status"] == status
    assert errors_for(incident, "envelope.schema.json", registry, schemas) == []


def test_an_unknown_status_is_refused():
    with pytest.raises(ValueError, match="residual_status must be one of"):
        events(status="fixed")


def test_an_event_that_breaks_the_contract_is_never_returned(monkeypatch):
    monkeypatch.setattr(demo, "errors_for", lambda *args: ["payload: something is wrong"])
    with pytest.raises(ValueError, match="breaks the contract: payload: something is wrong"):
        events()


def test_residual_choices_come_from_the_contract_and_include_the_demo_ones():
    assert {"open", "contained", "monitoring", "remediated", "failed_containment"} <= set(demo.RESIDUAL)


def test_the_examples_on_disk_are_not_changed():
    before = (demo.EXAMPLES / "envelope_incident.json").read_text(encoding="utf-8")
    events()
    assert (demo.EXAMPLES / "envelope_incident.json").read_text(encoding="utf-8") == before
    assert "2026-12-15" in before


def test_grc_raises_the_risk_then_lowers_it_for_the_fresh_events(monkeypatch):
    """The demo story: Red's verified finding 4 -> 5, Blue's contained incident puts residual back to 4."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from grc.api.app import create_app

    for name in ("GRC_API_KEY", "RED_API_KEY", "BLUE_API_KEY"):
        monkeypatch.setenv(name, f"demo-{name.lower()}")
    client = TestClient(create_app())
    finding, incident = events(datetime.now(UTC))
    assert client.post("/api/v1/findings", json=finding, headers={"X-TRIAD-Key": "demo-red_api_key"}).status_code == 202
    assert client.post("/api/v1/incidents", json=incident,
                       headers={"X-TRIAD-Key": "demo-blue_api_key"}).status_code == 202
    console = {"X-TRIAD-Key": "demo-grc_api_key", "X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}
    history = client.get("/internal/v1/risks/history", headers=console).json()
    steps = sorted((h["at"], h["field"], h["before"], h["after"]) for h in history)
    assert [s[1:] for s in steps] == [("inherent", 4, 5), ("residual", 4, 5), ("residual", 5, 4)]
    assert any("contained" in h["reason"] for h in history if h["after"] == 4)


# --- the command line and the lab-only sender -------------------------------------------------------------------

def test_out_writes_two_valid_json_files(tmp_path, capsys):
    assert demo.main(["--out", str(tmp_path / "x")]) == 0
    finding = json.loads((tmp_path / "x" / "finding.json").read_text(encoding="utf-8"))
    incident = json.loads((tmp_path / "x" / "incident.json").read_text(encoding="utf-8"))
    assert (finding["event_type"], incident["event_type"]) == ("finding.verified", "incident.updated")
    assert "residual_status contained" in capsys.readouterr().out


def test_giving_no_output_and_no_target_is_an_error():
    with pytest.raises(SystemExit) as stop:
        demo.main([])
    assert stop.value.code == 2


@pytest.mark.parametrize("url", ["http://example.com", "http://127.0.0.1.evil.example", "ftp://localhost",
                                 "file:///etc/passwd", "http://10.10.10.5:8003", "http://169.254.169.254"])
def test_send_refuses_any_host_that_is_not_the_lab(url, monkeypatch):
    monkeypatch.setenv("RED_API_KEY", "k")
    monkeypatch.setenv("BLUE_API_KEY", "k")
    with pytest.raises(SystemExit, match="refusing"):
        demo.main(["--send", url])


def test_send_needs_both_keys(monkeypatch):
    monkeypatch.setenv("RED_API_KEY", "red")
    monkeypatch.delenv("BLUE_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="RED_API_KEY and BLUE_API_KEY"):
        demo.main(["--send", "http://127.0.0.1:9"])


class Recorder(BaseHTTPRequestHandler):
    seen: list = []
    status = 202

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"]))
        Recorder.seen.append((self.path, self.headers["X-TRIAD-Key"], json.loads(body)))
        self.send_response(Recorder.status)
        self.end_headers()
        self.wfile.write(b'{"status": "accepted"}' if Recorder.status == 202 else b'{"detail": "no"}')

    def log_message(self, *args):
        pass


@pytest.fixture
def lab_server(monkeypatch):
    Recorder.seen, Recorder.status = [], 202
    server = HTTPServer(("127.0.0.1", 0), Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("RED_API_KEY", "red-key")
    monkeypatch.setenv("BLUE_API_KEY", "blue-key")
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_send_posts_the_finding_with_the_red_key_then_the_incident_with_the_blue_key(lab_server, capsys):
    assert demo.main(["--send", lab_server, "--status", "monitoring"]) == 0
    assert [(path, key) for path, key, _ in Recorder.seen] == [("/api/v1/findings", "red-key"),
                                                               ("/api/v1/incidents", "blue-key")]
    assert Recorder.seen[0][2]["event_type"] == "finding.verified"
    assert Recorder.seen[1][2]["payload"]["residual_status"] == "monitoring"
    assert "accepted" in capsys.readouterr().out


def test_send_stops_with_the_reason_when_grc_refuses(lab_server):
    Recorder.status = 403
    with pytest.raises(SystemExit, match="GRC answered 403"):
        demo.main(["--send", lab_server])
    assert len(Recorder.seen) == 1                       # the incident was not sent after the finding failed
