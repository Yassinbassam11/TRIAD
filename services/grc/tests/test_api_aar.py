"""Tests for GET /internal/v1/incidents/{incident_id}/aar (A-08, SRS M12-04): Blue posts, the console reads."""
from __future__ import annotations

import copy
import json

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from grc.store import MemoryStore  # noqa: E402

RED_KEY, BLUE_KEY, GRC_KEY = "test-red-key", "test-blue-key", "test-grc-key"  # Red/Blue set by conftest.py
CONSOLE = {"X-TRIAD-Key": GRC_KEY}
EXAMPLE = find_contracts_dir() / "examples" / "valid" / "envelope_incident.json"
OPENED = json.loads(EXAMPLE.read_text(encoding="utf-8"))
INCIDENT_ID = OPENED["payload"]["incident_id"]
AAR_URL = f"/internal/v1/incidents/{INCIDENT_ID}/aar"


@pytest.fixture
def client(monkeypatch) -> TestClient:
    monkeypatch.setenv("GRC_API_KEY", GRC_KEY)
    return TestClient(create_app(store=MemoryStore()))


def post(client: TestClient, envelope: dict) -> None:
    response = client.post("/api/v1/incidents", json=envelope, headers={"X-TRIAD-Key": BLUE_KEY})
    assert response.json()["status"] == "accepted", response.json()


def update(event_id: str, event_time: str, **payload_changes) -> dict:
    envelope = copy.deepcopy(OPENED)
    envelope.update(event_id=event_id, event_time=event_time, event_type="incident.updated")
    envelope["payload"].update(payload_changes)
    return envelope


def verdicts(body: dict) -> dict[str, str]:
    return {f"{c['metric']}/{c['basis']}": c["verdict"] for c in body["checks"]}


@pytest.mark.unit
def test_console_reads_the_aar_of_a_posted_incident(client):
    finding = json.loads((EXAMPLE.parent / "envelope_finding.json").read_text(encoding="utf-8"))
    assert client.post("/api/v1/findings", json=finding, headers={"X-TRIAD-Key": RED_KEY}).status_code == 202
    post(client, OPENED)  # the store now holds a finding too: the AAR must read incident events only
    body = client.get(AAR_URL, headers=CONSOLE).json()
    assert (body["incident_id"], body["status"], body["tier"]) == (INCIDENT_ID, "draft", 2)
    assert verdicts(body) == {"MTTD/grc_target": "met", "MTTC/grc_target": "met", "MTTR/rto": "not_yet",
                              "MTTR/sla": "not_yet"}


@pytest.mark.unit
def test_newest_update_by_event_time_wins_over_a_late_retry(client):
    post(client, OPENED)
    recovered = update("5b1f6a3e-9c2d-4e8f-a1b7-0c3d5e7f9a21", "2026-12-15T13:05:00.000Z",
                       mttr_sec=180 * 60.0, status="recovered", recovered_at="2026-12-15T13:02:03.120Z")
    post(client, recovered)
    old_retry = update("7c2e8b4a-1d3f-4a6b-9e5c-2f4a6b8c0d13", "2026-12-15T10:05:00.000Z")  # older, arrives last
    post(client, old_retry)
    body = client.get(AAR_URL, headers=CONSOLE).json()
    assert verdicts(body)["MTTR/rto"] == "met"      # 180 min <= RTO 240
    assert verdicts(body)["MTTR/sla"] == "missed"   # 180 min > SLA-HOSTING 120
    assert body["timeline"][-1][0] == "recovered"


@pytest.mark.unit
def test_unknown_incident_is_404(client):
    assert client.get("/internal/v1/incidents/INC-NOPE/aar", headers=CONSOLE).status_code == 404


@pytest.mark.unit
def test_incident_on_an_asset_outside_the_register_is_422(client):
    post(client, update("9d4f0c6b-3e5a-4b7c-8f1d-4a6c8e0b2d35", "2026-12-15T10:06:00.000Z", target_asset="AST-GHOST"))
    response = client.get(AAR_URL, headers=CONSOLE)
    assert response.status_code == 422
    assert "AST-GHOST is not in the asset register" in response.json()["detail"]


@pytest.mark.unit
@pytest.mark.parametrize("key,code", [(RED_KEY, 403), (BLUE_KEY, 403), ("wrong", 401), (None, 401)])
def test_only_the_console_key_may_read(client, key, code):
    post(client, OPENED)
    headers = {"X-TRIAD-Key": key} if key else {}
    assert client.get(AAR_URL, headers=headers).status_code == code


@pytest.mark.unit
def test_no_console_key_configured_is_500(client, monkeypatch):
    monkeypatch.delenv("GRC_API_KEY")
    assert client.get(AAR_URL, headers=CONSOLE).status_code == 500


@pytest.mark.unit
def test_open_incident_is_409_not_ready(client):
    post(client, update("2a6c8e0b-4d1f-4e3a-9b5c-6d8f0a2c4e57", "2026-12-15T10:07:00.000Z",
                        status="triaged", residual_status="open", containment_action="none"))
    response = client.get(AAR_URL, headers=CONSOLE)
    assert response.status_code == 409 and "still open" in response.json()["detail"]


@pytest.mark.unit
def test_console_gets_a_note_and_no_repair_time_for_an_approved_block(client):
    blocked = update("7d3c1b52-0a4e-4f6d-9c1a-5b8e2f4a6d10", "2026-12-15T13:30:00.000Z", residual_status="contained",
                     status="contained", containment_action="block_ip",
                     mttr_sec=1800, gate={"decision": "approval", "reason": "tier 2 asset: a person approves"})
    post(client, blocked)
    body = client.get(AAR_URL, headers=CONSOLE).json()
    assert {v for k, v in verdicts(body).items() if k.startswith("MTTR")} == {"not_yet"}
    assert all(c["value_minutes"] is None for c in body["checks"] if c["metric"] == "MTTR")
    assert len(body["notes"]) == 1 and "IP block" in body["notes"][0]


@pytest.mark.unit
def test_a_normal_incident_has_no_notes(client):
    post(client, OPENED)
    assert client.get(AAR_URL, headers=CONSOLE).json()["notes"] == []
