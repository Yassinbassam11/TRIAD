"""GET /internal/v1/incidents/{id}/breach (A-08, M12-03): clock, draft notice and CSIRT steps for the CISO console."""
from __future__ import annotations

import copy
import json

import pytest

pytest.importorskip("fastapi")
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.api.breach import breach_router  # noqa: E402
from grc.assets import load_register  # noqa: E402
from grc.breach import load_rules  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from grc.csirt import load_matrix  # noqa: E402
from grc.store import MemoryStore  # noqa: E402

pytestmark = pytest.mark.unit
EXAMPLE = find_contracts_dir() / "examples" / "valid" / "envelope_incident.json"
OPENED = json.loads(EXAMPLE.read_text(encoding="utf-8"))
INCIDENT_ID = OPENED["payload"]["incident_id"]
URL = f"/internal/v1/incidents/{INCIDENT_ID}/breach"
BLUE = {"X-TRIAD-Key": "test-blue-key"}                  # set by conftest.py
RED = {"X-TRIAD-Key": "test-red-key"}
CISO = {"X-TRIAD-Key": "test-grc-key", "X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}
NOW = ["2026-12-16T10:02:50.320Z"]                       # one day after detection; tests move it


def build(store: MemoryStore) -> TestClient:
    app = FastAPI()                                      # the router alone, with a clock the test controls
    app.include_router(breach_router(store, load_register(), load_rules(), load_matrix(), now=lambda: NOW[0]))
    return TestClient(app)


@pytest.fixture
def stored(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")
    NOW[0] = "2026-12-16T10:02:50.320Z"
    store = MemoryStore()
    assert TestClient(create_app(store=store)).post("/api/v1/incidents", json=OPENED, headers=BLUE).status_code == 202
    return store


def test_clock_notice_and_steps_for_a_posted_incident(stored):
    body = build(stored).get(URL, headers=CISO).json()
    gdpr, pdpl = body["clocks"]
    assert (gdpr["regulation"], gdpr["state"], gdpr["remaining_sec"]) == ("GDPR", "running", 48 * 3600)
    assert (pdpl["regulation"], pdpl["state"], pdpl["remaining_sec"]) == ("EG-PDPL", "running", 48 * 3600)
    assert "three working days" in pdpl["follow_up"] and gdpr["follow_up"] is None
    assert [(n["regulation"], n["status"], len(n["sections"])) for n in body["notices"]] == [
        ("GDPR", "draft", 4), ("EG-PDPL", "draft", 6)]
    assert [s["role_id"] for s in body["escalation"]["steps"]][:2] == ["DUTY_OFFICER", "CSIRT_LEAD"]
    assert body["incident_id"] == INCIDENT_ID and body["now"] == NOW[0] and "DPO decides" in body["needs_human"]


def test_the_countdown_is_live_between_two_reads(stored):
    client = build(stored)
    first = client.get(URL, headers=CISO).json()["clocks"][0]["remaining_sec"]
    NOW[0] = "2026-12-16T11:02:50.320Z"
    assert first - client.get(URL, headers=CISO).json()["clocks"][0]["remaining_sec"] == 3600


def test_a_later_version_of_the_incident_is_the_one_used(stored):
    update = copy.deepcopy(OPENED)
    update.update(event_id="9f3c2a10-0000-4000-8000-000000000001", event_time="2026-12-15T10:30:00.000Z",
                  event_type="incident.updated")
    update["payload"]["status"] = "false_positive"
    assert TestClient(create_app(store=stored)).post("/api/v1/incidents", json=update, headers=BLUE).status_code == 202
    body = build(stored).get(URL, headers=CISO).json()
    assert body["clocks"] == [] and body["notices"] == [] and len(body["escalation"]["steps"]) == 1


def test_overdue_after_72_hours(stored):
    NOW[0] = "2026-12-18T10:03:50.320Z"
    assert build(stored).get(URL, headers=CISO).json()["clocks"][0]["state"] == "overdue"


def test_unknown_incident_is_404(stored):
    assert build(stored).get("/internal/v1/incidents/INC-NOPE/breach", headers=CISO).status_code == 404


def test_incident_on_an_asset_outside_the_register_is_422(stored):
    update = copy.deepcopy(OPENED)
    update.update(event_id="9f3c2a10-0000-4000-8000-000000000002", event_time="2026-12-15T10:31:00.000Z",
                  event_type="incident.updated")
    update["payload"]["target_asset"] = "AST-NOT-IN-REGISTER"
    assert TestClient(create_app(store=stored)).post("/api/v1/incidents", json=update, headers=BLUE).status_code == 202
    response = build(stored).get(URL, headers=CISO)                  # intake keeps it (same as for the AAR)
    assert response.status_code == 422 and "AST-NOT-IN-REGISTER" in response.json()["detail"]


def test_incident_without_detected_at_is_422_not_a_500(stored):
    update = copy.deepcopy(OPENED)
    update.update(event_id="9f3c2a10-0000-4000-8000-000000000003", event_time="2026-12-15T10:32:00.000Z",
                  event_type="incident.updated")
    del update["payload"]["detected_at"]
    posted = TestClient(create_app(store=stored)).post("/api/v1/incidents", json=update, headers=BLUE)
    assert posted.status_code == 202, posted.text                    # detected_at is optional in the contract
    assert build(stored).get(URL, headers=CISO).status_code == 422


@pytest.mark.parametrize("headers,status", [
    ({}, 401), ({"X-TRIAD-Key": "wrong"}, 401), (BLUE, 403), (RED, 403),
    ({"X-TRIAD-Key": "test-grc-key"}, 401),             # console key without the user and role headers
])
def test_only_the_console_with_a_signed_in_user_may_read(stored, headers, status):
    assert build(stored).get(URL, headers=headers).status_code == status


def test_the_real_app_serves_the_route(stored):
    client = TestClient(create_app(store=stored))
    assert client.get(URL, headers=CISO).status_code == 200
