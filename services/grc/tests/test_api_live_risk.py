"""A-06 through the real intake: Red's POST /api/v1/findings and Blue's POST /api/v1/incidents move live risk."""
from __future__ import annotations

import copy
import json
import uuid

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from grc.store import MemoryStore  # noqa: E402

pytestmark = pytest.mark.unit
RED, BLUE = {"X-TRIAD-Key": "test-red-key"}, {"X-TRIAD-Key": "test-blue-key"}   # set by conftest.py
EXAMPLES = find_contracts_dir() / "examples" / "valid"
FINDING = json.loads((EXAMPLES / "envelope_finding.json").read_text(encoding="utf-8"))
INCIDENT = json.loads((EXAMPLES / "envelope_incident.json").read_text(encoding="utf-8"))
RISK = "RSK-MOBILE-API-001"   # the examples target AST-MOBILE-API


def blue(status: str) -> dict:
    envelope = copy.deepcopy(INCIDENT)
    envelope["event_id"] = str(uuid.uuid4())
    envelope["payload"]["residual_status"] = status
    return envelope


def live(app):
    return app.state.live.state[RISK]


def test_red_finding_then_blue_containment():
    app = create_app(store=MemoryStore())
    client = TestClient(app)
    estimate = live(app).estimate
    assert client.post("/api/v1/findings", json=FINDING, headers=RED).json()["status"] == "accepted"
    assert (live(app).inherent, live(app).residual) == (5, 5)
    assert client.post("/api/v1/incidents", json=blue("contained"), headers=BLUE).json()["status"] == "accepted"
    assert (live(app).inherent, live(app).residual) == (5, estimate)
    history = app.state.live.history
    assert [(c.field, c.before, c.after, c.source) for c in history] == [
        ("inherent", estimate, 5, "finding"), ("residual", estimate, 5, "finding"),
        ("residual", 5, estimate, "incident")]
    assert history[0].event_id == FINDING["event_id"] and history[0].at == FINDING["event_time"]


def test_a_duplicate_event_does_not_change_risk_twice():
    app = create_app(store=MemoryStore())
    client = TestClient(app)
    client.post("/api/v1/findings", json=FINDING, headers=RED)
    client.post("/api/v1/incidents", json=blue("remediated"), headers=BLUE)
    before = list(app.state.live.history)
    assert client.post("/api/v1/findings", json=FINDING, headers=RED).json()["status"] == "duplicate"
    assert app.state.live.history == before and live(app).residual == 1     # the resent finding did not raise it


def test_open_and_failed_containment_leave_residual_unchanged():
    app = create_app(store=MemoryStore())
    client = TestClient(app)
    client.post("/api/v1/findings", json=FINDING, headers=RED)
    for status in ("open", "failed_containment", "monitoring"):
        client.post("/api/v1/incidents", json=blue(status), headers=BLUE)
    assert live(app).residual == 5 and len(app.state.live.history) == 2


def test_a_restart_replays_the_stored_events():
    store = MemoryStore()
    first = create_app(store=store)
    client = TestClient(first)
    client.post("/api/v1/findings", json=FINDING, headers=RED)
    client.post("/api/v1/incidents", json=blue("contained"), headers=BLUE)
    restarted = create_app(store=store)
    with TestClient(restarted):                          # runs the start-up step, which replays the events
        assert restarted.state.live.state == first.state.live.state
        assert restarted.state.live.history == first.state.live.history
