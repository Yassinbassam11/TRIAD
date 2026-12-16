"""Tests for API-04 POST /api/v1/incidents (A-02, SRS M01-05)."""
from __future__ import annotations

import copy
import json

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from grc.store import MemoryStore  # noqa: E402

BLUE_HEADERS = {"X-TRIAD-Key": "test-blue-key"}  # set as BLUE_API_KEY by conftest.py; incidents come from Blue
URL = "/api/v1/incidents"


def example(kind: str, name: str) -> dict:
    path = find_contracts_dir() / "examples" / kind / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def store() -> MemoryStore:
    return MemoryStore()


@pytest.fixture
def client(store) -> TestClient:
    return TestClient(create_app(store=store), headers=BLUE_HEADERS)


@pytest.mark.contract
def test_envelope_is_accepted(client, store):
    response = client.post(URL, json=example("valid", "envelope_incident"))
    assert response.status_code == 202
    assert response.json()["status"] == "accepted"
    assert len(store.accepted) == 1


@pytest.mark.contract
def test_bare_incident_is_wrapped_as_opened(client, store):
    response = client.post(URL, json=example("valid", "incident"))
    assert response.status_code == 202
    assert next(iter(store.accepted.values()))["event_type"] == "incident.opened"


@pytest.mark.unit
def test_same_incident_opened_twice_is_a_duplicate(client, store):
    client.post(URL, json=example("valid", "incident"))
    response = client.post(URL, json=example("valid", "incident"))
    assert response.json()["status"] == "duplicate"
    assert len(store.accepted) == 1


@pytest.mark.unit
def test_update_of_a_known_incident_is_accepted(client, store):
    opened = example("valid", "envelope_incident")
    client.post(URL, json=opened)
    update = copy.deepcopy(opened)
    update["event_id"] = "5b1f6a3e-9c2d-4e8f-a1b7-0c3d5e7f9a21"
    update["event_type"] = "incident.updated"
    update["payload"]["residual_status"] = "contained"
    assert client.post(URL, json=update).json()["status"] == "accepted"
    assert len(store.accepted) == 2


@pytest.mark.contract
@pytest.mark.parametrize("name", ["incident_non_utc_time", "incident_confidence_only_explanation",
                                  "incident_approval_no_approver", "incident_bad_action"])
def test_invalid_incident_examples_are_rejected(client, store, name):
    response = client.post(URL, json=example("invalid", name))
    assert response.status_code == 422
    assert response.json()["detail"]
    assert store.accepted == {} and len(store.dead_letter) == 1


@pytest.mark.unit
def test_finding_sent_to_incidents_is_rejected(client):
    envelope = example("valid", "envelope_finding")
    response = client.post(URL, json=envelope)
    assert response.status_code == 422
    assert "event_type" in response.json()["detail"][0]
