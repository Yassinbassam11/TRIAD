"""Tests for API-03 POST /api/v1/findings (A-02, SRS M01-04)."""
from __future__ import annotations

import copy
import json

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from grc.store import MemoryStore  # noqa: E402

RED_HEADERS = {"X-TRIAD-Key": "test-red-key"}  # set as RED_API_KEY by conftest.py
URL = "/api/v1/findings"


def example(name: str) -> dict:
    path = find_contracts_dir() / "examples" / "valid" / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def store() -> MemoryStore:
    return MemoryStore()


@pytest.fixture
def client(store) -> TestClient:
    return TestClient(create_app(store=store), headers=RED_HEADERS)


@pytest.mark.contract
def test_envelope_is_accepted(client, store):
    response = client.post(URL, json=example("envelope_finding"))
    assert response.status_code == 202
    assert response.json()["status"] == "accepted"
    assert len(store.accepted) == 1


@pytest.mark.contract
@pytest.mark.parametrize("name", ["finding_single", "finding_chain"])
def test_bare_finding_is_wrapped_and_accepted(client, store, name):
    response = client.post(URL, json=example(name))
    assert response.status_code == 202
    envelope = next(iter(store.accepted.values()))
    assert (envelope["source_system"], envelope["provenance"]) == ("external", "deterministic")
    assert envelope["event_type"] == "finding.verified"


@pytest.mark.unit
def test_same_event_twice_is_a_duplicate(client, store):
    body = example("envelope_finding")
    client.post(URL, json=body)
    response = client.post(URL, json=body)
    assert (response.status_code, response.json()["status"]) == (202, "duplicate")
    assert len(store.accepted) == 1  # stored once only


@pytest.mark.unit
@pytest.mark.parametrize("status", ["unverified", "rejected", "inconclusive"])
def test_unverified_finding_is_rejected_and_dead_lettered(client, store, status):
    body = copy.deepcopy(example("finding_single"))
    body["exploit_status"] = status
    response = client.post(URL, json=body)
    assert response.status_code == 422
    assert "only 'verified'" in response.json()["errors"][0]
    assert store.accepted == {} and len(store.dead_letter) == 1


@pytest.mark.unit
def test_schema_error_is_rejected(client, store):
    body = copy.deepcopy(example("finding_single"))
    del body["cwe_id"]
    response = client.post(URL, json=body)
    assert response.status_code == 422
    assert any("cwe_id" in e for e in response.json()["errors"])
    assert len(store.dead_letter) == 1


@pytest.mark.unit
def test_wrong_event_type_is_rejected(client):
    body = copy.deepcopy(example("envelope_finding"))
    body["event_type"] = "incident.opened"
    assert client.post(URL, json=body).status_code == 422


@pytest.mark.unit
def test_broken_json_is_rejected(client, store):
    response = client.post(URL, content=b"{not json", headers={"Content-Type": "application/json"})
    assert response.status_code == 422
    assert "not valid JSON" in response.json()["errors"][0]
    assert store.dead_letter[0]["body"] == "{not json"
