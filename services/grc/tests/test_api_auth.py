"""Tests for the X-TRIAD-Key check on the write endpoints (A-02.6, CONTRACTS.md section 2)."""
from __future__ import annotations

import json

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from grc.store import MemoryStore  # noqa: E402

FINDINGS = "/api/v1/findings"
INCIDENTS = "/api/v1/incidents"


def example(name: str) -> dict:
    path = find_contracts_dir() / "examples" / "valid" / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def store() -> MemoryStore:
    return MemoryStore()


@pytest.fixture
def client(store) -> TestClient:
    return TestClient(create_app(store=store))  # no key by default


@pytest.mark.unit
@pytest.mark.parametrize("url,name", [(FINDINGS, "finding_single"), (INCIDENTS, "incident")])
def test_no_key_is_refused_and_nothing_is_stored(client, store, url, name):
    response = client.post(url, json=example(name))
    assert response.status_code == 401
    assert response.json()["detail"] == "missing or wrong X-TRIAD-Key"
    assert store.accepted == {} and store.dead_letter == []  # refused before reading the body


@pytest.mark.unit
def test_wrong_key_is_refused(client):
    response = client.post(FINDINGS, json=example("finding_single"), headers={"X-TRIAD-Key": "guess"})
    assert response.status_code == 401


@pytest.mark.unit
@pytest.mark.parametrize("key", ["test-red-key", "test-blue-key"])
def test_red_and_blue_keys_are_both_accepted(client, key):
    response = client.post(INCIDENTS, json=example("incident"), headers={"X-TRIAD-Key": key})
    assert response.status_code == 202


@pytest.mark.unit
def test_log_names_the_caller(client, caplog):
    caplog.set_level("INFO", logger="grc.api")
    client.post(INCIDENTS, json=example("incident"), headers={"X-TRIAD-Key": "test-blue-key"})
    assert "caller=blue POST /api/v1/incidents" in caplog.text


@pytest.mark.unit
def test_no_keys_configured_means_503_not_open(client, monkeypatch):
    monkeypatch.delenv("RED_API_KEY")
    monkeypatch.delenv("BLUE_API_KEY")
    response = client.post(FINDINGS, json=example("finding_single"), headers={"X-TRIAD-Key": ""})
    assert response.status_code == 503


@pytest.mark.unit
def test_asset_profile_stays_open_without_a_key(client):
    # Blue's enrichment (blue/normalize/enrich.py) and the console read profiles without a key today.
    assert client.get("/api/v1/assets/profile").status_code == 200
