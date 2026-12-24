"""Tests for GET /internal/v1/risks (A-10): the A-05 scores with the A-08 treatment state, for the CISO console."""
from __future__ import annotations

import copy
import json
import uuid

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402

pytestmark = pytest.mark.unit
URL = "/internal/v1/risks"
KEY = {"X-TRIAD-Key": "test-grc-key"}
ADMIN = KEY | {"X-TRIAD-User": "a.admin", "X-TRIAD-Role": "admin"}
CISO = KEY | {"X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}


@pytest.fixture
def client(monkeypatch) -> TestClient:
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")
    return TestClient(create_app())


def by_id(body: dict) -> dict:
    return {r["risk_id"]: r for r in body["risks"]}


def test_only_the_console_may_read(client):
    assert client.get(URL).status_code == 401
    assert client.get(URL, headers={"X-TRIAD-Key": "test-red-key"}).status_code == 403
    assert client.get(URL, headers=KEY).status_code == 401                  # key but no user / role
    assert client.get(URL, headers=CISO).status_code == 200


def test_default_method_scores_every_scenario(client):
    body = client.get(URL, headers=CISO).json()
    assert body["method"] == "iso27005_nist80030" and body["scale"].startswith("0-25")
    shop = by_id(body)["RSK-SHOP-WEB-001"]
    # likelihood 4 x worst impact 5 = 20 (risks.yaml), Extreme on the Lecture 3 matrix
    assert (shop["score"], shop["level"], shop["state"], shop["treatment"]) == (20, "Extreme", "assessed", None)
    assert shop["steps"]                                                    # the working is shown, not just a number
    assert len(body["risks"]) == 8


def test_the_method_can_be_switched_and_is_checked(client):
    body = client.get(URL, params={"method": "octave_allegro"}, headers=CISO).json()
    assert body["scale"].startswith("0-45") and by_id(body)["RSK-SHOP-WEB-001"]["score"] == 33
    response = client.get(URL, params={"method": "cramm"}, headers=CISO)
    assert response.status_code == 422 and "octave_allegro" in response.json()["detail"]


def test_treatment_state_is_current(client):
    client.post(f"{URL}/RSK-SHOP-WEB-001/treatment", headers=ADMIN,
                json={"treatment": "mitigate", "plan": "Parameterise the product search query"})
    shop = by_id(client.get(URL, headers=CISO).json())["RSK-SHOP-WEB-001"]
    assert (shop["state"], shop["treatment"], shop["approval"]) == ("treatment_proposed", "mitigate",
                                                                    "PENDING_CISO_APPROVAL")


# ---- A-06: the register shows the change after a Red finding and after Blue containment (A-06 acceptance)
def test_register_shows_red_raise_and_blue_drop_with_history(client):
    examples = find_contracts_dir() / "examples" / "valid"
    finding = json.loads((examples / "envelope_finding.json").read_text(encoding="utf-8"))   # AST-MOBILE-API
    incident = json.loads((examples / "envelope_incident.json").read_text(encoding="utf-8"))
    rid = "RSK-MOBILE-API-001"

    before = by_id(client.get(URL, headers=CISO).json())[rid]
    assert before["inherent_score"] == before["residual_score"] == before["score"]         # nothing happened yet

    client.post("/api/v1/findings", json=finding, headers={"X-TRIAD-Key": "test-red-key"})
    raised = by_id(client.get(URL, headers=CISO).json())[rid]
    assert raised["likelihood"] == {"estimate": before["likelihood"]["estimate"], "inherent": 5, "residual": 5}
    assert raised["inherent_score"] > before["score"] and raised["residual_score"] == raised["inherent_score"]

    contained = copy.deepcopy(incident)
    contained["event_id"] = str(uuid.uuid4())
    contained["payload"]["residual_status"] = "contained"
    client.post("/api/v1/incidents", json=contained, headers={"X-TRIAD-Key": "test-blue-key"})
    after = by_id(client.get(URL, headers=CISO).json())[rid]
    assert after["inherent_score"] == raised["inherent_score"] and after["residual_score"] == before["score"]

    history = client.get(f"{URL}/history", params={"risk_id": rid}, headers=CISO).json()
    assert [(h["field"], h["source"], h["event_id"]) for h in history] == [          # newest first
        ("residual", "incident", contained["event_id"]), ("residual", "finding", finding["event_id"]),
        ("inherent", "finding", finding["event_id"])]
    other = copy.deepcopy(finding)                                  # a second finding, on another asset
    other["event_id"] = str(uuid.uuid4())
    other["payload"].update(finding_id="FND-EXR-20261215-001-099", target_asset="AST-SHOP-WEB")
    client.post("/api/v1/findings", json=other, headers={"X-TRIAD-Key": "test-red-key"})
    assert len(client.get(f"{URL}/history", params={"risk_id": rid}, headers=CISO).json()) == 3   # filter works
    assert len(client.get(f"{URL}/history", headers=CISO).json()) == 5
    assert client.get(f"{URL}/history", params={"risk_id": "RSK-NOPE"}, headers=CISO).status_code == 404
    assert client.get(f"{URL}/history", headers=KEY).status_code == 401                    # console user needed


def test_ebios_rm_can_be_chosen(client):
    body = client.get(URL, params={"method": "ebios_rm"}, headers=CISO).json()
    assert body["scale"].startswith("0-16") and "ANSSI" in body["source"]
    shop = by_id(body)["RSK-SHOP-WEB-001"]
    assert (shop["score"], shop["level"]) == (12, "High")                   # V3 x G4, worked by hand in test_risk_ebios


def test_the_adapted_methods_can_be_chosen(client):
    cramm = client.get(URL, params={"method": "cramm_adapted"}, headers=CISO).json()
    mehari = client.get(URL, params={"method": "mehari_adapted"}, headers=CISO).json()
    assert "adapted" in cramm["scale"] and "adapted" in mehari["scale"]
    assert (by_id(cramm)["RSK-SHOP-WEB-001"]["score"], by_id(mehari)["RSK-SHOP-WEB-001"]["score"]) == (40, 4)
