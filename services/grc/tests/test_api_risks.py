"""Tests for GET /internal/v1/risks (A-10): the A-05 scores with the A-08 treatment state, for the CISO console."""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402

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
