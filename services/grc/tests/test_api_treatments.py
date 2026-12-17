"""Tests for the treatment and CISO sign-off endpoints (A-08). A-08 acceptance: accept without sign-off is refused."""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.risk.treatment import MAX_TEXT, MemoryAuditor  # noqa: E402

BASE = "/internal/v1/risks"
RISK = "RSK-DC01-001"
KEY = {"X-TRIAD-Key": "test-grc-key"}
ADMIN = KEY | {"X-TRIAD-User": "a.admin", "X-TRIAD-Role": "admin"}
CISO = KEY | {"X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}
WHY = "Kerberoast path is closed by the gMSA change; the rest is below our appetite this year."


@pytest.fixture(autouse=True)
def grc_key(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")


@pytest.fixture
def audit() -> MemoryAuditor:
    return MemoryAuditor()


@pytest.fixture
def client(audit) -> TestClient:
    return TestClient(create_app(auditor=audit))


def propose_accept(client: TestClient):
    return client.post(f"{BASE}/{RISK}/treatment", headers=ADMIN,
                       json={"treatment": "accept", "plan": "Live with it until the AD upgrade in Q2."})


def treatment_of(client: TestClient) -> dict:
    return next(t for t in client.get(f"{BASE}/treatments", headers=CISO).json() if t["risk_id"] == RISK)


@pytest.mark.unit
def test_every_risk_starts_assessed(client):
    rows = client.get(f"{BASE}/treatments", headers=ADMIN).json()
    assert len(rows) == 8 and {r["state"] for r in rows} == {"assessed"}


@pytest.mark.unit
def test_accept_without_ciso_sign_off_is_refused(client, audit):
    assert propose_accept(client).json()["approval"] == "PENDING_CISO_APPROVAL"
    refused = client.post(f"{BASE}/{RISK}/treatment/signoff", headers=ADMIN, json={"decision": "approve",
                                                                                    "rationale": WHY})
    assert refused.status_code == 403
    assert treatment_of(client)["approval"] == "PENDING_CISO_APPROVAL"  # still locked
    signed = client.post(f"{BASE}/{RISK}/treatment/signoff", headers=CISO, json={"decision": "approve",
                                                                                  "rationale": WHY})
    assert signed.status_code == 200
    assert (signed.json()["state"], signed.json()["signed_by"]) == ("treatment_approved", "c.owner")
    assert [e["action"] for e in audit.entries] == ["risk.treatment_propose", "risk.treatment_approved"]


@pytest.mark.unit
@pytest.mark.parametrize("body,status", [
    ({"decision": "approve", "rationale": "ok"}, 422),          # rationale too short
    ({"decision": "maybe", "rationale": WHY}, 422),
])
def test_bad_sign_off_is_refused(client, body, status):
    propose_accept(client)
    assert client.post(f"{BASE}/{RISK}/treatment/signoff", headers=CISO, json=body).status_code == status


@pytest.mark.unit
def test_wrong_state_and_unknown_risk(client):
    assert client.post(f"{BASE}/{RISK}/treatment/signoff", headers=CISO,
                       json={"decision": "approve", "rationale": WHY}).status_code == 409
    propose_accept(client)
    assert propose_accept(client).status_code == 409
    assert client.post(f"{BASE}/RSK-NOPE-001/treatment", headers=ADMIN,
                       json={"treatment": "avoid", "plan": "Switch it off."}).status_code == 404


@pytest.mark.unit
@pytest.mark.parametrize("headers,status", [
    ({}, 401),
    ({"X-TRIAD-Key": "test-red-key", "X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}, 403),
    ({"X-TRIAD-Key": "test-blue-key", "X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}, 403),
    (KEY, 401),                                                          # key but no user
    (KEY | {"X-TRIAD-User": "c.owner", "X-TRIAD-Role": "boss"}, 401),    # unknown role
    (KEY | {"X-TRIAD-User": "C Owner!", "X-TRIAD-Role": "ciso"}, 401),   # bad user name
])
def test_only_the_console_with_a_known_user_may_call(client, headers, status):
    assert client.get(f"{BASE}/treatments", headers=headers).status_code == status


@pytest.mark.unit
def test_no_grc_key_configured_disables_the_endpoints(client, monkeypatch):
    monkeypatch.delenv("GRC_API_KEY")
    assert client.get(f"{BASE}/treatments", headers=CISO).status_code == 500


@pytest.mark.unit
def test_very_long_plan_and_rationale_are_refused_and_not_audited(client, audit):
    """Yassin's review of #86: 2 MB was accepted. Nothing is audited for a refused request."""
    long = {"treatment": "accept", "plan": "x" * (MAX_TEXT + 1)}
    assert client.post(f"{BASE}/{RISK}/treatment", headers=ADMIN, json=long).status_code == 422
    assert audit.entries == []
    assert propose_accept(client).status_code == 201
    sign = client.post(f"{BASE}/{RISK}/treatment/signoff", headers=CISO,
                       json={"decision": "approve", "rationale": "y" * (MAX_TEXT + 1)})
    assert sign.status_code == 422 and len(audit.entries) == 1
    assert treatment_of(client)["approval"] == "PENDING_CISO_APPROVAL"


@pytest.mark.unit
def test_text_of_exactly_the_limit_is_accepted(client):
    body = {"treatment": "mitigate", "plan": "x" * MAX_TEXT}
    assert client.post(f"{BASE}/{RISK}/treatment", headers=ADMIN, json=body).status_code == 201
    ok = client.post(f"{BASE}/{RISK}/treatment/signoff", headers=CISO,
                     json={"decision": "approve", "rationale": "y" * MAX_TEXT})
    assert ok.status_code == 200
