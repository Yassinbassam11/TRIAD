"""A-12 step 3 endpoints: propose a control test, CISO decision, and the proof status once it is approved."""
from __future__ import annotations

import json

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from grc.risk.treatment import MemoryAuditor  # noqa: E402

pytestmark = pytest.mark.unit
EXAMPLES = find_contracts_dir() / "examples" / "valid"
FINDING = json.loads((EXAMPLES / "envelope_finding.json").read_text(encoding="utf-8"))    # BOLA verified, CWE-639
INCIDENT = json.loads((EXAMPLES / "envelope_incident.json").read_text(encoding="utf-8"))  # Blue replay: PoC blocked
BASE = "/internal/v1/proof"
RID = "PTP-CTL-ACC-03-AST-MOBILE-API"
KEY = {"X-TRIAD-Key": "test-grc-key"}
RED, BLUE = {"X-TRIAD-Key": "test-red-key"}, {"X-TRIAD-Key": "test-blue-key"}          # set by conftest.py
OPERATOR = KEY | {"X-TRIAD-User": "r.operator", "X-TRIAD-Role": "red_operator"}
CISO = KEY | {"X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}
ADMIN = KEY | {"X-TRIAD-User": "a.admin", "X-TRIAD-Role": "admin"}
WHY = "Lab window is booked for Thursday and the target is the synthetic API."
BODY = {"control_id": "CTL-ACC-03", "asset_id": "AST-MOBILE-API"}


@pytest.fixture(autouse=True)
def grc_key(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")


@pytest.fixture
def audit() -> MemoryAuditor:
    return MemoryAuditor()


@pytest.fixture
def client(audit) -> TestClient:
    return TestClient(create_app(auditor=audit))


def propose(client, headers=OPERATOR, body=BODY):
    return client.post(f"{BASE}/requests", headers=headers, json=body)


def decide(client, decision="approve", headers=CISO, rationale=WHY, request_id=RID):
    return client.post(f"{BASE}/requests/{request_id}/decision", headers=headers,
                       json={"decision": decision, "rationale": rationale})


def listing(client) -> dict:
    response = client.get(BASE, headers=CISO)
    assert response.status_code == 200, response.text
    return response.json()


def request_row(client) -> dict:
    [row] = listing(client)["requests"]
    return row


def test_the_page_starts_with_one_testable_control_and_no_request(client):
    data = listing(client)
    assert data["requests"] == []
    [option] = data["testable"]
    assert (option["control_id"], option["asset_id"], option["request_id"]) == ("CTL-ACC-03", "AST-MOBILE-API", RID)
    assert option["can_propose"] is True and option["why_not"] is None and option["control_status"] == "partial"


def test_a_proposed_test_waits_for_the_ciso_and_is_audited(client, audit):
    response = propose(client)
    assert response.status_code == 201
    body = response.json()
    assert (body["request_id"], body["status"], body["proposed_by"], body["proof"]) == \
        (RID, "proposed", "r.operator", None)
    assert body["cwe_ids"] == ["CWE-639"] and body["mitre_technique_id"] == "T1190" and body["attempt"]
    [entry] = audit.entries
    assert (entry["action"], entry["target"], entry["actor"]) == ("proof.test_propose", RID, "r.operator")
    [option] = listing(client)["testable"]
    assert option["can_propose"] is False and option["why_not"] == "already proposed"


def test_refused_proposals_are_not_audited(client, audit):
    assert propose(client).status_code == 201
    assert propose(client, ADMIN).status_code == 409                                    # already open
    assert propose(client, body={**BODY, "control_id": "CTL-NOPE-01"}).status_code == 404
    assert propose(client, body={**BODY, "asset_id": "AST-SHOP-WEB"}).status_code == 422   # the plan does not name it
    assert len(audit.entries) == 1


def test_the_ciso_approves_and_it_is_audited(client, audit):
    propose(client)
    response = decide(client)
    assert response.status_code == 200
    body = response.json()
    assert (body["status"], body["decided_by"], body["rationale"]) == ("approved", "c.owner", WHY)
    assert body["proof"]["status"] == "not_tested"                                       # approved, nothing seen yet
    assert audit.entries[-1]["action"] == "proof.test_approved" and audit.entries[-1]["reason"] == WHY


def test_the_ciso_can_reject_and_the_test_can_be_proposed_again(client):
    propose(client)
    body = decide(client, "reject").json()
    assert body["status"] == "rejected" and body["proof"] is None
    assert listing(client)["testable"][0]["can_propose"] is True
    assert propose(client, ADMIN).status_code == 201
    assert request_row(client)["status"] == "proposed" and request_row(client)["decided_by"] is None


@pytest.mark.parametrize("headers", [ADMIN, OPERATOR], ids=["admin", "red_operator"])
def test_only_the_ciso_may_decide(client, audit, headers):
    propose(client, ADMIN if headers is OPERATOR else OPERATOR)
    assert decide(client, headers=headers).status_code == 403
    assert len(audit.entries) == 1 and request_row(client)["status"] == "proposed"


def test_the_proposer_cannot_approve_their_own_test(client, audit):
    assert propose(client, CISO).status_code == 201
    assert decide(client).status_code == 403
    assert len(audit.entries) == 1


def test_bad_decisions_are_refused_and_not_audited(client, audit):
    propose(client)
    assert decide(client, "maybe").status_code == 422
    assert decide(client, rationale="too short").status_code == 422
    assert decide(client, rationale="x" * 2001).status_code == 422
    assert decide(client, request_id="PTP-CTL-NOPE-AST-NOPE").status_code == 404
    assert decide(client, request_id="..%2Fadmin").status_code in (404, 422)
    assert len(audit.entries) == 1
    assert decide(client).status_code == 200
    assert decide(client).status_code == 409                                              # already decided
    assert len(audit.entries) == 2


@pytest.mark.parametrize("call", [lambda c, h: c.get(BASE, headers=h),
                                  lambda c, h: c.post(f"{BASE}/requests", headers=h, json=BODY),
                                  lambda c, h: c.post(f"{BASE}/requests/{RID}/decision", headers=h,
                                                      json={"decision": "approve", "rationale": WHY})],
                         ids=["list", "propose", "decide"])
def test_only_the_console_may_call_it(client, call):
    assert call(client, {}).status_code == 401
    assert call(client, {"X-TRIAD-Key": "wrong"}).status_code == 401
    assert call(client, RED | {"X-TRIAD-User": "a.admin", "X-TRIAD-Role": "ciso"}).status_code == 403
    assert call(client, BLUE | {"X-TRIAD-User": "a.admin", "X-TRIAD-Role": "ciso"}).status_code == 403
    assert call(client, KEY).status_code == 401                                           # no user and role


def post_events(client, *envelopes):
    for envelope, headers in envelopes:
        assert client.post("/api/v1/findings" if "finding" in envelope["event_type"] else "/api/v1/incidents",
                           json=envelope, headers=headers).status_code == 202


def test_the_proof_follows_red_and_blue_once_the_test_is_approved(client):
    propose(client)
    decide(client)
    assert request_row(client)["proof"]["status"] == "not_tested"
    post_events(client, (FINDING, RED))
    proof = request_row(client)["proof"]
    assert proof["status"] == "failed" and proof["steps"][0]["evidence_refs"]              # Red's proof, with evidence
    post_events(client, (INCIDENT, BLUE))
    proof = request_row(client)["proof"]
    assert proof["status"] == "proven" and "Blue replayed Red's PoC" in proof["reason"]
    assert [s["status"] for s in proof["steps"]] == ["failed", "proven"]
    assert proof["provenance"] == "deterministic"


def test_events_that_came_before_the_approval_count_after_it(client):
    """Red's finding is a fact whenever it arrived; the approval only decides whether the request is shown as tested."""
    post_events(client, (FINDING, RED))
    propose(client)
    assert request_row(client)["proof"] is None                                            # not approved yet
    decide(client)
    assert request_row(client)["proof"]["status"] == "failed"


def test_a_rejected_request_shows_no_proof_even_if_events_match(client):
    post_events(client, (FINDING, RED), (INCIDENT, BLUE))
    propose(client)
    decide(client, "reject")
    assert request_row(client)["proof"] is None


def test_the_answer_to_the_approval_already_carries_the_proof(client):
    post_events(client, (FINDING, RED), (INCIDENT, BLUE))
    propose(client)
    assert decide(client).json()["proof"]["status"] == "proven"


def test_an_approved_test_with_no_events_has_no_steps(client):
    propose(client)
    decide(client)
    assert request_row(client)["proof"]["steps"] == []
