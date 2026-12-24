"""O-05 part 2: the blue-gate service. Fake store and fake blue-soar; the last test uses a real Postgres."""

import ipaddress
import os
from datetime import datetime, timezone

import httpx
import pytest
from blue.gate.api import Keys, create_app
from blue.gate.policy import GateConfig
from blue.gate.soar_client import NotSent, OutcomeUnknown, SoarClient
from blue.soar.api import ProtectedAssets
from blue.soar.base import Action
from fastapi.testclient import TestClient

pytestmark = pytest.mark.unit
ATTACKER, DC01 = "10.10.30.50", "10.10.20.10"
CONFIG = GateConfig(auto_block_sources=(ipaddress.ip_network("10.10.30.0/24"),))
BLUE = {"X-TRIAD-Key": "blue-key"}
CONSOLE = {"X-TRIAD-Key": "console-key", "X-TRIAD-User": "s.analyst", "X-TRIAD-Role": "soc_analyst"}
WHY = {"summary": "Password spraying from 10.10.30.50", "evidence_event_ids": ["EVT-1"], "rule_id": "WIN-SPRAY-001",
       "provenance": "deterministic"}
KEYS = Keys("blue-key", "console-key")
YES = {"approver": "s.analyst", "decision": "approved", "comment": "confirmed"}


class MemoryDecisions:
    """Same methods as store.PostgresDecisions."""

    def __init__(self):
        self.rows: dict[str, dict] = {}

    def add(self, row):
        empty = {"decided_by": None, "decided_at": None, "comment": "", "action_id": None, "containment_detail": ""}
        self.rows[row["decision_id"]] = {**empty, "created_at": datetime.now(timezone.utc), **row}
        return dict(self.rows[row["decision_id"]])

    def get(self, decision_id):
        return self.rows.get(decision_id)

    def same_pending(self, kind, target, incident_id):
        return next((dict(r) for r in self.rows.values() if (r["status"], r["proposed_action"], r["target"],
                     r["incident_id"]) == ("pending", kind, target, incident_id)), None)

    def listed(self, status, limit):
        return [dict(r) for r in self.rows.values() if r["status"] == status][:limit]

    def _update(self, decision_id, **changes):
        self.rows[decision_id].update(changes)
        return dict(self.rows[decision_id])

    def claim(self, decision_id, status, by, comment):
        if self.rows.get(decision_id, {}).get("status") != "pending":
            return None
        return self._update(decision_id, status=status, decided_by=by, comment=comment,
                            decided_at=datetime.now(timezone.utc),
                            containment_status="requested" if status == "approved" else None)

    def to_pending(self, decision_id, reason):
        return self._update(decision_id, status="pending", reason=reason, decided_by=None, decided_at=None,
                            comment="", containment_status=None)

    def finish(self, decision_id, action_id, status, detail):
        return self._update(decision_id, action_id=action_id, containment_status=status, containment_detail=detail)


class Lab:
    """The gate with its neighbours. `steps` is the order in which the audit log and blue-soar were called."""

    def __init__(self, keys=KEYS, grc_down=False):
        self.steps, self.store, self.fail, self.audit_ok = [], MemoryDecisions(), None, True

        def fetch():
            if grc_down:
                raise ConnectionError("grc-api unreachable")
            return {"profiles": [{"hostname": "x", "ip_or_url": "10.10.30.77", "protected": True}]}

        self.http = TestClient(create_app(self.store, self, ProtectedAssets(fetch), CONFIG, keys, self.audit))

    def run(self, action):
        self.steps.append(("soar", action))
        if self.fail:
            raise self.fail
        return {"action_id": "ACT-0123456789ab", "status": "contained", "detail": "effect confirmed on the device"}

    def audit(self, **entry):
        if not self.audit_ok:
            raise ConnectionError("audit log is down")
        self.steps.append(("audit", entry["action"]))

    def propose(self, **changes):
        body = {"kind": "block_ip", "target": ATTACKER, "asset_id": "AST-DC01", "asset_tier": 1,
                "stale_context": False, "rule_confidence": 0.85, "explanation": WHY, "incident_id": "INC-1", **changes}
        response = self.http.post("/internal/v1/proposals", json=body, headers=BLUE)
        assert response.status_code == 200, response.text
        return response.json()

    def answer(self, decision_id, body=YES, headers=CONSOLE):
        return self.http.post(f"/api/v1/approvals/{decision_id}", json=body, headers=headers)

    def queue(self, status="pending"):
        return self.http.get("/api/v1/approvals", params={"status": status}, headers=CONSOLE).json()

    def sent(self):
        return [action for kind, action in self.steps if kind == "soar"]


# ---- acceptance cases of the task card
def test_tier3_high_confidence_is_automatic_and_audited_before_it_is_sent():
    lab = Lab()
    answer = lab.propose(asset_tier=3)
    assert (answer["decision"], answer["containment_status"]) == ("auto", "contained")
    assert [kind for kind, _ in lab.steps] == ["audit", "soar"]
    assert lab.sent()[0].requested_by == "policy-gate" and lab.sent()[0].ttl_minutes == 30
    assert lab.queue() == []


def test_tier1_waits_and_runs_only_after_the_approval():
    lab = Lab()
    asked = lab.propose()
    assert asked["decision"] == "approval" and asked["approval"]["decision"] == "pending" and lab.steps == []
    [card] = lab.queue()
    assert card["decision_id"] == asked["decision_id"] and card["explanation"] == WHY
    assert card["created_at"].endswith("Z") and "tier 1" in card["reason"]
    answer = lab.answer(asked["decision_id"])
    assert answer.status_code == 200
    assert {k: answer.json()[k] for k in ("decision", "approved_by", "action_id", "containment_status")} == {
        "decision": "approved", "approved_by": "s.analyst", "action_id": "ACT-0123456789ab",
        "containment_status": "contained"}
    assert [kind for kind, _ in lab.steps] == ["audit", "soar"]
    assert lab.sent()[0].requested_by == "s.analyst" and lab.sent()[0].reason.startswith(asked["decision_id"])


@pytest.mark.parametrize("target", [DC01, "10.10.30.77"])     # never-block list; protected in GRC
def test_a_protected_asset_is_denied_and_no_human_can_approve_it(target):
    lab = Lab()
    asked = lab.propose(target=target, asset_tier=3, rule_confidence=1.0)
    assert asked["decision"] == "deny" and lab.queue() == []
    assert lab.answer(asked["decision_id"]).status_code == 403
    assert lab.sent() == []


# ---- who may do what
def test_the_proposer_cannot_approve_and_the_console_cannot_propose():
    lab = Lab()
    asked = lab.propose()
    assert lab.answer(asked["decision_id"], headers={**CONSOLE, **BLUE}).status_code == 401
    assert lab.http.post("/internal/v1/proposals", json={}, headers=CONSOLE).status_code == 401
    assert lab.http.get("/api/v1/approvals").status_code == 401
    unset = Lab(keys=Keys("blue-key", ""))
    assert unset.http.get("/api/v1/approvals", headers={"X-TRIAD-Key": ""}).status_code == 503


@pytest.mark.parametrize("change", [{"X-TRIAD-Role": "ciso"}, {"X-TRIAD-User": "someone.else"}, {"X-TRIAD-Role": ""}])
def test_other_roles_and_borrowed_names_are_refused(change):
    lab = Lab()
    asked = lab.propose()
    assert lab.answer(asked["decision_id"], headers={**CONSOLE, **change}).status_code == 403
    assert len(lab.queue()) == 1 and lab.steps == []


# ---- answers
def test_reject_sends_nothing_and_a_second_answer_is_refused():
    lab = Lab()
    asked = lab.propose()
    no = lab.answer(asked["decision_id"], {**YES, "decision": "rejected"}).json()
    assert (no["decision"], no["action_id"]) == ("rejected", None) and lab.sent() == []
    again = lab.answer(asked["decision_id"])
    assert again.status_code == 403 and "not pending" in again.json()["detail"] and lab.sent() == []
    assert lab.answer("DEC-000000000000").status_code == 404
    assert lab.queue("rejected")[0]["decided_by"] == "s.analyst"


def test_the_field_name_of_openapi_works_too():
    lab = Lab()
    body = {"approved_by": "s.analyst", "decision": "approved"}
    assert lab.answer(lab.propose()["decision_id"], body).status_code == 200


def test_the_same_action_on_one_incident_is_one_card():
    lab = Lab()
    assert lab.propose()["decision_id"] == lab.propose()["decision_id"]
    lab.propose(incident_id="INC-2")
    assert len(lab.queue()) == 2


# ---- failures
def test_blue_soar_down_keeps_the_decision_pending():
    lab = Lab()
    asked = lab.propose()
    lab.fail = NotSent("blue-soar is not reachable")
    answer = lab.answer(asked["decision_id"])
    assert answer.status_code == 503 and "still pending" in answer.json()["detail"]
    assert lab.queue()[0]["reason"] == asked["reason"]
    assert [what for kind, what in lab.steps if kind == "audit"] == ["gate.approved", "gate.not_sent"]
    lab.fail = None
    assert lab.answer(asked["decision_id"]).json()["containment_status"] == "contained"


def test_an_automatic_action_that_was_not_sent_waits_for_a_human():
    lab = Lab()
    lab.fail = NotSent("blue-soar is not reachable")
    asked = lab.propose(asset_tier=3)
    assert asked["decision"] == asked["gate"]["decision"] == "approval"
    assert "was not sent" in lab.queue()[0]["reason"]


def test_an_unknown_outcome_is_reported_and_never_sent_again():
    lab = Lab()
    asked = lab.propose()
    lab.fail = OutcomeUnknown("no answer from blue-soar")
    answer = lab.answer(asked["decision_id"])
    assert answer.status_code == 200 and answer.json()["containment_status"] == "unknown"
    assert lab.answer(asked["decision_id"]).status_code == 403 and len(lab.sent()) == 1


def test_no_audit_entry_means_nothing_is_sent():
    lab = Lab()
    asked = lab.propose()
    lab.audit_ok = False
    assert lab.answer(asked["decision_id"]).status_code == 503
    assert lab.propose(asset_tier=3, incident_id="INC-3")["decision"] == "approval"
    assert lab.sent() == [] and len(lab.queue()) == 2


def test_without_a_fresh_grc_list_nothing_is_automatic():
    asked = Lab(grc_down=True).propose(asset_tier=3)
    assert asked["decision"] == "approval" and asked["gate"]["stale_context"] is True


# ---- the client to blue-soar
def soar(handler):
    return SoarClient("http://blue-soar:8091", "soar-key", {"block_ip": "opnsense"}, httpx.MockTransport(handler))


def test_client_sends_what_soar_api_md_asks_for():
    seen = {}

    def service(request):
        seen.update(key=request.headers["x-soar-key"], body=request.read())
        return httpx.Response(200, json={"action_id": "ACT-1", "status": "contained", "detail": "ok", "dry_run": False})

    action = Action("block_ip", ATTACKER, reason="DEC-1: tier 1", requested_by="s.analyst", ttl_minutes=30)
    assert soar(service).run(action) == {"action_id": "ACT-1", "status": "contained", "detail": "ok"}
    assert seen["key"] == "soar-key" and b'"execute":true' in seen["body"] and b'"adapter":"opnsense"' in seen["body"]


@pytest.mark.parametrize("reply, error", [
    (httpx.ConnectError("refused"), NotSent), (httpx.Response(401), NotSent), (httpx.Response(422), NotSent),
    (httpx.Response(503), NotSent), (httpx.ReadTimeout("slow"), OutcomeUnknown), (httpx.Response(500), OutcomeUnknown),
    (httpx.Response(200, text="<html>"), OutcomeUnknown)])
def test_client_tells_not_sent_from_unknown(reply, error):
    def service(_):
        if isinstance(reply, Exception):
            raise reply
        return reply

    with pytest.raises(error):
        soar(service).run(Action("block_ip", ATTACKER, reason="r", requested_by="policy-gate"))


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("BLUE_DATABASE_URL"), reason="needs BLUE_DATABASE_URL (Postgres, blue_svc)")
def test_postgres_store_answers_once():
    from blue.gate.store import PostgresDecisions
    store, decision_id = PostgresDecisions(), f"DEC-test-{datetime.now(timezone.utc).timestamp()}"
    row = {"decision_id": decision_id, "status": "pending", "incident_id": decision_id, "proposed_action": "block_ip",
           "target": ATTACKER, "asset_id": None, "asset_tier": None, "confidence": 0.85, "reason": "tier None",
           "stale_context": True, "explanation": WHY, "containment_status": None}
    assert store.add(row)["explanation"] == WHY
    assert store.same_pending("block_ip", ATTACKER, decision_id)["decision_id"] == decision_id
    assert store.claim(decision_id, "approved", "s.analyst", "yes")["containment_status"] == "requested"
    assert store.claim(decision_id, "rejected", "other", "no") is None
    assert store.to_pending(decision_id, "again")["decided_by"] is None
    assert store.claim(decision_id, "approved", "s.analyst", "yes")["status"] == "approved"
    assert store.finish(decision_id, "ACT-1", "contained", "ok")["action_id"] == "ACT-1"
