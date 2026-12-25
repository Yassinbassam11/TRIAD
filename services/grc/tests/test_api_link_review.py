"""POST /internal/v1/regulations/{code}/mapping/decisions: the CISO approves or rejects one link (A-04)."""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.risk.treatment import MemoryAuditor  # noqa: E402
from test_api_mapping import BLUE, CISO, RED, URL, FakeLLM, regulation_store, run_it  # noqa: E402

pytestmark = pytest.mark.unit
TLS, DUTY, TRANSIT = "OBL-GDPR-0001", "OBL-GDPR-0002", "OBL-GDPR-0004"   # 0001 partly met, 0004 met by CTL-CRY-01
WHY = "TLS here covers the web shop only, not the ERP."


@pytest.fixture(autouse=True)
def grc_key(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")


@pytest.fixture
def lab():
    regulations, audit = regulation_store(), MemoryAuditor()
    client = TestClient(create_app(llm_factory=FakeLLM, regulation_store=regulations, auditor=audit))
    return client, regulations, audit, run_it(client)


def decide(client, run, oid=TRANSIT, cid="CTL-CRY-01", decision="reject", reason=WHY, headers=CISO):
    return client.post(URL + "/decisions", headers=headers, json={
        "run_finished_at": run["finished_at"], "obligation_id": oid, "control_id": cid, "decision": decision,
        "reason": reason})


def read(client):
    body = client.get(URL, headers=CISO).json()
    return body, {o["obligation_id"]: o for o in body["obligations"]}


def test_every_link_waits_at_first(lab):
    _, _, _, body = lab
    assert [body["totals"][k] for k in ("approved", "rejected", "waiting")] == [0, 0, 3]
    link = body["obligations"][0]["links"][0]
    assert (link["status"], link["decided_by"], link["decided_at"], link["decision_reason"]) == (
        "proposed", None, None, None)
    assert "TLS 1.2" in link["control_description"]                       # the reviewer reads the whole control
    assert "CISO review: 0 links approved, 0 rejected, 3 waiting." in body["markdown"]


def test_an_approval_is_recorded_with_the_name_and_keeps_the_verdict(lab):
    client, _, audit, run = lab
    answer = decide(client, run, decision="approve", reason="")            # a comment is optional here
    assert answer.status_code == 201 and answer.json()["status"] == "human_approved"
    body, by_id = read(client)
    link = by_id[TRANSIT]["links"][0]
    assert (link["status"], link["decided_by"]) == ("human_approved", "c.owner") and link["decided_at"]
    assert by_id[TRANSIT]["verdict"] == "met" and body["totals"]["waiting"] == 2 and body["totals"]["approved"] == 1
    assert "Decision: approved by the CISO" in body["markdown"]
    # the same control on another obligation is a different link: it still waits
    assert by_id[TLS]["links"][0]["status"] == "proposed"
    [entry] = audit.entries
    assert (entry["actor"], entry["action"], entry["target"]) == (
        "c.owner", "mapping.link_human_approved", "OBL-GDPR-0004 -> CTL-CRY-01")


def test_a_rejected_link_stops_counting_but_stays_visible(lab):
    client, _, audit, run = lab
    assert decide(client, run).status_code == 201
    body, by_id = read(client)
    row = by_id[TRANSIT]
    assert row["verdict"] == "not_reviewed" and "CISO rejected every proposed link" in row["reasons"][0]
    assert (row["links"][0]["status"], row["links"][0]["decision_reason"]) == ("rejected", WHY)
    assert body["totals"]["met"] == 0 and body["totals"]["not_reviewed"] == 2 and body["totals"]["rejected"] == 1
    assert "REJECTED by the CISO, not counted" in body["markdown"]
    assert audit.entries[-1]["reason"] == WHY and audit.entries[-1]["details"]["regulation"] == "GDPR"


def test_a_decision_can_be_changed_and_both_are_audited(lab):
    client, _, audit, run = lab
    decide(client, run)
    decide(client, run, decision="approve", reason="Checked again: the ERP uses the same proxy.")
    body, by_id = read(client)
    assert by_id[TRANSIT]["verdict"] == "met" and by_id[TRANSIT]["links"][0]["decision_reason"].startswith("Checked")
    assert [body["totals"][k] for k in ("approved", "rejected", "waiting")] == [1, 0, 2]
    assert [e["details"]["before"] for e in audit.entries] == ["proposed", "rejected"]


@pytest.mark.parametrize("change,status,words", [
    ({"headers": CISO | {"X-TRIAD-Role": "admin"}}, 403, "only the CISO"),
    ({"headers": CISO | {"X-TRIAD-Role": "soc_analyst"}}, 403, "only the CISO"),
    ({"headers": BLUE}, 403, "only the GRC console"),
    ({"headers": RED}, 403, "only the GRC console"),
    ({"headers": {}}, 401, "X-TRIAD-Key"),
    ({"reason": " too short "}, 422, "at least 10"),                       # 9 characters after trimming
    ({"reason": ""}, 422, "at least 10"),
    ({"decision": "approve", "reason": "x" * 2001}, 422, "too long"),
    ({"decision": "maybe"}, 422, "approve, reject"),
    ({"cid": "CTL-LOG-01"}, 404, "no link"),                               # refused by the checks: never a link
    ({"oid": "OBL-GDPR-0099"}, 404, "no link"),
])
def test_a_wrong_decision_is_refused_and_changes_nothing(lab, change, status, words):
    client, _, audit, run = lab
    answer = decide(client, run, **change)
    assert answer.status_code == status and words in answer.json()["detail"]
    assert audit.entries == [] and read(client)[0]["totals"] == run["totals"]


def test_no_run_is_404():
    client = TestClient(create_app(llm_factory=FakeLLM, regulation_store=regulation_store()))
    assert decide(client, {"finished_at": "x"}).status_code == 404


def test_a_decision_on_an_older_run_is_refused_and_a_new_run_starts_clean(lab):
    client, _, _, run = lab
    decide(client, run)
    client.app.state.mapping_store.get("GDPR").finished_at = "2026-01-01T00:00:00.000Z"   # any other run
    late = decide(client, run, decision="approve")
    assert late.status_code == 409 and "mapped again" in late.json()["detail"]
    assert run_it(client)["totals"]["waiting"] == 3


def test_links_to_an_old_text_cannot_be_decided(lab):
    client, regulations, audit, run = lab
    regulations.start("GDPR", "gdpr-v2.pdf", 90, 100)
    answer = decide(client, run)
    assert answer.status_code == 409 and "uploaded again" in answer.json()["detail"] and audit.entries == []


def test_nothing_changes_when_the_audit_log_fails(lab):
    client, _, audit, run = lab

    def broken(**_):
        raise RuntimeError("audit log is down")

    audit.record = broken
    with pytest.raises(RuntimeError):
        decide(client, run)
    assert read(client)[0]["totals"] == run["totals"]


def test_links_of_a_public_bodys_duty_are_not_waiting():
    from grc.ingest.obligations import Obligation
    duty = Obligation("OBL-GDPR-0004", "GDPR", "Article 45", 60, 60, "The Commission shall ensure that data is "
                      "protected in transit by encryption", "publish", "Commission", "llm:fake")
    client = TestClient(create_app(llm_factory=FakeLLM, regulation_store=regulation_store(obligations=[duty])))
    totals = run_it(client)["totals"]
    assert totals["links"] == 1 and totals["waiting"] == 0
