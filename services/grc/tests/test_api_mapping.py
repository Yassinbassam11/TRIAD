"""POST/GET /internal/v1/regulations/{code}/mapping (A-04 step 4, 419-V1). A fake model answers by obligation id."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.ingest.obligations import Extraction, Obligation  # noqa: E402
from grc.ingest.registry import MemoryRegulationStore  # noqa: E402
from grc.mapping.registry import MemoryMappingStore  # noqa: E402

from triad_common.llm import LLMOutputError  # noqa: E402

pytestmark = pytest.mark.unit
CISO = {"X-TRIAD-Key": "test-grc-key", "X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}
BLUE = {"X-TRIAD-Key": "test-blue-key"}                  # set by conftest.py
RED = {"X-TRIAD-Key": "test-red-key"}
URL = "/internal/v1/regulations/GDPR/mapping"

NOTIFY = ("the controller shall without undue delay and, where feasible, not later than 72 hours after having become "
          "aware of it, notify the personal data breach to the supervisory authority")
SECURITY = ("the controller and the processor shall implement appropriate technical and organisational measures to "
            "ensure a level of security appropriate to the risk, including inter alia as appropriate: (a) the "
            "pseudonymisation and encryption of personal data;")
TRANSIT = "personal data shall be protected in transit by encryption between the shop and the customer"
ERASURE = "The data subject shall have the right to obtain from the controller the erasure of personal data"
OBLIGATIONS = [
    Obligation("OBL-GDPR-0001", "GDPR", "Article 32", 51, 51, SECURITY, "secure the data", "controller", "llm:fake"),
    Obligation("OBL-GDPR-0002", "GDPR", "Article 33", 52, 52, NOTIFY, "report breaches", "controller", "llm:fake"),
    Obligation("OBL-GDPR-0003", "GDPR", "Article 17", 44, 44, ERASURE, "erase on request", "controller", "llm:fake"),
    Obligation("OBL-GDPR-0004", "GDPR", "Article 25", 48, 48, TRANSIT, "encrypt in transit", "controller", "llm:fake"),
    Obligation("OBL-GDPR-0005", "GDPR", "Article 99", 85, 85, "This Regulation shall enter into force", "date",
               "controller", "llm:fake"),
]


@pytest.fixture(autouse=True)
def grc_key(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")


def item(cid, relation, rationale, law, ctl):
    return {"control_id": cid, "relation": relation, "rationale": rationale, "obligation_quote": law,
            "control_quote": ctl}


ANSWERS = {
    "OBL-GDPR-0001": {"links": [
        item("CTL-CRY-01", "partially_overlapping", "TLS covers data in transit only, not storage.",
             "the pseudonymisation and encryption of personal data", "All customer and admin traffic uses TLS 1.2"),
        item("CTL-LOG-01", "overlapping", "Logging is about security.",                # invented control quote
             "a level of security appropriate", "Logs prove appropriate security")], "no_control_rationale": ""},
    "OBL-GDPR-0002": {"links": [
        item("CTL-INC-02", "equivalent", "The control is this notification duty, with the legal deadline.",
             "not later than 72 hours after having become aware of it",
             "reported to the regulator and, when needed, to the people affected, within the legal deadline")],
        "no_control_rationale": ""},
    "OBL-GDPR-0004": {"links": [
        item("CTL-CRY-01", "equivalent", "TLS is encryption in transit for the shop.",
             "protected in transit by encryption", "All customer and admin traffic uses TLS 1.2")],
        "no_control_rationale": ""},
    "OBL-GDPR-0005": {"links": [], "no_control_rationale": "A date of entry into force is not a security duty."},
}


class FakeLLM:
    """OBL-GDPR-0003 fails like a model that never returns valid JSON: it must end as not_reviewed."""

    def complete_json(self, **kwargs):
        oid = json.loads(kwargs["user"])["obligation"]["id"]
        if oid not in ANSWERS:
            raise LLMOutputError("no valid JSON after 3 attempts", last_raw="{", attempts=3)
        return SimpleNamespace(model="fake", data=ANSWERS[oid])


class BrokenLLM:
    def complete_json(self, **_):
        raise RuntimeError("model server is down")


def regulation_store(status: str = "done", obligations=None) -> MemoryRegulationStore:
    store = MemoryRegulationStore()
    store.start("GDPR", "gdpr.pdf", 88, 99)
    if status == "done":
        store.finish("GDPR", Extraction(list(OBLIGATIONS if obligations is None else obligations), []))
    elif status == "failed":
        store.fail("GDPR", "model down")
    return store


def build(store=None, llm=FakeLLM) -> TestClient:
    return TestClient(create_app(llm_factory=llm, regulation_store=store or regulation_store()))


def run_it(client: TestClient) -> dict:
    assert client.post(URL, headers=CISO).status_code == 202
    response = client.get(URL, headers=CISO)
    assert response.status_code == 200, response.text
    return response.json()


def test_a_public_bodys_duty_is_counted_and_labelled_not_applicable():
    duty = Obligation("OBL-GDPR-0004", "GDPR", "Article 45", 60, 60, "The Commission shall ensure that data is "
                      "protected in transit by encryption", "publish", "Commission", "llm:fake")
    body = run_it(build(regulation_store(obligations=[duty])))
    assert body["totals"]["not_applicable"] == 1 and body["totals"]["met"] == 0
    assert body["obligations"][0]["verdict"] == "not_applicable" and len(body["obligations"][0]["links"]) == 1
    assert "not applicable: 1" in body["markdown"]
    assert "- Not applicable: the obligation tells a public body" in body["markdown"]


def test_a_run_ends_with_the_report_as_data_and_markdown():
    body = run_it(build())
    assert (body["status"], body["started_by"], body["stale"], body["reason"]) == ("done", "c.owner", False, None)
    assert body["totals"] == {"obligations": 5, "met": 1, "partly_met": 2, "not_met": 1, "not_reviewed": 1,
                              "not_applicable": 0, "links": 3, "framework_specific": 1, "refused": 1,
                              "approved": 0, "rejected": 0, "waiting": 3}
    by_id = {o["obligation_id"]: o for o in body["obligations"]}
    verdicts = [o["verdict"] for o in body["obligations"]]
    assert verdicts == ["partly_met", "partly_met", "not_reviewed", "met", "not_met"]
    assert by_id["OBL-GDPR-0004"]["reasons"] == [] and by_id["OBL-GDPR-0004"]["links"][0]["relation"] == "equivalent"
    assert by_id["OBL-GDPR-0005"]["reasons"] == [
        "framework-specific: A date of entry into force is not a security duty."]
    first = by_id["OBL-GDPR-0001"]
    assert (first["clause_id"], first["page_start"], first["page_end"]) == ("Article 32", 51, 51)
    assert first["quote"] == SECURITY and first["reasons"]
    [link] = first["links"]
    assert (link["control_id"], link["relation"], link["provenance"], link["status"]) == (
        "CTL-CRY-01", "partially_overlapping", "llm", "proposed")
    assert link["control_name"] and link["control_status"] in ("implemented", "partial", "planned")
    assert "GDPR" not in link["also_meets"] and link["also_meets"]               # other frameworks only
    assert body["refused"] == [{"obligation_id": "OBL-GDPR-0001", "control_id": "CTL-LOG-01",
                                "reason": body["refused"][0]["reason"]}]
    assert "control_quote is not copied" in body["refused"][0]["reason"]
    assert by_id["OBL-GDPR-0003"]["links"] == [] and "no accepted link" in by_id["OBL-GDPR-0003"]["reasons"][0]
    assert body["markdown"].startswith("# Mapping report: GDPR") and "OBL-GDPR-0002" in body["markdown"]


def test_gap_tables_and_the_honest_notes_are_in_the_answer():
    body = run_it(build())
    assert body["asset_gaps"] and {"asset_id", "framework", "reason"} <= set(body["asset_gaps"][0])
    assert body["control_gaps"] and {"control_id", "cites", "missing"} <= set(body["control_gaps"][0])
    assert "Conflicts tab" in body["conflicts"] and "The CISO approves or rejects" in body["note"]


def test_the_starter_comes_from_the_signed_in_user():
    client = build()
    other = CISO | {"X-TRIAD-User": "a.admin", "X-TRIAD-Role": "admin"}
    assert client.post(URL, headers=other).json()["started_by"] == "a.admin"


@pytest.mark.parametrize("role", ["red_operator", "soc_analyst"])
def test_other_roles_may_read_a_run_but_not_start_one(role):
    client = build()
    run_it(client)
    other = CISO | {"X-TRIAD-Role": role}
    assert client.get(URL, headers=other).status_code == 200
    refused = client.post(URL, headers=other)
    assert refused.status_code == 403 and role in refused.json()["detail"]


def test_unknown_regulation_is_404_for_both_calls():
    client = build()
    assert client.post("/internal/v1/regulations/NOPE/mapping", headers=CISO).status_code == 404
    assert client.get("/internal/v1/regulations/NOPE/mapping", headers=CISO).status_code == 404


def test_get_before_any_run_is_404():
    response = build().get(URL, headers=CISO)
    assert response.status_code == 404 and "no mapping run" in response.json()["detail"]


@pytest.mark.parametrize("status", ["processing", "failed"])
def test_a_regulation_that_is_not_done_cannot_be_mapped(status):
    response = build(regulation_store(status)).post(URL, headers=CISO)
    assert response.status_code == 409 and status in response.json()["detail"]


def test_a_regulation_without_obligations_is_refused():
    response = build(regulation_store(obligations=[])).post(URL, headers=CISO)
    assert response.status_code == 409 and "no obligations" in response.json()["detail"]


def test_a_bad_code_is_422():
    assert build().post("/internal/v1/regulations/gdpr/mapping", headers=CISO).status_code == 422
    assert build().get("/internal/v1/regulations/gdpr/mapping", headers=CISO).status_code == 422


def test_a_model_that_breaks_ends_as_failed_with_the_reason():
    client = build(llm=BrokenLLM)
    body = run_it(client)
    assert body["status"] == "failed" and "RuntimeError: model server is down" in body["reason"]
    assert "obligations" not in body                                      # no half result is shown


def test_a_second_start_while_processing_is_refused_and_a_finished_run_is_replaced():
    runs = MemoryMappingStore()
    runs.start("GDPR", "r.owner", "t")                                     # a run is still going
    client = TestClient(create_app(llm_factory=FakeLLM, regulation_store=regulation_store(), mapping_store=runs))
    busy = client.post(URL, headers=CISO)
    assert busy.status_code == 409 and "already being mapped" in busy.json()["detail"]
    runs.fail("GDPR", "stopped")                                           # finished: a new run may replace it
    assert run_it(client)["status"] == "done"


def test_a_run_goes_stale_when_the_regulation_is_uploaded_again():
    regulations = regulation_store()
    client = build(regulations)
    assert run_it(client)["stale"] is False
    regulations.start("GDPR", "gdpr-v2.pdf", 90, 100)                    # a new upload of the same code
    assert client.get(URL, headers=CISO).json()["stale"] is True


@pytest.mark.parametrize("method", ["post", "get"])
@pytest.mark.parametrize("headers,status", [
    ({}, 401), ({"X-TRIAD-Key": "wrong"}, 401), (BLUE, 403), (RED, 403),
    ({"X-TRIAD-Key": "test-grc-key"}, 401),                              # console key without user and role
])
def test_only_the_console_with_a_signed_in_user_may_map_or_read(method, headers, status):
    client = build()
    assert getattr(client, method)(URL, headers=headers).status_code == status


def test_a_refused_start_calls_no_model():
    calls = []

    class Spy(FakeLLM):
        def complete_json(self, **kwargs):
            calls.append(kwargs)
            return super().complete_json(**kwargs)

    client = build(regulation_store("failed"), llm=Spy)
    assert client.post(URL, headers=CISO).status_code == 409 and calls == []
