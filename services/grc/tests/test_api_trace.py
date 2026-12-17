"""GET /api/v1/trace/{exercise_run_id} (BONUS-3D): the trace graph of a run, checked against the contract schema."""
from __future__ import annotations

import copy
import json
import uuid

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from jsonschema import Draft202012Validator, FormatChecker  # noqa: E402

pytestmark = pytest.mark.unit
CONTRACTS = find_contracts_dir()
SCHEMA = Draft202012Validator(json.loads((CONTRACTS / "schemas" / "trace.schema.json").read_text(encoding="utf-8")),
                              format_checker=FormatChecker())
FINDING = json.loads((CONTRACTS / "examples/valid/envelope_finding.json").read_text(encoding="utf-8"))
INCIDENT = json.loads((CONTRACTS / "examples/valid/envelope_incident.json").read_text(encoding="utf-8"))
RUN = FINDING["payload"]["exercise_run_id"]
RED, BLUE = {"X-TRIAD-Key": "test-red-key"}, {"X-TRIAD-Key": "test-blue-key"}     # set by conftest.py
CONSOLE = {"X-TRIAD-Key": "test-grc-key"}
CISO = CONSOLE | {"X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}
ADMIN = CONSOLE | {"X-TRIAD-User": "a.admin", "X-TRIAD-Role": "admin"}


@pytest.fixture
def client(monkeypatch) -> TestClient:
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")
    return TestClient(create_app())


def blue(status: str, **payload) -> dict:
    envelope = copy.deepcopy(INCIDENT)
    envelope["event_id"] = str(uuid.uuid4())
    envelope["payload"].update(residual_status=status, **payload)
    return envelope


def trace(client: TestClient) -> dict:
    response = client.get(f"/api/v1/trace/{RUN}", headers=CONSOLE)
    assert response.status_code == 200, response.text
    graph = response.json()
    assert [e.message for e in SCHEMA.iter_errors(graph)] == []                    # the contract
    ids = {n["id"] for n in graph["nodes"]}
    assert all(link["from"] in ids and link["to"] in ids for link in graph["links"])  # no dangling link
    return graph


def kinds(graph: dict) -> dict[str, list[dict]]:
    result: dict[str, list[dict]] = {}
    for n in graph["nodes"]:
        result.setdefault(n["kind"], []).append(n)
    return result


def has(graph: dict, frm: str, relation: str, to: str) -> bool:
    return any((lk["from"], lk["relation"], lk["to"]) == (frm, relation, to) for lk in graph["links"])


def test_full_chain_with_provenance(client):
    client.post("/api/v1/findings", json=FINDING, headers=RED)
    client.post("/api/v1/incidents", json=blue("contained"), headers=BLUE)
    graph = trace(client)
    k = kinds(graph)
    fid, iid = FINDING["payload"]["finding_id"], INCIDENT["payload"]["incident_id"]
    assert k["finding"][0]["provenance"] == "verified" and k["finding"][0]["evidence_refs"]   # Red's PoC evidence
    assert k["detection"][0]["provenance"] == "deterministic"                                 # Blue's rule
    assert k["containment"][0]["provenance"] == "human_approved"                              # analyst approved
    assert {n["provenance"] for n in k["risk_update"]} == {"deterministic"}                   # GRC's rule
    assert has(graph, fid, "targets", "AST-MOBILE-API") and has(graph, f"DET-{iid}", "detected", fid)
    assert has(graph, f"DET-{iid}", "raised", iid) and has(graph, k["containment"][0]["id"], "contains", iid)
    causes = {lk["to"] for lk in graph["links"] if lk["relation"] == "caused_by"}
    assert causes == {fid, iid} and len(k["risk_update"]) == 3                               # 2 from Red, 1 from Blue


def test_ai_conclusions_are_labelled_as_such(client):
    explanation = {**INCIDENT["payload"]["explanation"], "provenance": "ai_generated"}
    client.post("/api/v1/incidents", json=blue("open", explanation=explanation), headers=BLUE)
    assert kinds(trace(client))["detection"][0]["provenance"] == "ai_generated"


def test_the_newest_incident_version_is_shown(client):
    client.post("/api/v1/incidents", json=blue("open"), headers=BLUE)
    client.post("/api/v1/incidents", json=blue("remediated"), headers=BLUE)
    [incident] = kinds(trace(client))["incident"]
    assert incident["details"]["residual_status"] == "remediated"


def test_the_ciso_decision_is_a_human_node(client):
    client.post("/api/v1/findings", json=FINDING, headers=RED)
    rid = "RSK-MOBILE-API-001"
    client.post(f"/internal/v1/risks/{rid}/treatment", headers=ADMIN,
                json={"treatment": "mitigate", "plan": "Check object ownership in every vehicle API call"})
    client.post(f"/internal/v1/risks/{rid}/treatment/signoff", headers=CISO,
                json={"decision": "approve", "rationale": "Fix is small and closes the verified BOLA"})
    graph = trace(client)
    [decision] = kinds(graph)["decision"]
    assert decision["provenance"] == "human_approved" and "c.owner" in decision["label"]
    assert has(graph, decision["id"], "decides", rid)


def test_other_runs_are_not_mixed_in(client):
    other = copy.deepcopy(FINDING)
    other["event_id"] = str(uuid.uuid4())
    other["payload"].update(exercise_run_id="EXR-20261216-002", finding_id="FND-EXR-20261216-002-001",
                            target_asset="AST-SHOP-WEB")
    client.post("/api/v1/findings", json=FINDING, headers=RED)
    client.post("/api/v1/findings", json=other, headers=RED)
    graph = trace(client)
    ids = {n["id"] for n in graph["nodes"]}
    assert "FND-EXR-20261216-002-001" not in ids and "AST-SHOP-WEB" not in ids and "RSK-SHOP-WEB-001" not in ids


def test_a_chain_targets_every_verified_step_asset(client):
    chain = json.loads((CONTRACTS / "examples/valid/finding_chain.json").read_text(encoding="utf-8"))
    chain["chain_steps"][0]["target_asset"] = "AST-SHOP-WEB"
    client.post("/api/v1/findings", json=chain, headers=RED)
    graph = trace(client)
    assert has(graph, chain["finding_id"], "targets", "AST-SHOP-WEB")
    assert has(graph, chain["finding_id"], "targets", chain["target_asset"])


def test_unknown_run_and_keys(client):
    client.post("/api/v1/findings", json=FINDING, headers=RED)
    assert client.get("/api/v1/trace/EXR-20991231-999", headers=CONSOLE).status_code == 404
    assert client.get(f"/api/v1/trace/{RUN}").status_code == 401
    assert client.get(f"/api/v1/trace/{RUN}", headers={"X-TRIAD-Key": "wrong"}).status_code == 401
    assert client.get(f"/api/v1/trace/{RUN}", headers=CONSOLE).status_code == 200


def test_red_and_blue_cannot_read_the_trace(client):
    """Omar and Yassin on #104: the trace holds the other side's ground truth during a running exercise."""
    client.post("/api/v1/findings", json=FINDING, headers=RED)
    client.post("/api/v1/incidents", json=INCIDENT, headers=BLUE)
    for headers in (RED, BLUE):
        response = client.get(f"/api/v1/trace/{RUN}", headers=headers)
        assert response.status_code == 403 and "nodes" not in response.text


def test_containment_is_human_only_when_someone_approved_it(client):
    approved = blue("contained")
    approved["provenance"] = "deterministic"                       # the envelope alone would say "rule"
    client.post("/api/v1/incidents", json=approved, headers=BLUE)
    [containment] = kinds(trace(client))["containment"]
    assert containment["provenance"] == "human_approved" and "approved by" in containment["label"]

    automatic = blue("contained", approval={"required": False})
    automatic["provenance"] = "deterministic"
    client.post("/api/v1/incidents", json=automatic, headers=BLUE)
    [containment] = kinds(trace(client))["containment"]
    assert containment["provenance"] == "deterministic" and "approved by" not in containment["label"]


@pytest.mark.parametrize("decision", ["rejected", "pending"])
def test_a_containment_that_was_not_approved_is_not_shown_as_approved(client, decision):
    approval = {"required": True, "decision": decision}
    if decision == "rejected":
        approval.update(approved_by="analyst.a", approved_at="2026-12-15T10:05:00.000Z")
    incident = blue("open", approval=approval)
    incident["provenance"] = "deterministic"
    assert client.post("/api/v1/incidents", json=incident, headers=BLUE).status_code == 202
    [containment] = kinds(trace(client))["containment"]
    assert containment["provenance"] == "deterministic" and "approved by" not in containment["label"]
    assert ("rejected by analyst.a" in containment["label"]) == (decision == "rejected")


def test_a_blue_decision_id_cannot_take_over_a_red_finding_node(client):
    fid, iid = FINDING["payload"]["finding_id"], INCIDENT["payload"]["incident_id"]
    client.post("/api/v1/findings", json=FINDING, headers=RED)
    approval = {**INCIDENT["payload"]["approval"], "decision_id": fid}
    client.post("/api/v1/incidents", json=blue("contained", approval=approval), headers=BLUE)
    graph = trace(client)
    [finding] = kinds(graph)["finding"]
    assert finding["id"] == fid and finding["provenance"] == "verified"
    assert kinds(graph)["containment"][0]["id"] == f"CON-{iid}"


def test_a_key_with_non_ascii_bytes_is_401_not_500(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")
    client = TestClient(create_app(), raise_server_exceptions=False)
    response = client.get(f"/api/v1/trace/{RUN}", headers={"X-TRIAD-Key": "kéy".encode("latin-1")})
    assert response.status_code == 401, response.text


def test_no_containment_node_when_nothing_was_done(client):
    """Yassin's nit on #105: containment_action none is not a containment."""
    client.post("/api/v1/findings", json=FINDING, headers=RED)
    client.post("/api/v1/incidents", json=blue("open", containment_action="none"), headers=BLUE)
    graph = trace(client)
    assert "containment" not in kinds(graph) and len(kinds(graph)["incident"]) == 1
    ids = {n["id"] for n in graph["nodes"]}
    assert all(link["from"] in ids and link["to"] in ids for link in graph["links"])      # no dangling link
