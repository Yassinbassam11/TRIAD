"""Tests for the G-02 mocks.

Part 1 needs only jsonschema, so it runs in CI: the events mock_red/mock_blue build are right.
Part 2 needs fastapi + httpx (tests/mocks/requirements.txt). It skips if they are missing.
"""
from __future__ import annotations

from datetime import UTC, datetime

import mock_blue
import mock_red
import pytest
from contract_check import ENVELOPE, FINDING, INCIDENT, load_example, validate
from emitter import LATE_MINUTES, build_events, make_envelope

SENDERS = [  # (module, event_type, source, payload schema)
    (mock_red, "finding.verified", "red", FINDING),
    (mock_blue, "incident.opened", "blue", INCIDENT),
]
CASES = [(m, et, src, sch, sc) for (m, et, src, sch) in SENDERS for sc in m.EXAMPLES]


def _ids(case: tuple) -> str:
    return f"{case[0].__name__}-{case[4]}"


# ---------------------------------------------------------------- Part 1: event building (CI)

@pytest.mark.contract
@pytest.mark.parametrize("case", CASES, ids=_ids)
def test_valid_scenarios_build_valid_envelopes(case: tuple) -> None:
    module, event_type, source, schema, scenario = case
    if scenario == "malformed":
        pytest.skip("malformed is checked in its own test")
    for event in build_events(scenario, module.EXAMPLES, event_type, source):
        assert validate(event["body"], ENVELOPE) == []
        assert validate(event["body"]["payload"], schema) == []
        assert event["body"]["source_system"] == source


@pytest.mark.contract
@pytest.mark.parametrize("module,event_type,source,schema", SENDERS)
def test_malformed_payload_breaks_the_schema(module, event_type: str, source: str, schema: str) -> None:
    [event] = build_events("malformed", module.EXAMPLES, event_type, source)
    assert event["expect"] == (422, "rejected")
    assert validate(event["body"]["payload"], schema) != []


@pytest.mark.contract
@pytest.mark.parametrize("module,event_type,source,schema", SENDERS)
def test_duplicate_reuses_the_same_event_id(module, event_type: str, source: str, schema: str) -> None:
    first, second = build_events("duplicate", module.EXAMPLES, event_type, source)
    assert first["body"]["event_id"] == second["body"]["event_id"]
    assert second["expect"] == (202, "duplicate")


@pytest.mark.contract
def test_late_event_time_is_in_the_past() -> None:
    [event] = build_events("late", mock_red.EXAMPLES, "finding.verified", "red")
    event_time = datetime.fromisoformat(event["body"]["event_time"].replace("Z", "+00:00"))
    age_min = (datetime.now(UTC) - event_time).total_seconds() / 60
    assert LATE_MINUTES - 1 < age_min < LATE_MINUTES + 1


@pytest.mark.contract
def test_each_run_gets_a_new_event_id() -> None:
    a = build_events("normal", mock_red.EXAMPLES, "finding.verified", "red")[0]["body"]["event_id"]
    b = build_events("normal", mock_red.EXAMPLES, "finding.verified", "red")[0]["body"]["event_id"]
    assert a != b


# ---------------------------------------------------------------- Part 2: mock GRC receiver

@pytest.fixture
def client():
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from mock_grc import app

    c = TestClient(app)
    c.post("/_mock/reset")
    return c


@pytest.mark.contract
@pytest.mark.parametrize("case", CASES, ids=_ids)
def test_mock_grc_answers_every_scenario_as_expected(client, case: tuple) -> None:
    module, event_type, source, _schema, scenario = case
    for event in build_events(scenario, module.EXAMPLES, event_type, source):
        resp = client.post(module.PATH, json=event["body"])
        assert (resp.status_code, resp.json()["status"]) == event["expect"]


@pytest.mark.contract
def test_malformed_red_event_is_dead_lettered_with_reason(client) -> None:
    [event] = build_events("malformed", mock_red.EXAMPLES, "finding.verified", "red")
    client.post(mock_red.PATH, json=event["body"])
    store = client.get("/_mock/received").json()
    assert store["accepted"] == []
    assert any("cwe_id" in err for err in store["dead_letter"][0]["errors"])


@pytest.mark.contract
def test_bare_finding_is_wrapped_as_external(client) -> None:
    resp = client.post("/api/v1/findings", json=load_example("valid", "finding_single"))
    assert resp.status_code == 202
    stored = client.get("/_mock/received").json()["accepted"][0]
    assert stored["source_system"] == "external"
    assert stored["event_type"] == "finding.verified"


def _finding_with_status(status: str) -> dict:
    payload = load_example("valid", "finding_single")
    payload["exploit_status"] = status
    return payload


@pytest.mark.contract
@pytest.mark.parametrize("status", ["unverified", "rejected", "inconclusive"])
@pytest.mark.parametrize("wrap", [False, True], ids=["bare", "envelope"])
def test_non_verified_finding_is_rejected_and_dead_lettered(client, status: str, wrap: bool) -> None:
    payload = _finding_with_status(status)
    body = make_envelope(payload, "finding.verified", "red") if wrap else payload
    resp = client.post("/api/v1/findings", json=body)
    assert resp.status_code == 422
    assert resp.json()["status"] == "rejected"
    reason = f"payload/exploit_status: GRC accepts only 'verified' findings, got '{status}' (SRS M01-04)"
    assert resp.json()["errors"] == [reason]
    store = client.get("/_mock/received").json()
    assert store["accepted"] == []
    assert store["dead_letter"][0]["errors"] == [reason]


@pytest.mark.contract
@pytest.mark.parametrize("wrap", [False, True], ids=["bare", "envelope"])
def test_verified_finding_is_still_accepted(client, wrap: bool) -> None:
    payload = _finding_with_status("verified")
    body = make_envelope(payload, "finding.verified", "red") if wrap else payload
    resp = client.post("/api/v1/findings", json=body)
    assert (resp.status_code, resp.json()["status"]) == (202, "accepted")
    assert client.get("/_mock/received").json()["dead_letter"] == []


@pytest.mark.contract
def test_incident_sent_to_findings_endpoint_is_rejected(client) -> None:
    resp = client.post("/api/v1/findings", json=load_example("valid", "envelope_incident"))
    assert resp.status_code == 422


@pytest.mark.contract
def test_broken_json_is_rejected_and_dead_lettered(client) -> None:
    resp = client.post("/api/v1/incidents", content=b"{not json")
    assert resp.status_code == 422
    assert len(client.get("/_mock/received").json()["dead_letter"]) == 1


@pytest.mark.contract
def test_asset_profile_is_served_and_filtered(client) -> None:
    full = client.get("/api/v1/assets/profile").json()
    assert validate(full, "asset_profile_response.schema.json") == []
    one = client.get("/api/v1/assets/profile", params={"asset_id": "AST-SHOP-WEB"}).json()
    assert [p["asset_id"] for p in one["profiles"]] == ["AST-SHOP-WEB"]
