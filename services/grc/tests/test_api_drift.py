"""GET /internal/v1/drift (A-06, M09-03): which controls a verified Red finding puts in doubt, for the CISO console."""
from __future__ import annotations

import copy
import json
import uuid

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from grc.mapping.controls import load_controls  # noqa: E402

pytestmark = pytest.mark.unit
EXAMPLES = find_contracts_dir() / "examples" / "valid"
FINDING = json.loads((EXAMPLES / "envelope_finding.json").read_text(encoding="utf-8"))     # verified, AST-MOBILE-API
URL = "/internal/v1/drift"
KEY = {"X-TRIAD-Key": "test-grc-key"}
RED, BLUE = {"X-TRIAD-Key": "test-red-key"}, {"X-TRIAD-Key": "test-blue-key"}           # set by conftest.py
CISO = KEY | {"X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}
CONTROLS = load_controls()


@pytest.fixture
def client(monkeypatch) -> TestClient:
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")
    return TestClient(create_app())


def send(client, finding_id: str | None = None, asset: str | None = None, at: str = "2026-12-15T10:02:05.500Z",
         status: int = 202) -> None:
    """Post one stored version of a finding. Each version is a new event with its own ID and time."""
    envelope = copy.deepcopy(FINDING)
    envelope |= {"event_id": str(uuid.uuid4()), "event_time": at, "event_type": "finding.updated"}
    if finding_id:
        envelope["payload"]["finding_id"] = envelope["correlation"]["finding_id"] = finding_id
    if asset:
        envelope["payload"]["target_asset"] = asset
    response = client.post("/api/v1/findings", json=envelope, headers=RED)
    assert response.status_code == status, response.text


def drift(client) -> dict:
    response = client.get(URL, headers=CISO)
    assert response.status_code == 200, response.text
    return response.json()


def test_no_finding_means_no_drift(client):
    assert drift(client) == {"flags": [], "clauses_in_doubt": {}, "verified_findings": 0}


def test_a_verified_finding_flags_the_claiming_controls_on_its_asset(client):
    send(client)
    body = drift(client)
    expected = {c.control_id for c in CONTROLS
                if "AST-MOBILE-API" in c.assets and c.status in ("implemented", "partial")}
    assert {f["control_id"] for f in body["flags"]} == expected and len(expected) == 17
    assert body["verified_findings"] == 1
    first = body["flags"][0]
    assert (first["asset_id"], first["finding_ids"]) == ("AST-MOBILE-API", ["FND-EXR-20261215-001-001"])
    names = {c.control_id: c.name for c in CONTROLS}
    assert all(f["control_name"] == names[f["control_id"]] for f in body["flags"])      # the catalog name, not the ID
    assert first["status"] in ("implemented", "partial") and "re-check it before relying on it" in first["reason"]
    assert first["refs"] == {fw: list(c) for fw, c in next(
        x for x in CONTROLS if x.control_id == first["control_id"]).refs.items()}        # clauses as lists in JSON


def test_planned_controls_are_not_flagged(client):
    send(client)
    planned = {c.control_id for c in CONTROLS if c.status == "planned"}
    assert planned and not planned & {f["control_id"] for f in drift(client)["flags"]}


def test_the_clauses_in_doubt_are_listed_per_framework(client):
    send(client)
    body = drift(client)
    expected: dict[str, set[str]] = {}
    for flag in body["flags"]:
        for framework, clauses in flag["refs"].items():
            expected.setdefault(framework, set()).update(clauses)
    assert body["clauses_in_doubt"] == {fw: sorted(c) for fw, c in sorted(expected.items())} and expected
    assert all(clauses == sorted(clauses) for clauses in body["clauses_in_doubt"].values())


def test_a_finding_on_another_asset_flags_that_assets_controls(client):
    send(client, finding_id="FND-SHOP", asset="AST-SHOP-WEB")
    flags = drift(client)["flags"]
    assert flags and {f["asset_id"] for f in flags} == {"AST-SHOP-WEB"}
    assert {f["control_id"] for f in flags} == {c.control_id for c in CONTROLS if "AST-SHOP-WEB" in c.assets
                                                and c.status in ("implemented", "partial")}


def test_two_findings_on_one_asset_are_both_named_on_each_flag(client):
    send(client)
    send(client, finding_id="FND-SECOND", at="2026-12-15T10:05:00.000Z")
    body = drift(client)
    assert body["verified_findings"] == 2 and len(body["flags"]) == 17                 # still one flag per control
    assert all(f["finding_ids"] == ["FND-EXR-20261215-001-001", "FND-SECOND"] for f in body["flags"])


def test_a_finding_that_is_not_verified_is_refused_and_flags_nothing(client):
    envelope = copy.deepcopy(FINDING)
    envelope["event_id"], envelope["payload"]["exploit_status"] = str(uuid.uuid4()), "unverified"
    assert client.post("/api/v1/findings", json=envelope, headers=RED).status_code == 422     # SRS M01-04
    assert drift(client) == {"flags": [], "clauses_in_doubt": {}, "verified_findings": 0}


def test_only_the_newest_version_of_a_finding_counts(client):
    send(client, at="2026-12-15T10:02:05.500Z")                                       # on AST-MOBILE-API
    send(client, asset="AST-SHOP-WEB", at="2026-12-15T10:30:00.000Z")                 # same finding, corrected later
    body = drift(client)
    assert {f["asset_id"] for f in body["flags"]} == {"AST-SHOP-WEB"} and body["verified_findings"] == 1


def test_an_older_version_arriving_late_does_not_replace_a_newer_one(client):
    send(client, asset="AST-SHOP-WEB", at="2026-12-15T10:30:00.000Z")
    send(client, at="2026-12-15T10:02:05.500Z")                                        # older, but sent later
    assert {f["asset_id"] for f in drift(client)["flags"]} == {"AST-SHOP-WEB"}


def test_the_answer_is_in_a_stable_order(client):
    send(client)
    flags = drift(client)["flags"]
    assert [(f["asset_id"], f["control_id"]) for f in flags] == sorted((f["asset_id"], f["control_id"]) for f in flags)


@pytest.mark.parametrize("headers,status", [({}, 401), ({"X-TRIAD-Key": "wrong"}, 401), (KEY, 401),
                                            (RED | {"X-TRIAD-User": "a.admin", "X-TRIAD-Role": "ciso"}, 403),
                                            (BLUE | {"X-TRIAD-User": "a.admin", "X-TRIAD-Role": "ciso"}, 403)],
                         ids=["no key", "wrong key", "no user and role", "red key", "blue key"])
def test_only_the_console_may_read_it(client, headers, status):
    assert client.get(URL, headers=headers).status_code == status
