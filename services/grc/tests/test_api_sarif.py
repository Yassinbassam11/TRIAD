"""Tests for SARIF 2.1.0 on POST /api/v1/findings (A-02, SRS M01-04).

The SARIF logs are built with Red's own exporter (services/red/red/report/sarif.py, Y-10), so these tests also
check that what Red sends is what GRC reads.
"""
from __future__ import annotations

import copy
import json

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from grc.store import MemoryStore  # noqa: E402
from red.report.sarif import build_sarif  # noqa: E402

RED_HEADERS = {"X-TRIAD-Key": "test-red-key"}  # set as RED_API_KEY by conftest.py
URL = "/api/v1/findings"
SARIF = {"Content-Type": "application/sarif+json"}


def example(name: str) -> dict:
    path = find_contracts_dir() / "examples" / "valid" / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def post_sarif(client: TestClient, log: dict):
    return client.post(URL, content=json.dumps(log), headers=SARIF)


@pytest.fixture
def store() -> MemoryStore:
    return MemoryStore()


@pytest.fixture
def client(store) -> TestClient:
    return TestClient(create_app(store=store), headers=RED_HEADERS)


@pytest.mark.contract
def test_red_sarif_is_converted_and_accepted(client, store):
    response = post_sarif(client, build_sarif([example("finding_single")]))
    assert response.status_code == 202
    assert response.json() | {"finding_ids": None} == {"status": "accepted", "accepted": 1, "duplicates": 0,
                                                       "finding_ids": None}
    finding = next(iter(store.accepted.values()))["payload"]
    original = example("finding_single")
    for field in ("finding_id", "target_asset", "cwe_id", "cvss_vector", "mitre_technique_id"):
        assert finding[field] == original[field]
    assert original["verified_poc"]["oracle"] in finding["verified_poc"]


@pytest.mark.unit
def test_same_sarif_twice_is_a_duplicate(client, store):
    log = build_sarif([example("finding_single")])
    post_sarif(client, log)
    body = post_sarif(client, log).json()
    assert (body["status"], body["accepted"], body["duplicates"]) == ("duplicate", 0, 1)
    assert len(store.accepted) == 1


@pytest.mark.unit
def test_one_bad_result_rejects_the_whole_log(client, store):
    bad = copy.deepcopy(example("finding_single"))
    bad["finding_id"] = bad["finding_id"] + "-X"
    bad["exploit_status"] = "unverified"
    response = post_sarif(client, build_sarif([example("finding_single"), bad]))
    assert response.status_code == 422
    assert response.json()["detail"][0].startswith("results/1/payload/exploit_status")
    assert store.accepted == {}  # nothing imported: all or nothing


@pytest.mark.contract
def test_chain_becomes_chain_steps_when_steps_name_domain_and_oracle(client, store):
    log = build_sarif([example("finding_chain")])
    steps = example("finding_chain")["chain_steps"]
    # Red's exporter writes step_index and verdict per step; the contract also needs domain and oracle.
    for loc, step in zip(log["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"], steps,
                         strict=True):
        loc["state"]["domain"] = {"kind": "string", "value": step["domain"]}
        loc["state"]["oracle"] = {"kind": "string", "value": step["oracle"]}
    assert post_sarif(client, log).status_code == 202
    stored = next(iter(store.accepted.values()))["payload"]["chain_steps"]
    assert [(s["step_index"], s["domain"], s["verdict"]) for s in stored] == \
           [(s["step_index"], s["domain"], s["verdict"]) for s in steps]


def chain_sarif_with_step_missing_domain() -> dict:
    """A SARIF log built by hand (not with Red's exporter, which now always writes domain, PR #68) from the
    contract's finding_chain example. Every chain step carries its fields in `state`, but step 2 has no domain."""
    finding = example("finding_chain")
    locations = []
    for step in finding["chain_steps"]:
        state = {
            "step_index": {"kind": "integer", "value": str(step["step_index"])},
            "domain": {"kind": "string", "value": step["domain"]},
            "oracle": {"kind": "string", "value": step["oracle"]},
            "verdict": {"kind": "string", "value": step["verdict"]},
        }
        if step["step_index"] == 2:
            del state["domain"]
        locations.append({
            "location": {"message": {"text": step["action"]},
                         "physicalLocation": {"artifactLocation": {"uri": step.get("target_asset", "")}}},
            "state": state,
        })
    properties = {field: finding[field] for field in ("finding_id", "exercise_run_id", "stride_category",
                                                      "mitre_technique_id", "cvss_vector", "exploit_status")}
    properties["oracle"] = finding["verified_poc"]["oracle"]
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "hand-built"}}, "results": [{
        "ruleId": finding["cwe_id"], "level": "error", "message": {"text": finding["title"]},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": finding["target_asset"]}}}],
        "properties": properties,
        "codeFlows": [{"threadFlows": [{"locations": locations}]}],
    }]}]}


@pytest.mark.unit
def test_chain_step_without_domain_is_rejected_not_guessed(client):
    response = post_sarif(client, chain_sarif_with_step_missing_domain())
    assert response.status_code == 422
    assert any("chain_steps" in e and "domain" in e for e in response.json()["detail"])


@pytest.mark.unit
def test_not_sarif_2_1_0_is_rejected(client, store):
    response = post_sarif(client, {"version": "2.0.0", "runs": []})
    assert response.status_code == 422
    assert "SARIF 2.1.0" in response.json()["detail"][0]
    assert len(store.dead_letter) == 1


@pytest.mark.unit
def test_bare_finding_resent_is_a_duplicate_by_finding_id(client, store):
    # A bare finding gets a new random event_id each time, so only the finding_id shows it is a retry.
    client.post(URL, json=example("finding_single"))
    response = client.post(URL, json=example("finding_single"))
    assert response.json()["status"] == "duplicate"
    assert len(store.accepted) == 1
