"""The envelope's exercise_run_id must equal the payload's (Omar, review of PR 71; CONTRACTS.md section 3)."""
from __future__ import annotations

import copy
import json

import pytest
from grc.contracts import find_contracts_dir
from grc.intake import check_finding, check_incident


def example(name: str) -> dict:
    path = find_contracts_dir() / "examples" / "valid" / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.unit
@pytest.mark.parametrize("check,name", [(check_finding, "envelope_finding"), (check_incident, "envelope_incident")])
def test_different_run_ids_are_rejected(check, name):
    envelope = copy.deepcopy(example(name))
    envelope["exercise_run_id"] = "EXR-20261216-999"
    _, errors = check(envelope)
    assert errors == [f"exercise_run_id: envelope has 'EXR-20261216-999' but payload has "
                      f"'{envelope['payload']['exercise_run_id']}'; they must be equal"]


@pytest.mark.unit
@pytest.mark.parametrize("check,name", [(check_finding, "envelope_finding"), (check_incident, "envelope_incident")])
def test_equal_run_ids_pass(check, name):
    envelope = example(name)
    assert envelope["exercise_run_id"] == envelope["payload"]["exercise_run_id"]
    assert check(envelope)[1] == []


@pytest.mark.unit
def test_envelope_without_run_id_still_passes():
    envelope = example("envelope_finding")
    del envelope["exercise_run_id"]  # optional in the envelope (CONTRACTS.md section 3)
    assert check_finding(envelope)[1] == []


@pytest.mark.unit
def test_api_answers_422_and_dead_letters_a_mismatch(monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from grc.api.app import create_app
    from grc.store import MemoryStore

    store = MemoryStore()
    client = TestClient(create_app(store=store), headers={"X-TRIAD-Key": "test-red-key"})
    envelope = example("envelope_finding")
    envelope["exercise_run_id"] = "EXR-20261216-999"
    response = client.post("/api/v1/findings", json=envelope)
    assert response.status_code == 422
    assert response.json()["detail"][0].startswith("exercise_run_id: envelope has")
    assert store.accepted == {} and len(store.dead_letter) == 1
