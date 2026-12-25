"""STRIDE routes (A-05): the model proposes threats for an asset, the CISO decides on each. No real model."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.risk.treatment import MemoryAuditor  # noqa: E402

from triad_common.llm import LLMOutputError  # noqa: E402

pytestmark = pytest.mark.unit
URL = "/internal/v1/assets/AST-DC01/stride"
CISO = {"X-TRIAD-Key": "test-grc-key", "X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}
ADMIN = CISO | {"X-TRIAD-User": "admin", "X-TRIAD-Role": "admin"}
ANALYST = CISO | {"X-TRIAD-User": "s.analyst", "X-TRIAD-Role": "soc_analyst"}
WHY = "This asset holds every domain identity."


def threat(category="Spoofing", text="An attacker signs in with a stolen password."):
    return {"stride_category": category, "threat": text, "why_this_asset": WHY}


class Model:
    """Gives the next prepared answer; an exception is raised."""

    def __init__(self, *answers):
        self.answers, self.asked = list(answers), []

    def complete_json(self, **kwargs):
        self.asked.append(kwargs)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return SimpleNamespace(data={"threats": answer}, model="fake-model")


@pytest.fixture(autouse=True)
def grc_key(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")


def app(*answers, audit=None):
    model, audit = Model(*answers), audit or MemoryAuditor()
    return TestClient(create_app(llm_factory=lambda: model, auditor=audit)), model, audit


def read(client):
    return client.get(URL, headers=CISO).json()


def decide(client, pid="STR-AST-DC01-001", accept=True, note="", headers=CISO):
    return client.post(f"{URL}/{pid}/review", headers=headers, json={"accept": accept, "note": note})


def test_nothing_is_proposed_until_someone_asks():
    client, model, _ = app()
    assert (read(client)["status"], read(client)["proposals"], model.asked) == ("none", [], [])


def test_a_run_lists_the_threats_as_proposed():
    client, model, _ = app([threat(), threat("Tampering", "Group policy is changed by an attacker.")])
    assert client.post(URL, headers=CISO).status_code == 202
    body = read(client)
    assert body["status"] == "done" and body["started_by"] == "c.owner"
    assert [(p["proposal_id"], p["stride_category"], p["status"], p["proposed_by"]) for p in body["proposals"]] == [
        ("STR-AST-DC01-001", "Spoofing", "proposed", "llm:fake-model"),
        ("STR-AST-DC01-002", "Tampering", "proposed", "llm:fake-model")]
    assert model.asked[0]["data_class"] == "lab" and "AST-DC01" in model.asked[0]["user"]


def test_the_ciso_accepts_one_and_the_audit_log_names_them():
    client, _, audit = app([threat(), threat("Tampering", "Group policy is changed by an attacker.")])
    client.post(URL, headers=CISO)
    answer = decide(client)
    assert answer.status_code == 201 and answer.json()["status"] == "accepted"
    first, second = read(client)["proposals"]
    assert (first["status"], first["reviewed_by"], second["status"]) == ("accepted", "c.owner", "proposed")
    entry = audit.entries[-1]
    assert (entry["actor"], entry["action"], entry["target"]) == ("c.owner", "stride.threat_accepted",
                                                                  "STR-AST-DC01-001")


@pytest.mark.parametrize(("kwargs", "status"), [
    ({"headers": ADMIN}, 403), ({"headers": ANALYST}, 403), ({"accept": False, "note": "no"}, 422),
    ({"accept": False, "note": "   "}, 422), ({"note": "x" * 2001}, 422), ({"pid": "STR-AST-DC01-009"}, 404)])
def test_a_decision_that_breaks_a_rule_changes_nothing(kwargs, status):
    client, _, audit = app([threat()])
    client.post(URL, headers=CISO)
    assert decide(client, **kwargs).status_code == status
    assert read(client)["proposals"][0]["status"] == "proposed" and not audit.entries


def test_a_decision_is_made_once():
    client, _, _ = app([threat()])
    client.post(URL, headers=CISO)
    assert decide(client, accept=False, note="The register shows no such path.").status_code == 201
    assert decide(client).status_code == 409
    assert read(client)["proposals"][0]["status"] == "rejected"


def test_no_audit_entry_means_no_decision():
    class Broken(MemoryAuditor):
        def record(self, **kwargs):
            raise RuntimeError("audit log down")

    client, _, _ = app([threat()], audit=Broken())
    client.post(URL, headers=CISO)
    with pytest.raises(RuntimeError):
        decide(client)
    assert read(client)["proposals"][0]["status"] == "proposed"


def test_asking_again_keeps_decisions_and_replaces_what_nobody_decided():
    old, waiting = threat(), threat("Tampering", "Group policy is changed by an attacker.")
    new = threat("Denial of Service", "Sign-in requests flood the domain controller.")
    client, _, _ = app([old, waiting], [threat(text=old["threat"].upper()), new])
    client.post(URL, headers=CISO)
    decide(client)
    client.post(URL, headers=CISO)
    assert [(p["proposal_id"], p["stride_category"], p["status"]) for p in read(client)["proposals"]] == [
        ("STR-AST-DC01-001", "Spoofing", "accepted"), ("STR-AST-DC01-003", "Denial of Service", "proposed")]


def test_a_failed_model_call_keeps_the_earlier_threats():
    client, _, _ = app([threat()], LLMOutputError("fake: no valid output", "", 3))
    client.post(URL, headers=CISO)
    client.post(URL, headers=CISO)
    body = read(client)
    assert body["status"] == "failed" and "no valid output" in body["reason"] and len(body["proposals"]) == 1


def test_who_may_ask_and_about_what():
    client, model, _ = app([threat()])
    assert client.post(URL, headers=ANALYST).status_code == 403
    assert client.post(URL.replace("AST-DC01", "AST-NONE"), headers=CISO).status_code == 404
    assert client.get(URL.replace("AST-DC01", "AST-NONE"), headers=CISO).status_code == 404
    assert client.get(URL).status_code == 401 and not model.asked
    assert client.post(URL, headers=ADMIN).status_code == 202


def test_a_second_request_while_the_model_works_is_refused():
    from grc.api.stride import StrideStore

    store = StrideStore()
    assert store.start("AST-DC01", "c.owner") and not store.start("AST-DC01", "admin")
    assert store.start("AST-LNX-APP01", "c.owner")
