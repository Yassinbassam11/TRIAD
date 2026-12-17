"""G-09 part 1: duplicate, malformed and late events INSIDE a full Purple run.

Each test runs scripts/purple_run.py's standalone run (real GRC code, fresh MemoryStore, fake keys; Red and Blue are
stand-ins) and replaces its `post` function to inject the fault at the point where the run sends that event.

Already covered on single requests, not repeated here.

Duplicate
    test_same_event_twice_is_a_duplicate
    test_same_incident_opened_twice_is_a_duplicate
    test_a_duplicate_event_does_not_change_risk_twice

Malformed
    test_broken_json_is_rejected
    test_malformed_sarif_result_is_422_and_dead_lettered
    test_invalid_utf8_is_422_and_dead_lettered
    test_schema_invalid_finding_gets_422

Late
    test_arrival_order_does_not_change_the_result
    test_a_late_older_containment_never_hides_a_newer_proof
    test_late_events_keep_their_own_time
"""

import copy
import importlib.util
import uuid
from pathlib import Path

import pytest

pytest.importorskip("fastapi")  # from services/grc/requirements.txt

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("purple_run", ROOT / "scripts" / "purple_run.py")
purple_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(purple_run)

pytestmark = pytest.mark.unit

RUN_ID = "EXR-20261217-FAULT1"
REAL_POST = purple_run.post
RISK = "RSK-MOBILE-API-001"  # the risk of the example asset AST-MOBILE-API; its estimate is 4
IN_ORDER_CHANGES = [("inherent", 4, 5), ("residual", 4, 5), ("residual", 5, 4)]  # finding, finding, incident


def history(client) -> list[tuple[str, int, int]]:
    """Every live risk change GRC has made, oldest first."""
    return [(c.field, c.before, c.after) for c in client.app.state.live.history]


def final_risk(client) -> tuple[int, int]:
    live = client.app.state.live.state[RISK]
    return live.inherent, live.residual


def run(monkeypatch, fake_post) -> dict:
    monkeypatch.setattr(purple_run, "post", fake_post)
    return purple_run.run_scenario(RUN_ID)


def statuses(report: dict) -> dict[str, str]:
    return {s["step"]: s["status"] for s in report["steps"]}


def test_duplicate_finding_and_incident_are_answered_duplicate_and_change_nothing(monkeypatch):
    answers, seen = [], {}

    def send_twice(client, name, path, key, event):
        result = REAL_POST(client, name, path, key, event)
        again = client.post(path, json=event, headers={"X-TRIAD-Key": key})
        answers.append((name, again.status_code, again.json()["status"]))
        seen["history"], seen["stored"] = history(client), len(client.app.state.store.events())
        return result

    report = run(monkeypatch, send_twice)
    assert answers == [("finding", 202, "duplicate"), ("incident contained", 202, "duplicate")]
    assert seen == {"history": IN_ORDER_CHANGES, "stored": 2}
    assert report["counts"]["FAIL"] == 0


def test_bad_incident_mid_run_is_rejected_and_valid_records_stay_linked(monkeypatch):
    seen = {}

    def bad_incident_first(client, name, path, key, event):
        if name == "incident contained":
            bad = copy.deepcopy(event)
            bad["event_id"] = str(uuid.uuid4())
            bad["payload"]["containment_action"] = "reboot_everything"  # not in the contract's list
            before = history(client)
            answer = client.post(path, json=bad, headers={"X-TRIAD-Key": key})
            letters = client.app.state.store.dead_letter
            seen["answer"] = (answer.status_code, answer.json()["status"])
            seen["unchanged"] = history(client) == before and len(client.app.state.store.events()) == 1
            seen["dead_letter"] = [(d["path"], "containment_action" in " ".join(d["errors"])) for d in letters]
        result = REAL_POST(client, name, path, key, event)
        seen["run_ids"] = [e["payload"]["exercise_run_id"] for e in client.app.state.store.events()]
        return result

    report = run(monkeypatch, bad_incident_first)
    assert seen["answer"] == (422, "rejected")
    assert seen["unchanged"]
    assert seen["dead_letter"] == [("/api/v1/incidents", True)]
    assert seen["run_ids"] == [RUN_ID, RUN_ID]  # the finding, then the valid incident
    assert {c["source_id"] for c in report["risk_changes"]} == {report["finding_id"], report["incident_id"]}
    assert report["counts"]["FAIL"] == 0


def test_incident_before_its_finding_gives_the_same_final_risk_but_a_shorter_history(monkeypatch):
    """ACTUAL BEHAVIOUR, DIFFERS FROM docs/TESTING.md F3 ("pending correlation, then linked").

    GRC accepts an incident whose finding it has not seen. It keeps no pending state and does not link the two.
    The final risk values equal the in-order run, but the incident changes no value when it arrives first, so the
    risk history never names it, and the runner's 'risk update' step reports FAIL for this order.
    """
    held, seen = [], {}

    def incident_first(client, name, path, key, event):
        if name == "finding":
            held.append((client, name, path, key, event))
            return {"step": name, "status": "STAND-IN", "detail": "held back until after the incident"}
        seen["incident"] = REAL_POST(client, name, path, key, event)["status"]
        seen["after_incident"] = (history(client), final_risk(client))
        seen["finding"] = REAL_POST(*held[0])["status"]
        first, second = client.app.state.store.events()
        seen["order"] = [first["event_type"], second["event_type"]]
        seen["own_times"] = [e["event_time"] for e in (first, second)] == [
            event["payload"]["contained_at"], held[0][4]["payload"]["verified_at"]]
        seen["received_later"] = all(e["received_time"] > e["event_time"] for e in (first, second))
        seen["final"] = final_risk(client)
        return {"step": name, "status": seen["incident"], "detail": "sent before its finding"}

    report = run(monkeypatch, incident_first)
    assert (seen["incident"], seen["finding"]) == ("STAND-IN", "STAND-IN")  # both 202 accepted
    assert seen["order"] == ["incident.opened", "finding.verified"]
    assert seen["own_times"] and seen["received_later"]  # late events keep the producer's time
    assert seen["after_incident"] == ([], (4, 4))
    assert seen["final"] == (5, 4)  # the same values as in order
    assert [(c["field"], c["before"], c["after"]) for c in report["risk_changes"]] == [("inherent", 4, 5)]
    assert {c["source_id"] for c in report["risk_changes"]} == {report["finding_id"]}  # incident not named
    assert statuses(report)["risk update"] == "FAIL"


def test_the_in_order_run_that_the_fault_cases_are_compared_with(monkeypatch):
    seen = {}

    def watch(client, name, path, key, event):
        result = REAL_POST(client, name, path, key, event)
        seen["history"], seen["final"] = history(client), final_risk(client)
        return result

    run(monkeypatch, watch)
    assert seen == {"history": IN_ORDER_CHANGES, "final": (5, 4)}
