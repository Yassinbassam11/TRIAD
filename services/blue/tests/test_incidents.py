"""O-06: incidents. The first half needs nothing. The second half runs the real detector, gate and blue-soar runner on a
real Postgres, with a fake firewall; with GRC's requirements installed, also Ahmed's real GRC API."""

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from blue.gate.explanation import build as why
from blue.incidents.api import check_finding, create_app
from blue.incidents.contracts import errors_in
from blue.incidents.manager import Database, Manager
from blue.incidents.record import Facts, build
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[3]
T0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
RUN = "EXR-20261220-AD01"
ENVELOPE = json.loads((ROOT / "contracts/examples/valid/envelope_finding.json").read_text(encoding="utf-8"))
unit = pytest.mark.unit


def at(seconds):
    return T0 + timedelta(seconds=seconds)


def detection(rule, technique, first, raised, severity="critical", confidence=0.85, **more):
    return {"detection_id": f"DET-{rule}", "rule_id": rule, "mitre_technique_id": technique, "severity": severity,
            "confidence": confidence, "asset_id": "AST-DC01", "first_event_at": at(first), "last_event_at": at(first),
            "detected_at": at(raised), "evidence_event_ids": [f"EVT-{rule}"],
            "explanation": why(f"{rule} matched", [f"EVT-{rule}"], rule_id=rule), **more}


SPRAY = detection("WIN-SPRAY-001", "T1110.003", 2, 8)
TICKET = detection("WIN-KERB-001", "T1558.003", 50, 54)
CHAIN = detection("WIN-CHAIN-001", "T1558.003", 2, 54, confidence=0.95)


def step(action_id, status, seconds, kind="block_ip"):
    return {"action_id": action_id, "status": status, "kind": kind, "logged_at": at(seconds)}


def decision(status, action_id=None, seconds=9, **more):
    return {"decision_id": f"DEC-{seconds}", "status": status, "reason": "tier 1", "stale_context": False,
            "asset_tier": 1, "proposed_action": "block_ip", "action_id": action_id, "created_at": at(seconds),
            "decided_by": None, "decided_at": None, "comment": "", **more}


def incident(**facts):
    document = build(Facts("INC-1", RUN, facts.pop("detections", [SPRAY, TICKET, CHAIN]), **facts))
    assert errors_in(document, "incident.schema.json") == []        # every state must meet the contract
    return document


# ---- the record
@unit
def test_several_alerts_become_one_incident_led_by_the_strongest():
    doc = incident()
    assert (doc["mitre_technique_id"], doc["related_technique_ids"]) == ("T1558.003", ["T1110.003"])
    assert doc["explanation"]["rule_id"] == "WIN-CHAIN-001" and len(doc["explanation"]["evidence_event_ids"]) == 3
    assert (doc["status"], doc["residual_status"], doc["containment_action"]) == ("open", "open", "none")
    assert (doc["mttd_sec"], doc["mttc_sec"], doc["mttr_sec"]) == (6.0, None, None)


@unit
def test_mttd_counts_from_the_run_marker_when_there_is_one():
    assert incident(run_started_at=at(0))["mttd_sec"] == 8.0
    assert incident(run_started_at=at(9))["mttd_sec"] == 0.0          # clocks a little apart: never negative


@unit
def test_contained_after_approval_then_recovered():
    answered = decision("approved", "ACT-1", decided_by="s.analyst", decided_at=at(60), comment="confirmed")
    held = [step("ACT-1", "running", 61), step("ACT-1", "contained", 62)]
    doc = incident(decisions=[answered], steps=held)
    assert (doc["status"], doc["residual_status"], doc["containment_action"]) == ("contained", "contained", "block_ip")
    assert doc["mttc_sec"] == 54.0 and doc["contained_at"] == "2026-12-20T10:01:02.000Z"
    assert doc["approval"]["approved_by"] == "s.analyst" and doc["gate"]["decision"] == "approval"
    doc = incident(decisions=[answered], steps=[*held, step("ACT-1", "rolled_back", 1862)])
    assert (doc["status"], doc["residual_status"], doc["mttr_sec"]) == ("recovered", "monitoring", 1854.0)


@unit
def test_two_actions_are_recovered_only_when_both_are_undone():
    steps = [step("ACT-1", "contained", 20), step("ACT-2", "contained", 30, "disable_account"),
             step("ACT-1", "rolled_back", 100)]
    assert incident(steps=steps)["residual_status"] == "contained"
    assert incident(steps=[*steps, step("ACT-2", "rolled_back", 200)])["mttr_sec"] == 192.0


@unit
@pytest.mark.parametrize("status", ["dry_run", "denied"])
def test_an_action_that_changed_nothing_is_not_containment(status):
    doc = incident(steps=[step("ACT-1", status, 20)], decisions=[decision("auto", "ACT-1")])
    assert (doc["containment_action"], doc["residual_status"], doc["mttc_sec"]) == ("none", "open", None)
    assert doc["approval"] == {"required": False}


@unit
def test_failed_containment_and_rejection():
    doc = incident(steps=[step("ACT-1", "failed_containment", 20)])
    assert (doc["residual_status"], doc["mttc_sec"]) == ("failed_containment", None)
    no = decision("rejected", decided_by="s.analyst", decided_at=at(60), comment="false alarm")
    assert incident(decisions=[no])["status"] == "triaged"
    waiting = incident(decisions=[no, decision("pending", seconds=5)])            # one that waits comes first
    assert waiting["approval"]["decision"] == "pending"


@unit
def test_virtual_patch_and_brief():
    patch = {"poc_blocked": True, "finished_at": at(300), "approved_by": "s.analyst",
             "validation": {"finding_id": "FND-1", "poc_blocked": True}}
    brief = {"lines": [{"text": "One."}, {"text": "Two."}], "provenance": "ai_generated"}
    doc = incident(findings=[{"finding_id": "FND-1"}], patch=patch, triage=brief)
    assert (doc["containment_action"], doc["mttc_sec"]) == ("virtual_patch", 292.0)
    assert doc["approval"]["approved_by"] == "s.analyst" and doc["virtual_patch_validation"]["poc_blocked"]
    assert doc["narrative"] == {"text": "One.\nTwo.", "provenance": "ai_generated"}
    assert doc["related_finding_ids"] == ["FND-1"]


@unit
@pytest.mark.parametrize("patched_at, mttc", [(-3600, None), (5.9, None), (6, 0.0), (7, 0.0), (9, 1.0)])
def test_a_patch_made_before_the_alert_has_no_response_time(patched_at, mttc):
    patch = {"poc_blocked": True, "finished_at": at(patched_at), "approved_by": "s.analyst",
             "validation": {"finding_id": "FND-1", "poc_blocked": True}}
    doc = incident(findings=[{"finding_id": "FND-1"}], patch=patch)          # the first alert is at 8 s
    assert (doc["mttc_sec"], doc["status"]) == (mttc, "contained")
    assert doc["contained_at"] < doc["detected_at"] or mttc is not None


def patch_row(blocked=True, kept=True, removed=None):
    """A row of blue.virtual_patches: poc_blocked there means "blocked and kept"."""
    return {"poc_blocked": blocked and kept, "finished_at": at(300), "approved_by": "s.analyst",
            "removed_at": removed and at(removed), "validation": {"finding_id": "FND-1", "poc_blocked": blocked}}


@unit
@pytest.mark.parametrize("patch, residual, status, proof", [
    (patch_row(), "contained", "contained", True),
    (patch_row(blocked=False, kept=False), "open", "open", False),       # the replay really was not blocked
    (patch_row(kept=False), "open", "open", None),                       # blocked, but it also broke normal requests
    (patch_row(removed=900), "monitoring", "recovered", None),
])
def test_a_patch_that_is_gone_proves_nothing(patch, residual, status, proof):
    doc = incident(findings=[{"finding_id": "FND-1"}], patch=patch)
    assert (doc["residual_status"], doc["status"]) == (residual, status)
    assert doc.get("virtual_patch_validation", {}).get("poc_blocked") is proof
    assert doc["mttr_sec"] == (892.0 if status == "recovered" else None)


@unit
def test_monitoring_only_when_neither_the_block_nor_the_patch_holds():
    block = [step("ACT-1", "contained", 20), step("ACT-1", "rolled_back", 1820)]
    held = incident(steps=block, patch=patch_row())
    assert (held["residual_status"], held["mttr_sec"], held["mttc_sec"]) == ("contained", None, 12.0)
    gone = incident(steps=block, patch=patch_row(removed=2000))
    assert (gone["residual_status"], gone["recovered_at"]) == ("monitoring", "2026-12-20T10:33:20.000Z")
    never_kept = incident(steps=block, patch=patch_row(kept=False))
    assert never_kept["residual_status"] == "monitoring"


@unit
def test_findings_are_checked_against_the_contract():
    assert check_finding(ENVELOPE)[1] == []
    assert check_finding(ENVELOPE["payload"])[0]["source_system"] == "external"          # bare finding from a peer
    assert check_finding({**ENVELOPE, "event_type": "incident.opened"})[1]
    assert check_finding({**ENVELOPE, "exercise_run_id": "EXR-20261215-999"})[1]
    assert check_finding({**ENVELOPE, "payload": {}})[1] and check_finding([])[1] and check_finding({"payload": 1})[1]


# ---- the whole chain on a real database
needs_db = [pytest.mark.integration,
            pytest.mark.skipif(not os.environ.get("BLUE_DATABASE_URL"), reason="needs BLUE_DATABASE_URL")]
KEYS = {"RED": {"X-TRIAD-Key": "red-key"}, "BLUE": {"X-TRIAD-Key": "blue-key"},
        "CONSOLE": {"X-TRIAD-Key": "console-key", "X-TRIAD-User": "s.analyst", "X-TRIAD-Role": "soc_analyst"}}


class Neighbours(httpx.BaseTransport):
    """Sends the manager's requests to the real gate app and to a GRC. `down` = names that do not answer."""

    def __init__(self, gate: TestClient, grc):
        self.apps, self.down, self.sent, self.lose_reply = {"gate": gate, "grc": grc}, set(), [], False

    def handle_request(self, request):
        name = request.url.host
        if name in self.down:
            raise httpx.ConnectError("refused", request=request)
        body = json.loads(request.read())
        self.sent.append((name, body))
        key = {"X-TRIAD-Key": request.headers["x-triad-key"]}
        reply = self.apps[name].post(request.url.path, json=body, headers=key)
        if self.lose_reply and name == "grc":
            raise httpx.ReadTimeout("lost", request=request)
        return httpx.Response(reply.status_code, content=reply.content, headers=dict(reply.headers))

    def to_grc(self):
        return [b for name, b in self.sent if name == "grc"]


class FakeGrc:
    """Accepts what meets the contract, like the real one, and drops an event_id it has seen."""

    def __init__(self):
        self.events, self.answer = {}, None

    def post(self, path, json, headers):       # noqa: A002
        if self.answer:
            return self.answer
        assert path == "/api/v1/incidents" and headers["X-TRIAD-Key"] == "blue-key"
        assert errors_in(json, "envelope.schema.json") + errors_in(json["payload"], "incident.schema.json") == []
        new = json["event_id"] not in self.events
        self.events[json["event_id"]] = json
        return httpx.Response(202, json={"status": "accepted" if new else "duplicate"})


class Lab:
    def __init__(self, grc=None):
        import ipaddress

        import psycopg
        from blue.detect.worker import Detector
        from blue.gate.api import Keys
        from blue.gate.api import create_app as gate_app
        from blue.gate.policy import GateConfig
        from blue.gate.soar_client import SoarClient
        from blue.gate.store import PostgresDecisions
        from blue.normalize.worker import CREATE_TABLES
        from blue.soar.api import ProtectedAssets, Settings
        from blue.soar.api import create_app as soar_app
        from blue.soar.runner import PostgresActionLog
        from blue.triage.worker import CREATE_TABLE as TRIAGE
        from test_soar import FakeOpnsense, opnsense
        self.url, self.clock = os.environ["BLUE_DATABASE_URL"], 0.0
        with psycopg.connect(self.url) as conn:
            conn.execute("DROP TABLE IF EXISTS blue.events, blue.detections, blue.detector_state, blue.decisions, "
                         "blue.soar_actions, blue.triage, blue.incidents, blue.red_findings, blue.virtual_patches")
            conn.execute(CREATE_TABLES)
            conn.execute(TRIAGE)
        self.database = Database(self.url)
        self.database.create_tables()
        self.detector = Detector()
        self.detector.create_tables()
        assets = ProtectedAssets(lambda: {"profiles": []})
        self.soar = TestClient(soar_app({"opnsense": opnsense(FakeOpnsense())}, PostgresActionLog(), assets,
                                        Settings(api_key="soar-key", allow_execute=True)))

        class ToSoar(httpx.BaseTransport):
            def handle_request(_, request):    # noqa: N805
                r = self.soar.post(request.url.path, json=json.loads(request.read()),
                                   headers={"X-SOAR-Key": "soar-key"})
                return httpx.Response(r.status_code, content=r.content)

        config = GateConfig(auto_block_sources=(ipaddress.ip_network("10.10.30.0/24"),))
        adapters = {"block_ip": "opnsense", "disable_account": "opnsense"}
        client = SoarClient("http://soar", "soar-key", adapters, ToSoar())
        self.gate = TestClient(gate_app(PostgresDecisions(), client, assets, config, Keys("blue-key", "console-key"),
                                        lambda **_: None))
        self.grc = grc or FakeGrc()
        self.net = Neighbours(self.gate, self.grc)
        self.new_manager()
        self.api = TestClient(create_app(self.database, "red-key", "blue-key"))
        self.raw_id = 0

    def new_manager(self):
        self.manager = Manager(self.database, "http://gate", "http://grc", "blue-key", self.net, lambda: self.clock)

    def logs(self, events):
        from psycopg.types.json import Jsonb
        with self.database.connect() as conn:
            for e in events:
                self.raw_id += 1
                conn.execute("INSERT INTO blue.events VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING", (
                    e["event_id"], self.raw_id, e["timestamp_utc"], e["source"], e["host_id"], e.get("asset_id"),
                    Jsonb(e)))
        self.detector.run_once()

    def run(self, times=1):
        for _ in range(times):
            self.clock += 60
            self.manager.run_once()

    def incidents(self):
        with self.database.connect() as conn:
            return conn.execute("SELECT * FROM blue.incidents ORDER BY incident_id").fetchall()

    def dead(self):
        with self.database.connect() as conn:
            return conn.execute("SELECT * FROM blue.dead_letter WHERE consumer = 'grc-incidents'").fetchall()


@pytest.fixture
def lab():
    lab = Lab()
    with lab.database.connect() as conn:
        conn.execute("DELETE FROM blue.dead_letter")
    return lab


def linux_run(run_id="EXR-20261220-LNX01"):
    from test_detect import linux_attack, marker
    return [marker(-1, "start", run_id), *linux_attack(), marker(40, "end", run_id)]


class TestChain:
    pytestmark = needs_db

    def test_linux_attack_is_blocked_automatically_and_reported(self, lab):
        """Tier 3 asset, attacker on the attack segment, confidence 0.90: the one case the gate may do alone."""
        lab.logs(linux_run())
        lab.run()
        opened = lab.net.to_grc()[-1]
        doc = opened["payload"]
        assert opened["event_type"] == "incident.opened" and doc["incident_id"] == "INC-EXR-20261220-LNX01-01"
        assert (doc["containment_action"], doc["residual_status"]) == ("block_ip", "contained")
        assert doc["gate"]["decision"] == "auto" and doc["mttc_sec"] is not None
        assert doc["first_attack_event_at"] == "2026-12-20T09:59:59.000Z"
        assert len([1 for name, _ in lab.net.sent if name == "gate"]) == 1       # both rules want the same block: once
        before = len(lab.net.sent)
        lab.run(3)
        assert len(lab.net.sent) == before                                       # nothing new: nothing is sent

    def test_ad_attack_waits_for_the_analyst_then_updates_grc(self, lab):
        from test_detect import ad_attack, marker
        lab.logs([marker(-1, "start"), *ad_attack(), marker(60, "end")])
        lab.run()
        assert [i["incident_id"] for i in lab.incidents()] == ["INC-EXR-20261220-AD01-01"]
        first = lab.net.to_grc()[-1]["payload"]
        assert first["approval"]["decision"] == "pending" and first["related_technique_ids"] == ["T1110.003"]
        queue = lab.gate.get("/api/v1/approvals", headers=KEYS["CONSOLE"]).json()
        assert {(q["proposed_action"], q["target"], q["incident_id"]) for q in queue} == {
            ("block_ip", "10.10.30.50", first["incident_id"]), ("disable_account", "helpdesk01", first["incident_id"])}
        block = next(q for q in queue if q["proposed_action"] == "block_ip")
        yes = {"approver": "s.analyst", "decision": "approved", "comment": "confirmed"}
        lab.gate.post(f"/api/v1/approvals/{block['decision_id']}", json=yes, headers=KEYS["CONSOLE"])
        lab.run()
        update = lab.net.to_grc()[-1]
        assert update["event_type"] == "incident.updated" and update["payload"]["residual_status"] == "contained"
        assert update["payload"]["approval"]["approved_by"] == "s.analyst"
        action = update["payload"]["containment_action"], block["decision_id"]
        assert action == ("block_ip", update["payload"]["approval"]["decision_id"])
        with lab.database.connect() as conn:
            action_id = conn.execute("SELECT action_id FROM blue.soar_actions WHERE status = 'contained'").fetchone()
        lab.soar.post(f"/soar/v1/actions/{action_id['action_id']}/rollback", headers={"X-SOAR-Key": "soar-key"},
                      json={"requested_by": "s.analyst", "reason": "over"})
        lab.run()
        assert lab.net.to_grc()[-1]["payload"]["status"] == "recovered"

    def test_grc_down_keeps_one_event_and_its_id_across_a_restart(self, lab):
        lab.net.down.add("grc")
        lab.logs(linux_run())
        lab.run(3)
        waiting = lab.incidents()[0]["unsent"]
        lab.new_manager()                                 # the service restarts
        lab.net.down.clear()
        lab.run()
        assert lab.net.to_grc()[0]["event_id"] == waiting["event_id"] and lab.dead() == []
        assert lab.incidents()[0]["known_to_grc"] and lab.incidents()[0]["unsent"] is None

    def test_a_lost_answer_is_repeated_with_the_same_id(self, lab):
        lab.net.lose_reply = True
        lab.logs(linux_run())
        lab.run(2)
        lab.net.lose_reply = False
        lab.run()
        assert len({e["event_id"] for e in lab.net.to_grc()}) == 1 and len(lab.grc.events) == 1

    def test_a_refused_incident_goes_to_the_dead_letter_and_is_not_repeated(self, lab):
        lab.grc.answer = httpx.Response(422, json={"detail": ["no"]})
        lab.logs(linux_run())
        lab.run(3)
        assert len(lab.net.to_grc()) == 1 and "422" in lab.dead()[0]["reason"]

    def test_gate_down_does_not_stop_the_report_and_is_asked_later(self, lab):
        lab.net.down.add("gate")
        lab.logs(linux_run())
        lab.run()
        assert lab.net.to_grc()[-1]["payload"]["residual_status"] == "open"
        lab.net.down.clear()
        lab.run()
        assert lab.net.to_grc()[-1]["payload"]["residual_status"] == "contained"

    def test_alerts_outside_a_run_are_reported_as_live(self, lab):
        from test_detect import linux_attack
        lab.logs(linux_attack())
        lab.logs(linux_attack(600))
        lab.logs(linux_attack(7200))
        lab.run()
        assert [i["incident_id"] for i in lab.incidents()] == ["INC-20261220-01", "INC-20261220-02"]
        assert lab.incidents()[0]["incident"]["containment_action"] == "block_ip"
        sent = lab.net.to_grc()
        assert {e["payload"]["incident_id"] for e in sent} == {"INC-20261220-01", "INC-20261220-02"}
        assert {e["exercise_run_id"] for e in sent} == {e["payload"]["exercise_run_id"] for e in sent} == {
            "EXR-20261220-LIVE"}
        first = sent[0]["payload"]
        assert first["first_attack_event_at"].startswith("2026-12-20T") and first["related_finding_ids"] == []
        lab.run(2)
        assert len(lab.net.to_grc()) == len(sent) and lab.dead() == []            # nothing new, so nothing sent

    def test_an_old_live_incident_without_a_run_id_is_not_sent(self, lab):
        """Rows written before LIVE existed: too old to be built again, and not valid for GRC."""
        lab.manager.db.create_tables()
        with lab.database.connect() as conn:
            conn.execute("INSERT INTO blue.incidents (incident_id, created_at, last_event_at, incident) VALUES "
                         "('INC-20261201-01', '2026-12-01', '2026-12-01', '{\"exercise_run_id\": \"\"}')")
        lab.run()
        assert lab.net.to_grc() == [] and lab.dead() == []

    def test_a_web_attack_is_linked_to_reds_finding_and_the_virtual_patch(self, lab):
        run = ENVELOPE["exercise_run_id"]
        event = {"event_id": "EVT-web-1", "timestamp_utc": "2026-12-15T10:02:03.000Z", "source": "web_proxy",
                 "host_id": "crapi-web", "asset_id": "AST-MOBILE-API", "criticality_tier": 2, "stale_context": False,
                 "action": "waf_alert", "mitre_hint": "T1190", "src_ip": "172.30.0.1", "raw_log": "x",
                 "labels": {"exercise_run_id": run}}
        lab.logs([event])
        lab.run()
        assert lab.net.to_grc()[-1]["payload"]["related_finding_ids"] == []
        send = {"json": ENVELOPE, "headers": KEYS["RED"]}
        answers = [lab.api.post("/api/v1/findings", **send).json()["status"] for _ in range(2)]
        assert answers == ["accepted", "duplicate"]
        lab.run()
        doc = lab.net.to_grc()[-1]["payload"]
        finding = ENVELOPE["payload"]["finding_id"]
        assert (doc["exercise_run_id"], doc["related_finding_ids"], doc["severity"]) == (run, [finding], "critical")
        evidence = {"approved_by": "s.analyst", "finished_at": "2030-01-01T00:00:00.000Z", "rolled_back": False,
                    "virtual_patch_validation": {"finding_id": finding, "poc_blocked": True, "evidence_refs": ["a"]}}
        assert lab.api.post("/internal/v1/virtual-patches", json=evidence, headers=KEYS["BLUE"]).status_code == 200
        lab.run()
        assert lab.net.to_grc()[-1]["payload"]["containment_action"] == "virtual_patch"
        url = f"/internal/v1/virtual-patches/{finding}"
        assert lab.api.delete(url, headers=KEYS["RED"]).status_code == 403
        assert lab.api.delete(url + "-other", headers=KEYS["BLUE"]).status_code == 404
        first, again = (lab.api.delete(url, headers=KEYS["BLUE"]).json() for _ in range(2))
        assert first == again
        lab.run()
        doc = lab.net.to_grc()[-1]["payload"]
        assert doc["residual_status"] == "monitoring" and "virtual_patch_validation" not in doc
        lab.api.post("/internal/v1/virtual-patches", json=evidence, headers=KEYS["BLUE"])         # applied again
        lab.run()
        assert lab.net.to_grc()[-1]["payload"]["virtual_patch_validation"]["poc_blocked"] is True

    def test_an_incident_without_its_alerts_is_left_alone(self, lab):
        lab.logs(linux_run())
        lab.run()
        before = lab.incidents()
        with lab.database.connect() as conn:
            conn.execute("DELETE FROM blue.detections")
        lab.run(2)
        assert lab.incidents() == before

    def test_findings_api_answers(self, lab):
        post = lab.api.post
        assert post("/api/v1/findings", json=ENVELOPE).status_code == 401
        assert post("/api/v1/findings", json=ENVELOPE, headers=KEYS["BLUE"]).status_code == 403
        assert post("/internal/v1/virtual-patches", json={}, headers=KEYS["RED"]).status_code == 403
        assert post("/internal/v1/virtual-patches", json={}, headers=KEYS["BLUE"]).status_code == 422
        for body in (b"{", b"\xff", b"[]", b'{"payload": 1}', b'{"a": "\\u0000"}'):
            assert post("/api/v1/findings", content=body, headers=KEYS["RED"]).status_code == 422

    def test_with_the_real_grc(self, lab, monkeypatch):
        """Ahmed's API and live risk engine: the incident is accepted and shows up in the trace."""
        pytest.importorskip("docx")
        from grc.api.app import create_app as grc_app
        from grc.store import MemoryStore
        for name, value in (("RED_API_KEY", "red-key"), ("BLUE_API_KEY", "blue-key"), ("GRC_API_KEY", "grc-key")):
            monkeypatch.setenv(name, value)
        store = MemoryStore()
        with TestClient(grc_app(store=store)) as grc:
            lab.net.apps["grc"] = grc
            lab.net.down.add("gate")
            lab.logs(linux_run())
            lab.run()
            lab.net.down.clear()
            lab.run()
            assert [e["event_type"] for e in store.events()] == ["incident.opened", "incident.updated"]
            assert store.latest_incident("INC-EXR-20261220-LNX01-01")["residual_status"] == "contained"
            assert store.dead_letter == [] and lab.dead() == []
            trace = grc.get("/api/v1/trace/EXR-20261220-LNX01", headers={"X-TRIAD-Key": "grc-key"})
            assert trace.status_code == 200 and "INC-EXR-20261220-LNX01-01" in trace.text
