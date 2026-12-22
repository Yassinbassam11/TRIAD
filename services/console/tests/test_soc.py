"""O-08: the SOC Analyst workspace. The Blue client, its table rows, and the page itself (Streamlit AppTest).

The fake gate below answers like services/blue/blue/gate/README.md (O-05 part 2, PR #121).
"""

import json
from pathlib import Path

import httpx
import pytest
from console import context, grc_client
from console.blue_client import (
    DECIDE_TIMEOUT,
    BlueClient,
    action_steps,
    alert_rows,
    brief_label,
    brief_lines,
    concluded_by,
    containment_rows,
    decision_result,
    event_rows,
    explanation_problem,
    feature_rows,
)
from console.grc_client import GrcError
from streamlit.testing.v1 import AppTest

pytestmark = pytest.mark.unit
APP = str(Path(__file__).resolve().parents[1] / "console" / "app.py")
WHY = {"summary": "Password spraying against 12 accounts from 10.10.30.50 in 2 minutes",
       "evidence_event_ids": ["EVT-0001", "EVT-0002"], "rule_id": "WIN-SPRAY-001", "provenance": "deterministic"}
ITEM = {"decision_id": "DEC-3f2a9c1b7e44", "incident_id": "INC-EXR-20261220-NET01-01", "proposed_action": "block_ip",
        "target": "10.10.30.50", "asset_id": "AST-DC01", "asset_tier": 1, "confidence": 0.85,
        "reason": "asset tier 1 needs a human", "stale_context": False, "explanation": WHY,
        "created_at": "2026-12-20T10:03:12.120Z"}
ALERT = {"detection_id": "DET-1", "detected_at": "2026-12-20T10:03:10+00:00", "method": "rule",
         "rule_id": "WIN-SPRAY-001", "mitre_technique_id": "T1110.003", "entity": "10.10.30.50",
         "asset_id": "AST-DC01", "confidence": 0.85, "explanation": WHY, "incident_id": None,
         "exercise_run_id": "EXR-20261220-NET01"}
BRIEF = {"detection_id": "DET-1", "verdict": "needs_review", "provenance": "ai_generated", "model": "qwen3.5:4b",
         "lines": [{"text": "Five accounts failed to log on. ![x](http://evil)", "event_ids": ["EVT-0001"]},
                   {"text": "Check the source next.", "event_ids": []}], "fallback_reason": ""}
EVENT = {"event_id": "EVT-0001", "timestamp_utc": "2026-12-20T10:01:00.000Z", "source": "windows", "host_id": "DC01",
         "action": "logon_failed", "raw_log": "<b>4625</b> ![x](http://evil)"}


def step(n: int, action: str, status: str, **more) -> dict:
    return {"id": n, "action_id": action, "logged_at": f"2026-12-20T10:0{n}:00+00:00", "step": "verify",
            "status": status, "kind": "block_ip", "target": "10.10.30.50", "adapter": "opnsense",
            "requested_by": "s.analyst", "reason": "DEC-1: tier 1", "incident_id": None, "detail": f"step {n}",
            "expires_at": None, **more}


STEPS = [step(4, "ACT-a", "rolled_back", requested_by="expiry"),
         step(3, "ACT-b", "denied"),
         step(2, "ACT-a", "contained", expires_at="2026-12-20T10:32:00+00:00"), step(1, "ACT-a", "running")]


# ---- the client
def blue(handler) -> BlueClient:
    return BlueClient("http://blue", "console-key", "s.analyst", "soc_analyst", transport=httpx.MockTransport(handler))


def test_decision_follows_the_contract_and_waits_for_the_device():
    seen = {}

    def gate(request):
        seen.update(path=request.url.path, body=json.loads(request.read()), key=request.headers["x-triad-key"],
                    user=request.headers["x-triad-user"], timeout=request.extensions["timeout"]["read"])
        return httpx.Response(200, json={"decision_id": "DEC-1", "decision": "approved", "action_id": "ACT-1"})

    blue(gate).decide("DEC-1", "s.analyst", True, "confirmed")
    assert seen == {"path": "/api/v1/approvals/DEC-1", "key": "console-key", "user": "s.analyst",
                    "timeout": DECIDE_TIMEOUT,
                    "body": {"approver": "s.analyst", "decision": "approved", "comment": "confirmed"}}


def test_events_repeat_the_id_parameter_and_errors_name_blue():
    def api(request):
        assert request.url.params.get_list("id") == ["EVT-1", "EVT-2"]
        return httpx.Response(503, json={"detail": "Blue database unavailable"})

    with pytest.raises(GrcError, match="Blue answered 503"):
        blue(api).events(["EVT-1", "EVT-2"])
    with pytest.raises(GrcError, match="not a valid ID"):
        blue(api).decide("../../soar", "s.analyst", True, "x")


# ---- rows
def test_a_bare_score_is_not_an_explanation():
    assert explanation_problem(WHY) == ""
    assert explanation_problem(None) == "no explanation"
    assert explanation_problem({"summary": "The model says 0.97 attack", "evidence_event_ids": ["EVT-1"],
                                "model_confidence": 0.97}) == "it names no rule, model features or indicators"
    assert explanation_problem({**WHY, "evidence_event_ids": []})


def test_rows():
    row = alert_rows([ALERT], {})[0]
    assert row | {"severity": "-", "incident": "-", "about": "10.10.30.50", "triage brief": "-"} == row
    assert alert_rows([ALERT], {"DET-1": BRIEF})[0]["triage brief"] == "needs review (AI)"
    assert event_rows([EVENT])[0]["raw_log"] == EVENT["raw_log"] and event_rows([EVENT])[0]["user"] is None
    features = [{"name": "a", "value": 3, "contribution": 0.1}, {"name": "b", "value": "x", "contribution": -0.4}]
    assert [f["feature"] for f in feature_rows({"features": features})] == ["b", "a"]
    assert "AI conclusion" in concluded_by({"provenance": "ai_generated"}) and concluded_by({}) == "not stated"


def test_a_brief_says_who_wrote_it_and_what_each_line_rests_on():
    assert brief_label({"verdict": "needs_review", "provenance": "deterministic"}) == "needs review (rule text)"
    assert brief_label({"verdict": "likely_attack"}) == "likely attack (source not stated)"
    assert [basis for _, basis in brief_lines(BRIEF)] == ["EVT-0001", "no event cited"]
    assert brief_lines({"lines": [{"text": "x", "event_ids": list("abcde")}]}) == [("x", "a, b, c and 2 more")]


def test_containment_rows_show_the_last_status_and_who_asked_first():
    rows = containment_rows(STEPS)
    assert [(r["id"], r["status"]) for r in rows] == [("ACT-a", "rolled_back"), ("ACT-b", "denied")]
    assert rows[0]["requested by"] == "s.analyst"                      # not the expiry loop that undid it
    assert rows[0]["contained at"].startswith("2026-12-20T10:02") and rows[0]["expires"].startswith("2026-12-20T10:32")
    assert rows[1]["contained at"] == "-"
    assert [s["status"] for s in action_steps(STEPS, "ACT-a")] == ["running", "contained", "rolled_back"]


# ---- the page
class Blue:
    """Fake gate and blue-console-api, plus the order of audit entries and decisions."""

    def __init__(self):
        self.pending, self.log, self.refuse, self.audit_ok = [dict(ITEM)], [], None, True
        self.status = "contained"
        self.briefs = {"briefs": [BRIEF], "note": ""}

    def call(self, client, method, path, **kwargs):
        if path == "/api/v1/approvals":
            return list(self.pending)
        if method == "POST":
            self.log.append(("sent", path, kwargs["json"]["decision"]))
            if self.refuse:
                raise self.refuse
            self.pending.clear()
            answer = {"decision_id": path.rsplit("/", 1)[1], "decision": kwargs["json"]["decision"]}
            if answer["decision"] == "rejected":
                return {**answer, "action_id": None, "containment_status": None, "containment_detail": ""}
            return {**answer, "action_id": "ACT-9", "containment_status": self.status, "containment_detail": "why"}
        if path == "/internal/v1/triage" and isinstance(self.briefs, Exception):
            raise self.briefs
        return {"/internal/v1/alerts": {"alerts": [ALERT], "note": ""}, "/internal/v1/triage": self.briefs,
                "/internal/v1/events": {"events": [EVENT], "note": ""},
                "/internal/v1/containment": {"steps": STEPS, "note": ""}}[path]

    def record(self, **entry):
        if entry["action"].startswith("containment"):
            if not self.audit_ok:
                raise context.AuditError("audit log is down")
            self.log.append(("audit", entry["action"], entry["reason"]))


@pytest.fixture
def fake(monkeypatch):
    state = Blue()
    monkeypatch.setattr(grc_client.GrcClient, "call", lambda self, *a, **k: state.call(self, *a, **k))
    monkeypatch.setattr(context, "audit_log", lambda: state)
    return state


def open_page() -> AppTest:
    app = AppTest.from_file(APP, default_timeout=30)
    app.session_state["user_picker"] = "s.analyst"
    app.run()
    return app.switch_page("views/soc_analyst.py").run()


def press(app: AppTest, label: str, reason: str = "Attacker confirmed in the run log") -> AppTest:
    app.text_area[0].set_value(reason)
    return next(b for b in app.button if b.label == label).click().run()


def texts(app: AppTest) -> str:
    return "\n".join(e.value for kind in (app.markdown, app.info, app.warning, app.error, app.success) for e in kind)


def test_the_analyst_sees_why_and_the_evidence(fake):
    app = open_page()
    assert not app.exception
    shown = texts(app)
    assert "Password spraying against 12 accounts" in shown and "Rule (deterministic)" in shown
    assert "asset tier 1 needs a human" in shown
    app.toggle[0].set_value(True).run()
    assert any("raw_log" in frame.value.columns for frame in app.dataframe)
    assert "1 cited events are not in blue.events" in texts(app) and "EVT-0002" in texts(app)


def pick_alert(app: AppTest) -> AppTest:
    return next(s for s in app.selectbox if s.label == "Explain an alert").set_value("DET-1").run()


def alert_table(app: AppTest):
    return next(f.value for f in app.dataframe if "triage brief" in f.value.columns)


def test_the_brief_is_next_to_its_alert_and_marked_as_ai(fake):
    app = pick_alert(open_page())
    assert not app.exception
    assert list(alert_table(app)["triage brief"]) == ["needs review (AI)"]
    shown = texts(app)
    assert "`Five accounts failed to log on. ![x](http://evil)`" in shown            # as typed, never as Markdown
    assert "EVT-0001" in shown and "no event cited" in shown
    assert any("It can be wrong" in c.value for c in app.caption)


@pytest.mark.parametrize("briefs, says", [
    ({"briefs": [], "note": "blue.triage does not exist yet"}, "blue.triage does not exist yet"),
    (GrcError("Blue answered 404: Not Found", 404, missing_route=True), "O-04"),
    (GrcError("Blue answered 503: down", 503), "503")])
def test_alerts_are_shown_without_briefs(fake, briefs, says):
    fake.briefs = briefs
    app = pick_alert(open_page())
    assert not app.exception
    assert list(alert_table(app)["triage brief"]) == ["-"] and says in texts(app)
    assert any("No triage brief" in c.value for c in app.caption)


def test_a_brief_written_by_code_says_why_the_ai_was_not_used(fake):
    fake.briefs = {"briefs": [{**BRIEF, "provenance": "deterministic", "fallback_reason": "timeout"}], "note": ""}
    app = pick_alert(open_page())
    assert any("Written by code" in c.value and "timeout" in c.value for c in app.caption)
    assert not any("local AI model" in c.value for c in app.caption)


@pytest.mark.parametrize("label, word, decision", [("Approve", "approve", "approved"),
                                                   ("Reject", "reject", "rejected")])
def test_a_decision_is_audited_first_then_sent_once(fake, label, word, decision):
    app = press(open_page(), label)
    assert not app.exception
    assert fake.log == [("audit", f"containment.{word}", "Attacker confirmed in the run log"),
                        ("sent", "/api/v1/approvals/DEC-3f2a9c1b7e44", decision)]
    assert ("ACT-9" in texts(app)) is (word == "approve") and any("(0)" in s.value for s in app.subheader)
    assert len(app.success) == 1


@pytest.mark.parametrize("status, box, says", [
    ("contained", "success", "confirmed on the device"), ("dry_run", "warning", "nothing was changed"),
    ("denied", "error", "refused"), ("failed_containment", "error", "NOT contained"),
    ("unknown", "error", "may have been applied"), ("something_new", "error", "may have been applied")])
def test_approved_is_green_only_when_the_device_confirmed_it(fake, status, box, says):
    fake.status = status
    app = press(open_page(), "Approve")
    assert not app.exception
    assert {"success": len(app.success), "warning": len(app.warning), "error": len(app.error)} == \
        {"success": 0, "warning": 0, "error": 0, box: 1}
    assert says in getattr(app, box)[0].value and "why" in getattr(app, box)[0].value


def test_an_answer_without_a_containment_status_is_not_shown_as_done():
    assert decision_result({"decision": "approved"})[0] == "error"
    assert decision_result({"decision": "rejected"})[0] == "success"


def test_nothing_is_sent_without_a_reason_or_without_the_audit_entry(fake):
    assert "Write your reason first" in texts(press(open_page(), "Approve", "   "))
    fake.audit_ok = False
    assert "nothing was done" in texts(press(open_page(), "Approve"))
    assert fake.log == []


@pytest.mark.parametrize("error, action, says", [
    (GrcError("Blue answered 403: already answered", 403), "containment.approve_failed", "not applied"),
    (GrcError("Blue not reachable: timed out"), "containment.approve_unconfirmed", "may still have been applied")])
def test_a_refusal_and_a_lost_answer_are_told_apart(fake, error, action, says):
    fake.refuse = error
    app = press(open_page(), "Approve")
    assert [entry[1] for entry in fake.log if entry[0] == "audit"] == ["containment.approve", action]
    assert says in texts(app)


def test_a_click_on_a_proposal_someone_else_answered_is_not_lost(fake):
    app = open_page()
    fake.pending, fake.refuse = [], GrcError("Blue answered 403: decision is not pending", 403)
    app = press(app, "Approve")
    assert [entry[1] for entry in fake.log] == ["containment.approve", "/api/v1/approvals/DEC-3f2a9c1b7e44",
                                                "containment.approve_failed"]
    assert "not applied" in texts(app) and "not pending" in texts(app)


def test_a_proposal_without_a_valid_explanation_cannot_be_approved(fake):
    fake.pending = [{**ITEM, "explanation": {"summary": "The model says 0.97 attack", "evidence_event_ids": ["EVT-1"]}}]
    app = open_page()
    buttons = {b.label: b.disabled for b in app.button}
    assert buttons["Approve"] is True and buttons["Reject"] is False
    assert "can only be rejected" in texts(app)


def test_the_page_works_before_the_gate_and_the_rules_exist(monkeypatch):
    def not_built(self, method, path, **kwargs):
        if path == "/internal/v1/alerts":
            return {"alerts": [], "note": "blue.detections does not exist yet"}
        if path == "/internal/v1/containment":
            return {"steps": [], "note": ""}
        raise GrcError("Blue answered 404: Not Found", 404, missing_route=True)

    monkeypatch.setattr(grc_client.GrcClient, "call", not_built)
    monkeypatch.delenv("CONSOLE_DATABASE_URL", raising=False)
    app = open_page()
    assert not app.exception
    assert "O-05" in texts(app) and "does not exist yet" in texts(app)
