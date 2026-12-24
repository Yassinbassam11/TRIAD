"""A-10: the CISO / Risk Owner workspace. The GRC client, its table rows, and the page itself (Streamlit AppTest).

For the page, GrcClient.call is replaced by a fake GRC: real GRC answers for the BIA (its code is in this repo),
canned answers for endpoints from other pull requests. No database: the console audit log is offline.
"""

from pathlib import Path

import httpx
import pytest
from console import grc_client
from console.grc_client import (
    GrcClient,
    GrcError,
    bia_rows,
    decisions_needed,
    history_rows,
    link_rows,
    obligation_rows,
    plain,
    queue,
    risk_rows,
    segment,
    trace_rows,
)
from console.roles import USERS
from fastapi.testclient import TestClient
from grc.api.app import create_app
from streamlit.testing.v1 import AppTest

pytestmark = pytest.mark.unit
APP = str(Path(__file__).resolve().parents[1] / "console" / "app.py")


def client(handler) -> GrcClient:
    return GrcClient("http://grc", "console-key", "c.owner", "ciso", transport=httpx.MockTransport(handler))


# ---- the client
def test_client_sends_the_key_and_who_is_acting():
    seen = {}

    def grc(request):
        seen.update(request.headers)
        return httpx.Response(200, json={"budget": "low", "assets": [], "slas": []})

    client(grc).bia("low")
    assert (seen["x-triad-key"], seen["x-triad-user"], seen["x-triad-role"]) == ("console-key", "c.owner", "ciso")


def test_a_missing_route_is_told_apart_from_a_refusal():
    with pytest.raises(GrcError) as missing:
        client(lambda r: httpx.Response(404, json={"detail": "Not Found"})).risks("octave_allegro")
    assert missing.value.missing_route                                   # endpoint not in this GRC build
    with pytest.raises(GrcError) as unknown:
        client(lambda r: httpx.Response(404, json={"detail": "no incident INC-1"})).aar("INC-1")
    assert not unknown.value.missing_route and "no incident INC-1" in str(unknown.value)
    with pytest.raises(GrcError) as refused:
        client(lambda r: httpx.Response(403, json={"detail": "you cannot sign your own proposal"})).signoff(
            "RSK-1", True, "long enough rationale")
    assert refused.value.status == 403 and "your own proposal" in str(refused.value)


def test_grc_down_is_a_grc_error():
    def down(request):
        raise httpx.ConnectError("refused")

    with pytest.raises(GrcError, match="not reachable"):
        client(down).treatments()


def test_signoff_body():
    sent = {}

    def grc(request):
        sent["path"], sent["body"] = request.url.path, request.read()
        return httpx.Response(200, json={})

    client(grc).signoff("RSK-SHOP-WEB-001", False, "plan does not cover the API")
    assert sent["path"] == "/internal/v1/risks/RSK-SHOP-WEB-001/treatment/signoff"
    assert b'"decision":"reject"' in sent["body"].replace(b" ", b"")


# ---- rows
BIA = {"budget": "medium", "slas": [], "assets": [
    {"asset_id": "AST-A", "criticality_tier": 1, "mtd_minutes": 240, "rto_minutes": 120, "wrt_minutes": 60,
     "rpo_minutes": 15, "backup_interval_minutes": 10, "violations": [],
     "site": {"site": "mirrored", "within_budget": False, "reason": "RTO 120 min; over the medium budget"}},
    {"asset_id": "AST-B", "criticality_tier": 3, "mtd_minutes": 60, "rto_minutes": 60, "wrt_minutes": 30,
     "rpo_minutes": 60, "backup_interval_minutes": 60, "violations": [{"rule": "RTO_WRT_WITHIN_MTD",
                                                                      "message": "90 > 60"}],
     "site": {"site": "hot", "within_budget": True, "reason": "ok"}}]}


def test_bia_rows_name_the_numbers_a_what_if_changed_and_keep_them_numbers():
    data = {"assets": [{"asset_id": "AST-A", "criticality_tier": 1, "mtd_minutes": 100, "rto_minutes": 40,
                        "wrt_minutes": 70, "rpo_minutes": 30, "backup_interval_minutes": 30, "changed": ["wrt_minutes"],
                        "violations": [{"message": "x"}], "site": None}]}
    (row,) = bia_rows(data)
    assert (row["MTD"], row["RTO"], row["WRT"], row["RPO"], row["backup every"]) == (100, 40, 70, 30, 30)
    assert row["changed"] == "WRT"
    assert bia_rows({"assets": [{**data["assets"][0], "changed": []}]})[0]["changed"] == ""    # no scenario: empty


def test_client_sends_the_scenario_only_when_one_is_chosen(monkeypatch):
    sent = []
    monkeypatch.setattr(GrcClient, "call", lambda self, method, path, **kw: sent.append(kw.get("params")))
    client = GrcClient("http://grc", "k", "c.owner", "ciso")
    client.bia("medium")
    client.bia("high", "bia_what_if")
    assert sent == [{"budget": "medium"}, {"budget": "high", "scenario": "bia_what_if"}]


def choose_data(app, label: str) -> None:
    next(s for s in app.selectbox if s.key == "bia_scenario").set_value(label).run()


def test_page_offers_the_what_if_and_starts_on_the_real_register(fake_grc):
    app = open_ciso_page()
    box = next(s for s in app.selectbox if s.key == "bia_scenario")
    assert box.value == "real register" and list(box.options) == ["real register", "what-if: bia_what_if (synthetic)"]
    assert not any("WHAT-IF" in w.value for w in app.warning)


def test_page_shows_the_what_if_with_a_warning_the_changes_and_the_violations(fake_grc):
    app = open_ciso_page()
    choose_data(app, "bia_what_if")
    assert not app.exception
    assert any("WHAT-IF, not the register" in w.value and "Red and Blue never see this" in w.value for w in app.warning)
    changes, table = app.dataframe[0].value, app.dataframe[1].value
    assert len(changes) == 5 and set(changes["asset"]) == {"AST-SHOP-WEB", "AST-MOBILE-API", "AST-DC01"}
    rows = {r["asset"]: r for _, r in table.iterrows()}
    assert rows["AST-SHOP-WEB"]["WRT"] == 150 and rows["AST-SHOP-WEB"]["changed"] == "WRT"
    assert "= 270 > MTD 240" in rows["AST-SHOP-WEB"]["BIA rules"]
    assert "backup every 120 min > RPO 60" in rows["AST-MOBILE-API"]["BIA rules"]
    assert rows["AST-DC01"]["changed"] == "RTO, WRT, backup every"
    dc01 = rows["AST-DC01"]["BIA rules"]
    assert "= 150 > MTD 120" in dc01 and "backup every 240 min > RPO 60" in dc01
    assert rows["AST-WAF-PROXY"]["BIA rules"] == "ok" and rows["AST-WAF-PROXY"]["changed"] == ""
    assert sum("backup every" in w.value or "RTO" in w.value for w in app.warning) >= 4          # the CISO's list


def test_switching_back_to_the_real_register_removes_the_what_if(fake_grc):
    app = open_ciso_page()
    choose_data(app, "bia_what_if")
    choose_data(app, "real register")
    assert not any("WHAT-IF" in w.value for w in app.warning)
    assert (app.dataframe[0].value["BIA rules"] == "ok").all()


def test_bia_rows_and_the_decisions_the_ciso_must_make():
    rows = bia_rows(BIA)
    assert [(r["asset"], r["BIA rules"], r["site"]) for r in rows] == [("AST-A", "ok", "mirrored"),
                                                                       ("AST-B", "90 > 60", "hot")]
    assert decisions_needed(BIA) == ["AST-B: 90 > 60", "AST-A: RTO 120 min; over the medium budget"]


def test_queue_splits_by_state():
    groups = queue([{"state": "assessed"}, {"state": "treatment_proposed"}, {"state": "treatment_approved"},
                    {"state": "assessed"}])
    assert [len(groups[k]) for k in ("to_propose", "to_sign", "decided")] == [2, 1, 1]


def test_risks_are_listed_worst_first():
    data = {"scale": "0-25", "risks": [
        {"risk_id": "R-LOW", "asset_id": "A", "threat": "t", "score": 4, "level": "Low", "state": "assessed"},
        {"risk_id": "R-HIGH", "asset_id": "A", "threat": "t", "score": 20, "level": "High", "state": "assessed"}]}
    assert [r["risk"] for r in risk_rows(data)] == ["R-HIGH", "R-LOW"]


def test_obligation_rows_keep_checked_quote_and_model_text_apart():
    row = obligation_rows({"obligations": [{"obligation_id": "OBL-GDPR-0001", "clause_id": "Article 33",
                                            "actor": "controller", "quote": "without undue delay",
                                            "obligation": "Report breaches fast", "extracted_by": "llm:m"}]})[0]
    assert row["quote (checked word for word)"] == "without undue delay"
    assert row["restated by model (not checked)"] == "Report breaches fast"


# ---- the page
PROPOSED = {"risk_id": "RSK-SHOP-WEB-001", "state": "treatment_proposed", "treatment": "mitigate",
            "plan": "Parameterise the search query", "approval": "PENDING_CISO_APPROVAL", "proposed_by": "r.owner",
            "proposed_at": "2026-12-14T10:00:00Z", "signed_by": None, "signed_at": None, "rationale": None}


FAKE = {"risks": None, "history": None, "trace": None}  # answers of endpoints from other PRs that a test may switch on


@pytest.fixture
def fake_grc(monkeypatch):
    """Real GRC for the BIA; a proposed treatment for the queue; 'Not Found' for routes from other PRs."""
    from fastapi.testclient import TestClient
    from grc.api.app import create_app

    monkeypatch.setenv("GRC_API_KEY", "console-key")
    monkeypatch.delenv("CONSOLE_DATABASE_URL", raising=False)
    real = TestClient(create_app())
    calls = []

    def call(self, method, path, **kwargs):
        calls.append((method, path, kwargs.get("json")))
        if path == "/internal/v1/risks/treatments":
            return [PROPOSED]
        if path.startswith("/api/v1/trace/"):  # missing unless the test sets FAKE["trace"]
            if FAKE["trace"] is None:
                raise GrcError("GRC answered 404: Not Found", 404, missing_route=True)
            return FAKE["trace"]
        if path == "/internal/v1/risks/history":  # missing unless the test sets FAKE["history"]
            if FAKE["history"] is None:
                raise GrcError("GRC answered 404: Not Found", 404, missing_route=True)
            return FAKE["history"]
        if path == "/internal/v1/risks":  # missing unless the test sets FAKE["risks"]
            if FAKE["risks"] is None:
                raise GrcError("GRC answered 404: Not Found", 404, missing_route=True)
            return FAKE["risks"]
        if path.endswith("/signoff"):
            return {**PROPOSED, "state": "treatment_approved"}
        response = real.request(method, path, headers={"X-TRIAD-Key": "console-key"}, **kwargs)
        if response.status_code >= 400:
            detail = response.json().get("detail")
            raise GrcError(f"GRC answered {response.status_code}: {detail}", response.status_code,
                           response.status_code == 404 and detail == "Not Found")
        return response.json()

    monkeypatch.setattr(grc_client.GrcClient, "call", call)
    return calls


RISKS = {"method": "iso27005_nist80030", "scale": "0-25 (likelihood x impact)", "source": "Lec. 3", "risks": [
    {"risk_id": "RSK-LOW", "asset_id": "AST-A", "threat": "t", "score": 4, "level": "Low", "state": "assessed"},
    {"risk_id": "RSK-HIGH", "asset_id": "AST-B", "threat": "t", "score": 20, "level": "Extreme",
     "state": "treatment_proposed", "treatment": "mitigate", "approval": "PENDING_CISO_APPROVAL"}]}


def open_ciso_page() -> AppTest:
    app = AppTest.from_file(APP, default_timeout=30)
    app.session_state["user_picker"] = "c.owner"
    app.run()
    app.switch_page("views/ciso.py")
    app.run()
    return app


def test_page_shows_bia_and_says_what_it_waits_for(fake_grc):
    app = open_ciso_page()
    assert not app.exception
    assert [t.label for t in app.tabs][:3] == ["Assets and BIA", "Risk register", "Sign-off queue"]
    assert len(app.dataframe[0].value) == 8                                       # 8 HorusMart assets
    assert any("AST-SHOP-WEB" in w.value and "over the medium budget" in w.value for w in app.warning)
    assert any("SLA-IT-SUPPORT" in e.value for e in app.error)                    # the vague SLA
    assert any("waiting for the risk engine" in i.value for i in app.info)         # no risk route on this build


def test_signoff_is_not_sent_when_the_audit_log_is_offline(fake_grc):
    app = open_ciso_page()
    app.text_area(key="why-RSK-SHOP-WEB-001").input("Plan fixes the injection; checked by Red retest")
    next(b for b in app.button if b.label == "Approve").click()
    app.run()
    assert any("Audit log offline" in e.value for e in app.error)
    assert not any(path.endswith("/signoff") for _, path, _ in fake_grc)           # GRC was never asked


def test_signoff_goes_to_grc_after_the_audit_entry(fake_grc, monkeypatch):
    written = []
    monkeypatch.setattr("console.context.record", lambda action, **kw: written.append((action, kw)) or True)
    app = open_ciso_page()
    app.text_area(key="why-RSK-SHOP-WEB-001").input("Plan fixes the injection; checked by Red retest")
    next(b for b in app.button if b.label == "Approve").click()
    app.run()
    assert written[-1][0] == "risk.signoff" and written[-1][1]["details"]["decision"] == "approve"
    method, path, body = next(c for c in fake_grc if c[1].endswith("/signoff"))
    assert body == {"decision": "approve", "rationale": "Plan fixes the injection; checked by Red retest"}
    assert any("approved" in s.value for s in app.success)


def test_page_lists_risks_worst_first(fake_grc, monkeypatch):
    monkeypatch.setitem(FAKE, "risks", RISKS)
    app = open_ciso_page()
    table = next(d.value for d in app.dataframe if "risk" in d.value.columns)
    assert list(table["risk"]) == ["RSK-HIGH", "RSK-LOW"] and list(table["approval"]) == ["PENDING_CISO_APPROVAL", "-"]
    assert any("0-25" in c.value for c in app.caption)


LIVE = {"method": "iso27005_nist80030", "scale": "0-25", "source": "Lec. 3", "risks": [
    {"risk_id": "RSK-A", "asset_id": "AST-A", "threat": "t", "score": 12, "level": "High", "state": "assessed",
     "inherent_score": 20, "inherent_level": "Extreme", "residual_score": 12, "residual_level": "High"},
    {"risk_id": "RSK-B", "asset_id": "AST-B", "threat": "t", "score": 9, "level": "Medium", "state": "assessed",
     "inherent_score": 15, "inherent_level": "High", "residual_score": 15, "residual_level": "High"}]}
HISTORY = [{"risk_id": "RSK-B", "field": "residual", "before": 3, "after": 5, "reason": "verified Red finding FND-1",
            "source": "finding", "source_id": "FND-1", "event_id": "evt-1", "at": "2026-12-15T10:02:05Z"}]


def test_live_rows_sort_by_residual_and_show_the_change():
    rows = risk_rows(LIVE)
    assert [r["risk"] for r in rows] == ["RSK-B", "RSK-A"]          # RSK-B is worse now, though its estimate is lower
    assert (rows[0]["inherent"], rows[0]["residual"], rows[0]["change"]) == ("15 High", "15 High", 6)
    assert rows[1]["change"] == 0                                    # contained: back to the estimate
    assert history_rows(HISTORY)[0]["likelihood"] == "3 -> 5" and history_rows(HISTORY)[0]["event"] == "evt-1"


def test_page_shows_live_risk_and_why_it_changed(fake_grc, monkeypatch):
    monkeypatch.setitem(FAKE, "risks", LIVE)
    monkeypatch.setitem(FAKE, "history", HISTORY)
    app = open_ciso_page()
    tables = [d.value for d in app.dataframe]
    register = next(t for t in tables if "residual" in t.columns)
    assert list(register["risk"]) == ["RSK-B", "RSK-A"]
    why = next(t for t in tables if "because" in t.columns)
    assert list(why["because"]) == ["verified Red finding FND-1"]


def test_page_says_when_live_risk_is_not_deployed(fake_grc):
    app = open_ciso_page()
    assert any("waiting for live risk updates (A-06)" in i.value for i in app.info)


GRAPH = {"exercise_run_id": "EXR-20261215-001", "generated_at": "2026-12-15T10:30:00.000Z", "nodes": [
    {"id": "RU-1", "kind": "risk_update", "label": "inherent 4 -> 5", "provenance": "deterministic",
     "source_system": "grc", "time": "2026-12-15T10:02:05.500Z"},
    {"id": "FND-1", "kind": "finding", "label": "BOLA", "provenance": "verified", "source_system": "red",
     "time": "2026-12-15T10:02:05.480Z", "evidence_refs": ["evidence/req.txt", "evidence/resp.txt"]},
    {"id": "DET-1", "kind": "detection", "label": "LLM thinks it is BOLA", "provenance": "ai_generated",
     "source_system": "blue"},
    {"id": "DEC-1", "kind": "decision", "label": "mitigate approved by c.owner", "provenance": "human_approved",
     "source_system": "grc"}],
    "links": [{"from": "RU-1", "to": "FND-1", "relation": "caused_by"}]}


def test_trace_rows_follow_the_chain_and_spell_out_who_concluded():
    rows = trace_rows(GRAPH)
    assert [r["step"] for r in rows] == ["finding", "detection", "risk_update", "decision"]
    assert [r["concluded by"] for r in rows] == ["Verified observation", "AI conclusion (not checked)",
                                                 "Rule (deterministic)", "Human decision"]
    assert rows[0]["evidence"] == "evidence/req.txt, evidence/resp.txt"
    assert link_rows(GRAPH) == [{"from": "RU-1", "relation": "caused_by", "to": "FND-1"}]


def test_page_shows_the_trace_of_a_run(fake_grc, monkeypatch):
    monkeypatch.setitem(FAKE, "trace", GRAPH)
    app = open_ciso_page()
    app.text_input(key="trace_run").input("EXR-20261215-001").run()
    table = next(d.value for d in app.dataframe if "concluded by" in d.value.columns)
    assert "AI conclusion (not checked)" in list(table["concluded by"])


def test_page_says_when_the_trace_is_not_deployed(fake_grc):
    app = open_ciso_page()
    app.text_input(key="trace_run").input("EXR-20261215-001").run()
    assert any("waiting for the trace endpoint (BONUS-3D)" in i.value for i in app.info)


# ---- review of #92 (Yassin)
def test_two_cisos_so_a_proposal_can_be_signed(monkeypatch):
    """One CISO could never sign anything he proposed: show the whole flow with the two synthetic users."""
    monkeypatch.setenv("GRC_API_KEY", "console-key")
    first, second = [user for user, role in USERS.items() if role == "ciso"][:2]
    api = TestClient(create_app())

    def headers(user: str) -> dict:
        return {"X-TRIAD-Key": "console-key", "X-TRIAD-User": user, "X-TRIAD-Role": "ciso"}

    url = "/internal/v1/risks/RSK-DC01-001/treatment"
    proposal = {"treatment": "mitigate", "plan": "Rotate the service account keys."}
    assert api.post(url, headers=headers(first), json=proposal).status_code == 201
    decision = {"decision": "approve", "rationale": "Closes the roasting path."}
    assert api.post(f"{url}/signoff", headers=headers(first), json=decision).status_code == 403
    assert api.post(f"{url}/signoff", headers=headers(second), json=decision).status_code == 200


@pytest.mark.parametrize("bad", ["../risks", "..", "a/b", "x?y=1", "x#y", "", " GDPR"])
def test_typed_ids_cannot_change_the_url_path(bad):
    asked = []
    ciso = client(lambda request: asked.append(request.url) or httpx.Response(200, json={}))
    for call in (ciso.aar, ciso.trace, ciso.regulation,
                 lambda value: ciso.propose(value, "accept", "p"), lambda value: ciso.signoff(value, True, "r")):
        with pytest.raises(GrcError, match="not a valid ID"):
            call(bad)
    assert asked == []                                                     # nothing was sent with the console key


@pytest.mark.parametrize("good", ["INC-EXR-20261215-001-01", "EXR-20261215-001", "NIST-SP-800-53", "RSK-DC01-001"])
def test_real_ids_are_accepted(good):
    assert segment(good) == good


@pytest.mark.parametrize("typed", ["![x](http://evil.example/p.png)", "see http://evil.example/a", "www.evil.example",
                                   "<http://evil.example>", "boss@evil.example", "**bold** <b> $x$ :red[x]"])
def test_text_from_others_is_kept_inside_a_code_span(typed):
    """Review of #92: inside a code span Markdown formats and links nothing, bare addresses included."""
    assert plain(typed) == f"`{typed}`"


def test_backticks_cannot_close_the_code_span_early():
    assert plain("a ` http://evil.example") == "``a ` http://evil.example``"
    assert plain("`x``") == "``` `x`` ```"
    assert plain("one\n\n![x](http://evil.example)") == "`one ![x](http://evil.example)`"   # no blank line to escape by
    assert plain("  ") == ""


def test_page_shows_a_users_plan_as_text(fake_grc, monkeypatch):
    monkeypatch.setitem(PROPOSED, "plan", "see http://evil.example and boss@evil.example")
    monkeypatch.setitem(PROPOSED, "proposed_by", "www.evil.example")
    app = open_ciso_page()
    shown = next(m.value for m in app.markdown if "proposed by" in m.value)
    assert "`see http://evil.example and boss@evil.example`" in shown and "`www.evil.example`" in shown


def test_the_aar_shows_the_note_about_an_automatic_block(fake_grc, monkeypatch):
    note = "MTTR is not measured: this was an automatic block, and Blue's mttr_sec (30.0 min) is the timer."
    aar = {"incident_id": "INC-1", "asset_id": "AST-MOBILE-API", "tier": 2, "technique": "T1190", "status": "draft",
           "provenance": "deterministic", "suggestions": [], "notes": [note], "checks": [
               {"metric": "MTTR", "against": "RTO", "basis": "rto", "value_minutes": None, "target_minutes": 240,
                "verdict": "not_yet"}]}
    monkeypatch.setattr(GrcClient, "aar", lambda self, incident_id: aar)
    app = open_ciso_page()
    app.text_input[0].set_value("INC-1").run()
    assert not app.exception
    assert [i.value for i in app.info if "automatic block" in i.value] == [plain(note)]   # text, not Markdown


def test_the_aar_shows_no_note_for_a_normal_incident(fake_grc, monkeypatch):
    aar = {"incident_id": "INC-1", "asset_id": "AST-MOBILE-API", "tier": 2, "technique": "T1190", "status": "draft",
           "provenance": "deterministic", "suggestions": [], "notes": [], "checks": []}
    monkeypatch.setattr(GrcClient, "aar", lambda self, incident_id: aar)
    app = open_ciso_page()
    app.text_input[0].set_value("INC-1").run()
    assert not app.exception and not any("automatic block" in i.value for i in app.info)
