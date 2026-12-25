"""A-10: the CISO / Risk Owner workspace. The GRC client, its table rows, and the page itself (Streamlit AppTest).

For the page, GrcClient.call is replaced by a fake GRC: real GRC answers for the BIA (its code is in this repo),
canned answers for endpoints from other pull requests. No database: the console audit log is offline.
"""

import io
import json
from pathlib import Path

import httpx
import pytest
from console import grc_client
from console.grc_client import (
    VERDICTS,
    GrcClient,
    GrcError,
    aar_rows,
    asset_gap_rows,
    bia_rows,
    clock_rows,
    conflict_rows,
    control_gap_rows,
    decisions_needed,
    doubt_rows,
    drift_rows,
    history_rows,
    link_rows,
    links_to_review,
    mapped_link_rows,
    mapping_rows,
    not_chosen_rows,
    obligation_rows,
    optimizer_rows,
    pages,
    plain,
    proof_queue,
    proof_rows,
    proof_step_rows,
    queue,
    risk_rows,
    run_of,
    segment,
    step_rows,
    time_left,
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


# answers of endpoints from other PRs that a test may switch on
FAKE = {"risks": None, "history": None, "trace": None, "proof": None, "drift": None, "breach": None,
        "mapping": None, "conflicts": None, "aar": None, "optimizer": None}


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
        if path.endswith("/aar") and FAKE["aar"] is not None:  # else the real GRC answers (404: no such incident)
            return FAKE["aar"]
        if path.endswith("/mapping/decisions"):
            return {"status": "saved"}
        if path.endswith("/mapping") and method == "POST":
            return {"code": "GDPR", "status": "processing"}
        if path.endswith("/mapping"):  # 404 'no run yet' unless the test sets FAKE["mapping"]
            if FAKE["mapping"] is None:
                raise GrcError("GRC answered 404: no mapping run for GDPR", 404)
            if FAKE["mapping"] == "missing":
                raise GrcError("GRC answered 404: Not Found", 404, missing_route=True)
            if FAKE["mapping"] == "broken":
                raise GrcError("GRC answered 503: database down", 503)
            return FAKE["mapping"]
        if path == "/internal/v1/conflicts" and FAKE["conflicts"] is not None:  # else the real (empty) GRC answers
            if FAKE["conflicts"] == "broken":
                raise GrcError("GRC answered 503: database down", 503)
            return FAKE["conflicts"]
        if path.startswith("/internal/v1/conflicts/") and method == "POST":
            return {"pair_id": "x", "decision": "conflict"}
        if path.endswith("/breach"):  # missing unless the test sets FAKE["breach"]
            if FAKE["breach"] is None:
                raise GrcError("GRC answered 404: Not Found", 404, missing_route=True)
            return FAKE["breach"]
        if path == "/internal/v1/optimizer":  # the real GRC answers, unless the test sets an error
            if FAKE["optimizer"] is not None:
                raise FAKE["optimizer"]
            return real.request(method, path, headers=self.headers, **kwargs).json()
        if path == "/internal/v1/drift":  # missing unless the test sets FAKE["drift"]
            if FAKE["drift"] is None:
                raise GrcError("GRC answered 404: Not Found", 404, missing_route=True)
            return FAKE["drift"]
        if path == "/internal/v1/proof":  # missing unless the test sets FAKE["proof"]
            if FAKE["proof"] is None:
                raise GrcError("GRC answered 404: Not Found", 404, missing_route=True)
            return FAKE["proof"]
        if path.startswith("/internal/v1/proof/requests"):
            return {}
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


# ---- control proof (A-12 step 3)
def asked(control="CTL-ACC-03", asset="AST-MOBILE-API", status="proposed", proof=None, **changes) -> dict:
    return {"request_id": f"PTP-{control}-{asset}", "control_id": control, "control_name": "Object-level access check",
            "asset_id": asset, "cwe_ids": ["CWE-639"], "mitre_technique_id": "T1190", "status": status,
            "attempt": "ask for another customer's vehicle", "pass_when": "the API refuses it",
            "reason": "partial", "provenance": "deterministic", "proposed_by": "r.operator",
            "proposed_at": "2026-12-23T10:00:00.000Z", "decided_by": None, "decided_at": None, "rationale": None,
            "proof": proof} | changes


def option(can_propose=True, why_not=None, asset="AST-MOBILE-API") -> dict:
    return {"control_id": "CTL-ACC-03", "control_name": "Object-level access check", "control_status": "partial",
            "asset_id": asset, "request_id": f"PTP-CTL-ACC-03-{asset}", "can_propose": can_propose, "why_not": why_not}


PROVEN = {"request_id": "PTP-CTL-ACC-03-AST-MOBILE-API", "control_id": "CTL-ACC-03", "asset_id": "AST-MOBILE-API",
          "status": "proven", "reason": "Blue replayed Red's PoC FND-1: blocked (INC-1)", "provenance": "deterministic",
          "steps": [{"at": "2026-12-15T10:02:05.480Z", "status": "failed", "source_id": "FND-1",
                     "what": "Red's CWE-639 attack FND-1 worked: the control did not hold",
                     "evidence_refs": ["evidence/FND-1/request.txt", "evidence/FND-1/response.txt"]},
                    {"at": "2026-12-15T10:04:25.320Z", "status": "proven", "source_id": "INC-1",
                     "what": "Blue replayed Red's PoC FND-1: blocked (INC-1)", "evidence_refs": []}]}


def test_client_sends_the_proof_calls_with_the_right_paths_and_bodies():
    seen = []

    def grc(request):
        seen.append((request.method, request.url.path, request.read().replace(b" ", b"")))
        return httpx.Response(200, json={})

    c = client(grc)
    c.proof()
    c.propose_test("CTL-ACC-03", "AST-MOBILE-API")
    c.decide_test("PTP-CTL-ACC-03-AST-MOBILE-API", True, "ok to run in the lab window")
    c.decide_test("PTP-CTL-ACC-03-AST-MOBILE-API", False, "not this week at all")
    assert seen[0][:2] == ("GET", "/internal/v1/proof")
    assert seen[1][:2] == ("POST", "/internal/v1/proof/requests")
    assert seen[1][2] == b'{"control_id":"CTL-ACC-03","asset_id":"AST-MOBILE-API"}'
    assert seen[2][1] == "/internal/v1/proof/requests/PTP-CTL-ACC-03-AST-MOBILE-API/decision"
    assert b'"decision":"approve"' in seen[2][2] and b'"decision":"reject"' in seen[3][2]


def test_a_typed_request_id_cannot_change_the_url_path():
    with pytest.raises(GrcError, match="not a valid ID"):
        client(lambda r: httpx.Response(200, json={})).decide_test("../../risks/treatments", True, "long enough text")


def test_proof_queue_splits_what_the_ciso_can_do():
    data = {"requests": [asked(), asked(asset="AST-X", status="approved"), asked(asset="AST-Y", status="rejected")],
            "testable": [option(), option(False, "already proposed", "AST-Z")]}
    groups = proof_queue(data)
    assert [r["asset_id"] for r in groups["to_decide"]] == ["AST-MOBILE-API"]
    assert [t["asset_id"] for t in groups["to_propose"]] == ["AST-MOBILE-API"]
    assert [t["why_not"] for t in groups["blocked"]] == ["already proposed"]


def test_proof_rows_say_in_words_where_the_proof_stands():
    rows = proof_rows([asked(), asked(asset="AST-A", status="approved", decided_by="c.owner", proof=PROVEN),
                       asked(asset="AST-B", status="approved", proof={**PROVEN, "status": "fixed_waiting_retest"})])
    assert [r["proof"] for r in rows] == ["-", "proven", "fixed, waiting for a retest"]
    assert [r["decided by"] for r in rows][:2] == ["-", "c.owner"] and rows[0]["decision"] == "proposed"


def test_proof_steps_show_the_evidence_of_each_step():
    rows = proof_step_rows(PROVEN)
    assert [r["status"] for r in rows] == ["failed: the control did not hold", "proven"]
    assert rows[0]["evidence"] == "evidence/FND-1/request.txt, evidence/FND-1/response.txt"
    assert rows[1]["evidence"] == "-" and rows[1]["source"] == "INC-1"


def test_page_says_when_control_proof_is_not_deployed(fake_grc):
    assert any("waiting for control proof" in i.value for i in open_ciso_page().info)


def test_page_lists_requests_and_the_option_to_propose(fake_grc, monkeypatch):
    monkeypatch.setitem(FAKE, "proof", {"requests": [asked()], "testable": [
        option(False, "already proposed"), option(True, None, "AST-LNX-APP01"),
        option(False, "CTL-X is only planned: nothing to test yet", "AST-OLD")]})
    app = open_ciso_page()
    assert not app.exception
    assert [t.label for t in app.tabs][5] == "Control proof"
    assert any("Tests waiting for your decision (1)" in s.value for s in app.subheader)
    assert any("Propose a test (1 possible)" in s.value for s in app.subheader)
    assert any("only planned" in c.value for c in app.caption)                  # why a control cannot be tested
    assert any("PTP-CTL-ACC-03-AST-MOBILE-API" in str(d.value) for d in app.dataframe)


def test_a_decision_is_not_sent_when_the_audit_log_is_offline(fake_grc, monkeypatch):
    monkeypatch.setitem(FAKE, "proof", {"requests": [asked()], "testable": []})
    app = open_ciso_page()
    app.text_area(key="proof-why-PTP-CTL-ACC-03-AST-MOBILE-API").input("The lab window is booked for Thursday")
    next(b for b in app.button if b.label == "Approve test").click()
    app.run()
    assert any("Audit log offline" in e.value for e in app.error)
    assert not any("/proof/requests" in path for _, path, _ in fake_grc)


@pytest.mark.parametrize("label, decision", [("Approve test", "approve"), ("Reject test", "reject")])
def test_a_decision_goes_to_grc_after_the_audit_entry(fake_grc, monkeypatch, label, decision):
    monkeypatch.setitem(FAKE, "proof", {"requests": [asked()], "testable": []})
    written = []
    monkeypatch.setattr("console.context.record", lambda action, **kw: written.append((action, kw)) or True)
    app = open_ciso_page()
    app.text_area(key="proof-why-PTP-CTL-ACC-03-AST-MOBILE-API").input("The lab window is booked for Thursday")
    next(b for b in app.button if b.label == label).click()
    app.run()
    action, details = written[-1]
    assert action == "proof.test_decide" and details["target"] == "PTP-CTL-ACC-03-AST-MOBILE-API"
    assert details["details"] == {"decision": decision, "control_id": "CTL-ACC-03", "asset_id": "AST-MOBILE-API"}
    assert details["reason"] == "The lab window is booked for Thursday"
    method, path, body = next(c for c in fake_grc if "/proof/requests/" in c[1])
    assert path.endswith("/PTP-CTL-ACC-03-AST-MOBILE-API/decision")
    assert body == {"decision": decision, "rationale": "The lab window is booked for Thursday"}
    assert any(f"{decision}d" in s.value for s in app.success)


def test_a_proposal_goes_to_grc_after_the_audit_entry_and_is_blocked_when_offline(fake_grc, monkeypatch):
    monkeypatch.setitem(FAKE, "proof", {"requests": [], "testable": [option()]})
    app = open_ciso_page()
    next(b for b in app.button if b.label == "Propose test").click()
    app.run()
    assert any("Audit log offline" in e.value for e in app.error)
    assert not any("/proof/requests" in path for _, path, _ in fake_grc)
    written = []
    monkeypatch.setattr("console.context.record", lambda action, **kw: written.append((action, kw)) or True)
    app = open_ciso_page()
    next(b for b in app.button if b.label == "Propose test").click()
    app.run()
    assert written[-1][0] == "proof.test_propose" and written[-1][1]["target"] == "PTP-CTL-ACC-03-AST-MOBILE-API"
    method, path, body = next(c for c in fake_grc if c[1] == "/internal/v1/proof/requests")
    assert (method, body) == ("POST", {"control_id": "CTL-ACC-03", "asset_id": "AST-MOBILE-API"})
    assert any("proposed" in s.value for s in app.success)


def test_an_approved_request_shows_its_proof_and_evidence(fake_grc, monkeypatch):
    approved = asked(status="approved", decided_by="c.owner", proof=PROVEN)
    monkeypatch.setitem(FAKE, "proof", {"requests": [approved], "testable": [option(False, "already approved")]})
    app = open_ciso_page()
    assert not app.exception
    table = next(d.value for d in app.dataframe if "proof" in d.value.columns)
    assert list(table["proof"]) == ["proven"]
    steps = next(d.value for d in app.dataframe if "evidence" in d.value.columns)
    assert "evidence/FND-1/request.txt" in steps["evidence"][0]
    assert any("Blue replayed Red's PoC" in e.label for e in app.expander)
    assert any("not that the code is fixed" in c.value for c in app.caption)     # what "proven" does and does not mean


def test_text_written_by_others_is_shown_as_text_on_the_proof_tab(fake_grc, monkeypatch):
    hostile = asked(proposed_by="www.evil.example", attempt="see http://evil.example") | {
        "pass_when": "boss@evil.example"}
    monkeypatch.setitem(FAKE, "proof", {"requests": [hostile], "testable": []})
    shown = next(m.value for m in open_ciso_page().markdown if "Red will try" in m.value)
    for text in ("`www.evil.example`", "`see http://evil.example`", "`boss@evil.example`"):
        assert text in shown


def test_the_console_client_and_the_real_grc_agree_on_the_proof_routes(monkeypatch):
    """No fake answers: the client's paths and bodies against real GRC, as the two synthetic CISOs."""
    monkeypatch.setenv("GRC_API_KEY", "console-key")
    api = TestClient(create_app())

    def as_user(user: str) -> GrcClient:
        c = GrcClient("http://grc", "console-key", user, "ciso")
        monkeypatch.setattr(GrcClient, "call", lambda self, method, path, **kw: _forward(api, self, method, path, **kw))
        return c

    first, second = [user for user, role in USERS.items() if role == "ciso"][:2]
    data = as_user(first).proof()
    assert [t["request_id"] for t in proof_queue(data)["to_propose"]] == ["PTP-CTL-ACC-03-AST-MOBILE-API"]
    as_user(first).propose_test("CTL-ACC-03", "AST-MOBILE-API")
    request_id = proof_queue(as_user(first).proof())["to_decide"][0]["request_id"]
    with pytest.raises(GrcError) as own:
        as_user(first).decide_test(request_id, True, "Booked for Thursday in the lab window")
    assert own.value.status == 403 and "separation of duties" in str(own.value)
    as_user(second).decide_test(request_id, True, "Booked for Thursday in the lab window")
    [row] = proof_rows(as_user(second).proof()["requests"])
    assert (row["decision"], row["decided by"], row["proof"]) == ("approved", second, "not tested yet")


def _forward(api: TestClient, client: GrcClient, method: str, path: str, **kwargs):
    response = api.request(method, path, headers=client.headers, **kwargs)
    if response.status_code >= 400:
        raise GrcError(f"GRC answered {response.status_code}: {response.json().get('detail')}", response.status_code)
    return response.json()


# ---- compliance drift (A-06, M09-03)
FLAG = {"control_id": "CTL-ACC-03", "control_name": "Object-level authorisation", "asset_id": "AST-MOBILE-API",
        "status": "partial", "finding_ids": ["FND-1", "FND-2"],
        "refs": {"ISO27001": ["A.8.3"], "NIST_CSF": ["PR.AA-05"]},
        "reason": "CTL-ACC-03 is partial for AST-MOBILE-API, but Red verified FND-1, FND-2 there: re-check it"}
DRIFT = {"flags": [FLAG], "clauses_in_doubt": {"ISO27001": ["A.8.3"], "NIST_CSF": ["PR.AA-05"]},
         "verified_findings": 2}


def test_client_reads_the_drift_endpoint():
    seen = {}

    def grc(request):
        seen["call"] = (request.method, request.url.path)
        return httpx.Response(200, json=DRIFT)

    assert client(grc).drift() == DRIFT and seen["call"] == ("GET", "/internal/v1/drift")


def test_drift_rows_name_the_control_the_findings_and_the_frameworks():
    [row] = drift_rows(DRIFT["flags"])
    assert row == {"asset": "AST-MOBILE-API", "control": "CTL-ACC-03: Object-level authorisation",
                   "claimed status": "partial", "Red findings": "FND-1, FND-2",
                   "frameworks in doubt": "ISO27001, NIST_CSF"}
    assert drift_rows([]) == []


def test_doubt_rows_count_the_clauses_per_framework():
    rows = doubt_rows({"ISO27001": ["A.5.1", "A.8.3"], "NIST_CSF": ["PR.AA-05"]})
    assert rows == [{"framework": "ISO27001", "clauses": "A.5.1, A.8.3", "how many": 2},
                    {"framework": "NIST_CSF", "clauses": "PR.AA-05", "how many": 1}]


def test_page_says_when_drift_is_not_deployed(fake_grc):
    assert any("waiting for the compliance drift endpoint" in i.value for i in open_ciso_page().info)


def test_page_lists_the_controls_in_doubt_and_the_clauses_to_recheck(fake_grc, monkeypatch):
    monkeypatch.setitem(FAKE, "drift", DRIFT)
    app = open_ciso_page()
    assert not app.exception
    assert [t.label for t in app.tabs][6] == "Compliance drift"
    assert any("1 control claims are in doubt" in w.value and "2 verified finding(s)" in w.value for w in app.warning)
    table = next(d.value for d in app.dataframe if "claimed status" in d.value.columns)
    assert list(table["control"]) == ["CTL-ACC-03: Object-level authorisation"]
    clauses = next(d.value for d in app.dataframe if "how many" in d.value.columns)
    assert list(clauses["framework"]) == ["ISO27001", "NIST_CSF"]
    assert any("Clauses to re-check" in s.value for s in app.subheader)
    assert any("Closing a flag after a re-check is not built" in c.value for c in app.caption)


def test_page_says_all_is_well_only_when_it_is(fake_grc, monkeypatch):
    monkeypatch.setitem(FAKE, "drift", {"flags": [], "clauses_in_doubt": {}, "verified_findings": 0})
    assert any("no verified Red finding has been received yet" in s.value for s in open_ciso_page().success)
    monkeypatch.setitem(FAKE, "drift", {"flags": [], "clauses_in_doubt": {}, "verified_findings": 3})
    shown = [s.value for s in open_ciso_page().success]
    assert "No control is in doubt." in shown and not any("received yet" in v for v in shown)


def test_text_from_the_drift_answer_is_shown_as_text(fake_grc, monkeypatch):
    hostile = FLAG | {"reason": "see http://evil.example or boss@evil.example"}
    monkeypatch.setitem(FAKE, "drift", DRIFT | {"flags": [hostile]})
    shown = [m.value for m in open_ciso_page().markdown if "evil.example" in m.value]
    assert shown == ["- `see http://evil.example or boss@evil.example`"]


def test_the_console_client_and_the_real_grc_agree_on_the_drift_route(monkeypatch):
    """No fake answers: the client against real GRC, after Red sends a verified finding."""
    import json
    import uuid

    from grc.contracts import find_contracts_dir

    monkeypatch.setenv("GRC_API_KEY", "console-key")
    monkeypatch.setenv("RED_API_KEY", "red-key")
    monkeypatch.setenv("BLUE_API_KEY", "blue-key")
    api = TestClient(create_app())
    c = GrcClient("http://grc", "console-key", "c.owner", "ciso")
    monkeypatch.setattr(GrcClient, "call", lambda self, method, path, **kw: _forward(api, self, method, path, **kw))
    assert c.drift() == {"flags": [], "clauses_in_doubt": {}, "verified_findings": 0}
    envelope = json.loads((find_contracts_dir() / "examples" / "valid" / "envelope_finding.json").read_text("utf-8"))
    envelope["event_id"] = str(uuid.uuid4())
    assert api.post("/api/v1/findings", json=envelope, headers={"X-TRIAD-Key": "red-key"}).status_code == 202
    data = c.drift()
    rows = drift_rows(data["flags"])
    assert len(rows) == 17 and {r["asset"] for r in rows} == {"AST-MOBILE-API"}
    assert all(r["Red findings"] == "FND-EXR-20261215-001-001" for r in rows)
    assert doubt_rows(data["clauses_in_doubt"])


# ---- breach notice (A-08, M12-03)
CLOCK = {"regulation": "GDPR", "article": "Art. 33", "recipient": "supervisory authority", "state": "running",
         "starts_at": "2026-12-15T10:02:50.320Z", "deadline": "2026-12-18T10:02:50.320Z", "remaining_sec": 172740,
         "reason": "72 h from detection."}
CLOCK = CLOCK | {"follow_up": None}
FOLLOW_UP = "Tell the data subject within three working days of the date of the report to the Center (Art. 7)."
PDPL = {"regulation": "EG-PDPL", "article": "Art. 7", "recipient": "Personal Data Protection Center",
        "state": "running", "starts_at": "2026-12-15T10:02:50.320Z", "deadline": "2026-12-18T10:02:50.320Z",
        "remaining_sec": 172740, "reason": "72 h from detection.", "follow_up": FOLLOW_UP}
UNKNOWN = {"regulation": "EG-XYZ", "article": None, "recipient": "a regulator", "state": "deadline_unknown",
           "starts_at": "2026-12-15T10:02:50.320Z", "deadline": None, "remaining_sec": None,
           "reason": "Deadline not known; waits for the text.", "follow_up": None}
STEP = {"role_id": "DUTY_OFFICER", "role": "IR duty officer", "duty": "Confirms it is a real incident",
        "within_min": 10, "reason": "high incident"}
BREACH = {"incident_id": "INC-1", "asset_id": "AST-MOBILE-API", "now": "2026-12-16T10:02:50.320Z",
          "clocks": [CLOCK, PDPL],
          "notices": [
              {"regulation": "GDPR", "recipient": "supervisory authority", "status": "draft", "sections": [
                  {"clause": "Art. 33(3)(a)", "title": "Nature of the breach", "text": "Incident INC-1 on the API",
                   "needs_human": True},
                  {"clause": "Art. 33(3)(d)", "title": "Measures taken or proposed",
                   "text": "Containment: virtual_patch", "needs_human": False}]},
              {"regulation": "EG-PDPL", "recipient": "Personal Data Protection Center", "status": "draft",
               "sections": [{"clause": "Art. 7(2)", "title": "Data protection officer details",
                             "text": "Data protection officer: [to fill in]", "needs_human": True}]}],
          "escalation": {"severity_used": "high", "steps": [STEP], "notes": ["Tier 1 asset: raised from low to high."]},
          "needs_human": "The DPO decides if this is a personal-data breach; nobody has sent a notice."}


@pytest.mark.parametrize("seconds,text", [(None, "no deadline known"), (172740, "47 h 59 min left"),
                                          (60, "0 h 1 min left"), (59, "0 h 0 min left"), (0, "0 h 0 min left"),
                                          (-120, "overdue by 0 h 2 min"), (-7500, "overdue by 2 h 5 min")])
def test_time_left_reads_like_a_countdown(seconds, text):
    assert time_left(seconds) == text


def test_clock_rows_say_when_the_deadline_is_not_known():
    gdpr, pdpl = clock_rows([CLOCK, UNKNOWN])
    assert gdpr == {"regulation": "GDPR", "article": "Art. 33", "state": "running",
                    "deadline (UTC)": "2026-12-18T10:02:50.320Z", "time": "47 h 59 min left",
                    "send to": "supervisory authority"}
    assert (pdpl["article"], pdpl["deadline (UTC)"], pdpl["time"]) == ("not known yet", "", "no deadline known")


def test_step_rows_give_minutes_who_why_and_duty():
    assert step_rows([STEP]) == [{"within (min)": 10, "who": "IR duty officer", "why": "high incident",
                                  "what they do": "Confirms it is a real incident"}]


def test_client_reads_the_breach_route_and_checks_the_id():
    seen = []
    ciso = client(lambda r: seen.append((r.method, r.url.path)) or httpx.Response(200, json=BREACH))
    assert ciso.breach("INC-EXR-20261215-001-01") == BREACH
    assert seen == [("GET", "/internal/v1/incidents/INC-EXR-20261215-001-01/breach")]
    with pytest.raises(GrcError, match="not a valid ID"):
        ciso.breach("../risks")
    assert len(seen) == 1                                                  # the bad ID sent nothing


def breach_page(monkeypatch, data=BREACH) -> AppTest:
    monkeypatch.setitem(FAKE, "breach", data)
    app = open_ciso_page()
    app.text_input(key="incident_id").set_value("INC-1").run()
    return app


def test_page_says_when_the_breach_route_is_not_deployed(fake_grc):
    app = open_ciso_page()
    app.text_input(key="incident_id").set_value("INC-1").run()
    assert any("waiting for the breach-notice endpoint" in i.value for i in app.info)


def test_page_shows_the_countdown_the_draft_notice_and_who_to_tell(fake_grc, monkeypatch):
    app = breach_page(monkeypatch)
    assert not app.exception and [t.label for t in app.tabs][-2:] == ["Breach notice", "Conflicts"]
    assert any("47 h 59 min left" in i.value and "GDPR" in i.value for i in app.info)
    assert any("EG-PDPL Art. 7: 47 h 59 min left" in i.value for i in app.info)
    assert any("After the report (EG-PDPL): " in c.value and "three working days" in c.value for c in app.caption)
    assert not any("After the report (GDPR)" in c.value for c in app.caption)
    table = next(d.value for d in app.dataframe if "deadline (UTC)" in d.value.columns)
    assert list(table["regulation"]) == ["GDPR", "EG-PDPL"]
    labels = [e.label for e in app.expander if "draft, not sent" in e.label]
    assert labels == ["Draft notice to the `supervisory authority` (draft, not sent)",
                      "Draft notice to the `Personal Data Protection Center` (draft, not sent)"]
    expander = next(e for e in app.expander if "supervisory authority" in e.label)
    texts = [m.value for m in expander.markdown]
    assert any("Art. 33(3)(a)" in t and "a person must fill this in" in t for t in texts)
    assert not any("Art. 33(3)(d)" in t and "must fill" in t for t in texts)
    who = next(d.value for d in app.dataframe if "within (min)" in d.value.columns)
    assert list(who["who"]) == ["IR duty officer"]
    captions = [c.value for c in app.caption]
    assert any("Tier 1 asset" in c for c in captions) and any("sends a message" in c for c in captions)


@pytest.mark.parametrize("state,shown", [("overdue", "error"), ("due_soon", "warning")])
def test_late_clocks_are_loud(fake_grc, monkeypatch, state, shown):
    late = CLOCK | {"state": state, "remaining_sec": -300 if state == "overdue" else 600}
    app = breach_page(monkeypatch, BREACH | {"clocks": [late]})
    text = "overdue by 0 h 5 min" if state == "overdue" else "0 h 10 min left"
    assert any(text in e.value for e in getattr(app, shown))


def test_a_clock_without_a_deadline_still_says_so(fake_grc, monkeypatch):
    app = breach_page(monkeypatch, BREACH | {"clocks": [UNKNOWN]})
    assert any("EG-XYZ" in i.value and "no deadline known" in i.value for i in app.info)
    assert not app.caption or not any("After the report" in c.value for c in app.caption)


def test_page_says_so_when_there_is_no_clock(fake_grc, monkeypatch):
    app = breach_page(monkeypatch, BREACH | {"clocks": [], "notices": []})
    assert any("No breach clock" in s.value for s in app.success)
    assert not [e for e in app.expander if "draft, not sent" in e.label]


def test_text_from_the_breach_answer_is_shown_as_text(fake_grc, monkeypatch):
    hostile = BREACH["notices"][0]["sections"][0] | {"text": "see http://evil.example or boss@evil.example"}
    app = breach_page(monkeypatch, BREACH | {"notices": [BREACH["notices"][0] | {"sections": [hostile]}]})
    shown = [m.value for m in app.markdown if "evil.example" in m.value]
    assert shown == ["`see http://evil.example or boss@evil.example`"]


def test_the_console_client_and_the_real_grc_agree_on_the_breach_route(monkeypatch):
    """No fake answers: the client against real GRC, after Blue sends an incident."""
    import json

    from grc.contracts import find_contracts_dir

    monkeypatch.setenv("GRC_API_KEY", "console-key")
    monkeypatch.setenv("RED_API_KEY", "red-key")
    monkeypatch.setenv("BLUE_API_KEY", "blue-key")
    api = TestClient(create_app())
    c = GrcClient("http://grc", "console-key", "c.owner", "ciso")
    monkeypatch.setattr(GrcClient, "call", lambda self, method, path, **kw: _forward(api, self, method, path, **kw))
    envelope = json.loads((find_contracts_dir() / "examples" / "valid" / "envelope_incident.json").read_text("utf-8"))
    assert api.post("/api/v1/incidents", json=envelope, headers={"X-TRIAD-Key": "blue-key"}).status_code == 202
    data = c.breach(envelope["payload"]["incident_id"])
    gdpr, pdpl = clock_rows(data["clocks"])
    assert (gdpr["regulation"], gdpr["deadline (UTC)"]) == ("GDPR", "2026-12-18T10:02:50.320Z")
    assert (pdpl["regulation"], pdpl["article"]) == ("EG-PDPL", "Art. 7")
    assert pdpl["deadline (UTC)"] == gdpr["deadline (UTC)"]
    assert [n["regulation"] for n in data["notices"]] == ["GDPR", "EG-PDPL"]
    assert [s["who"] for s in step_rows(data["escalation"]["steps"])][0] == "IR duty officer"


# ---- control mapping of a regulation (A-04 step 4, 419-V1)
LINK = {"control_id": "CTL-CRY-01", "control_name": "Encryption in transit", "control_status": "implemented",
        "relation": "partially_overlapping", "rationale": "TLS covers data in transit only.",
        "obligation_quote": "encryption of personal data", "control_quote": "All customer traffic uses TLS 1.2",
        "provenance": "llm", "status": "proposed", "decided_by": None, "decided_at": None, "decision_reason": None,
        "control_description": "Every page of the shop uses TLS.",
        "also_meets": {"ISO27001": ["A.8.24"], "PCI-DSS": ["4.2.1", "4.2.2"]}}
OBL = {"obligation_id": "OBL-GDPR-0001", "clause_id": "Article 32", "page_start": 51, "page_end": 52,
       "quote": "encryption of personal data", "verdict": "partly_met", "reasons": ["every link is partial"],
       "links": [LINK]}
OBL_NOT = {"obligation_id": "OBL-GDPR-0002", "clause_id": "Article 99", "page_start": 85, "page_end": 85,
           "quote": "enter into force", "verdict": "not_met", "reasons": ["framework-specific: a date"], "links": []}
MAPPING = {"code": "GDPR", "status": "done", "reason": None, "started_by": "c.owner",
           "started_at": "2026-12-24T09:00:00.000Z", "finished_at": "2026-12-24T09:05:00.000Z", "stale": False,
           "regulation": "GDPR", "note": "Draft. Links were proposed by the model.",
           "conflicts": "Conflicts between regulations are not decided here.",
           "totals": {"obligations": 2, "met": 0, "partly_met": 1, "not_met": 1, "not_reviewed": 0,
                      "not_applicable": 0, "links": 1,
                      "framework_specific": 1, "refused": 1, "approved": 0, "rejected": 0, "waiting": 1},
           "obligations": [OBL, OBL_NOT],
           "refused": [{"obligation_id": "OBL-GDPR-0001", "control_id": "CTL-LOG-01", "reason": "quote invented"}],
           "asset_gaps": [{"asset_id": "AST-A", "framework": "GDPR", "reason": "no control on this asset cites it"}],
           "control_gaps": [{"control_id": "CTL-X", "cites": ["GDPR"], "missing": ["ISO27001", "PCI-DSS"]}],
           "markdown": "# Mapping report: GDPR\n"}


def test_client_starts_and_reads_a_mapping_run_and_checks_the_code():
    seen = []
    ciso = client(lambda r: seen.append((r.method, r.url.path)) or httpx.Response(200, json={}))
    ciso.start_mapping("GDPR")
    ciso.mapping("GDPR")
    assert seen == [("POST", "/internal/v1/regulations/GDPR/mapping"), ("GET", "/internal/v1/regulations/GDPR/mapping")]
    for call in (ciso.start_mapping, ciso.mapping):
        with pytest.raises(GrcError, match="not a valid ID"):
            call("../risks")
    assert len(seen) == 2


@pytest.mark.parametrize("first,last,text", [(None, None, ""), (51, 51, "p. 51"), (51, 52, "pp. 51-52")])
def test_pages_read_like_a_citation(first, last, text):
    assert pages(first, last) == text


def test_mapping_rows_name_the_pages_the_verdict_and_the_controls_and_can_filter():
    rows = mapping_rows(MAPPING["obligations"])
    assert rows[0] == {"obligation": "OBL-GDPR-0001", "clause": "Article 32", "pages": "pp. 51-52",
                       "verdict": "Partly met", "controls": "CTL-CRY-01", "why not met": "every link is partial"}
    assert rows[1]["verdict"] == "Not met (framework-specific)" and rows[1]["controls"] == ""
    assert [r["obligation"] for r in mapping_rows(MAPPING["obligations"], "not_met")] == ["OBL-GDPR-0002"]
    assert mapping_rows(MAPPING["obligations"], "met") == []
    assert " | " in mapping_rows([OBL | {"reasons": ["a", "b"]}])[0]["why not met"]


def test_link_and_gap_rows_say_it_is_a_draft_and_name_the_other_frameworks():
    [row] = mapped_link_rows([LINK])
    assert row["control"] == "CTL-CRY-01: Encryption in transit" and row["relation"] == "partially_overlapping"
    assert row["also meets"] == "ISO27001 A.8.24; PCI-DSS 4.2.1, 4.2.2"
    assert row["decision"] == "Waiting for the CISO (proposed by llm)"
    assert mapped_link_rows([LINK | {"also_meets": {}}])[0]["also meets"] == "none"
    assert asset_gap_rows(MAPPING["asset_gaps"]) == [{"asset": "AST-A", "framework": "GDPR",
                                                      "why": "no control on this asset cites it"}]
    assert control_gap_rows(MAPPING["control_gaps"]) == [{"control": "CTL-X", "cites": "GDPR",
                                                          "missing": "ISO27001, PCI-DSS"}]


def mapping_page(monkeypatch, data=None, start: bool = True) -> AppTest:
    if data is not None:
        monkeypatch.setitem(FAKE, "mapping", data)
    app = open_ciso_page()
    app.text_input(key="reg_code").set_value("GDPR").run()
    return app


def test_page_says_when_the_mapping_endpoint_is_not_deployed(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch, "missing")
    assert any("waiting for the mapping endpoint" in i.value for i in app.info)


def test_a_grc_error_is_shown_as_an_error_not_as_no_run_yet(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch, "broken")
    assert any("database down" in w.value for w in app.warning)
    assert not any("No mapping run yet" in i.value for i in app.info)
    assert not [b for b in app.button if b.label.startswith("Map")]


def test_page_offers_to_start_when_nobody_has_mapped_it_yet(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch)
    assert any("No mapping run yet" in i.value for i in app.info)
    assert [b.label for b in app.button if b.label.startswith("Map")] == ["Map to controls"]


def test_starting_a_run_is_blocked_when_the_audit_log_is_offline(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch)
    next(b for b in app.button if b.label == "Map to controls").click()
    app.run()
    assert any("Audit log offline" in e.value for e in app.error)
    assert not any(path.endswith("/mapping") and method == "POST" for method, path, _ in fake_grc)


def test_starting_a_run_goes_to_grc_after_the_audit_entry(fake_grc, monkeypatch):
    written = []
    monkeypatch.setattr("console.context.record", lambda action, **kw: written.append((action, kw)) or True)
    app = mapping_page(monkeypatch)
    next(b for b in app.button if b.label == "Map to controls").click()
    app.run()
    assert written[-1][0] == "mapping.start" and written[-1][1]["target"] == "GDPR"
    assert ("POST", "/internal/v1/regulations/GDPR/mapping", None) in fake_grc
    assert any("Mapping started" in s.value for s in app.success)


def test_page_shows_the_totals_the_obligation_table_and_the_gaps(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch, MAPPING)
    assert not app.exception
    assert [m.label for m in app.metric] == list(VERDICTS.values())
    assert [m.value for m in app.metric] == ["0", "1", "1", "0", "0"]
    table = next(d.value for d in app.dataframe if "why not met" in d.value.columns)
    assert list(table["obligation"]) == ["OBL-GDPR-0001", "OBL-GDPR-0002"]
    labels = [e.label for e in app.expander]
    assert "OBL-GDPR-0001 (Article 32): Partly met" in labels
    assert "Proposals refused by the checks (1)" in labels
    assert any(label.startswith("Assets that follow a framework no implemented control cites (1)") for label in labels)
    assert any(label.startswith("Controls that meet one framework but not another (1)") for label in labels)
    assert any("not decided here" in i.value for i in app.info)
    assert any("Draft." in c.value for c in app.caption)
    assert any("2 obligations" in m.value and "1 links accepted" in m.value for m in app.markdown)


def test_a_public_bodys_duty_is_shown_as_not_applicable_not_as_a_gap(fake_grc, monkeypatch):
    duty = OBL | {"verdict": "not_applicable", "reasons": ["the obligation tells a public body what to do"]}
    totals = MAPPING["totals"] | {"obligations": 1, "partly_met": 0, "not_met": 0, "not_applicable": 1}
    app = mapping_page(monkeypatch, MAPPING | {"obligations": [duty], "totals": totals})
    assert not app.exception
    assert [m.value for m in app.metric] == ["0", "0", "0", "0", "1"]
    text = [m.value for m in app.markdown]
    assert "- Not applicable: `the obligation tells a public body what to do`" in text
    assert not any(t.startswith("- Gap:") for t in text)


def test_the_filter_narrows_the_table_and_the_cards(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch, MAPPING)
    app.selectbox(key="map-filter-GDPR").select("not_met").run()
    table = next(d.value for d in app.dataframe if "why not met" in d.value.columns)
    assert list(table["obligation"]) == ["OBL-GDPR-0002"]
    cards = [e.label for e in app.expander if e.label.startswith("OBL-")]
    assert cards == ["OBL-GDPR-0002 (Article 99): Not met (framework-specific)"]


def test_a_run_that_is_not_finished_or_failed_shows_no_report(fake_grc, monkeypatch):
    running = {"code": "GDPR", "status": "processing", "reason": None, "started_by": "c.owner",
               "started_at": "2026-12-24T09:00:00.000Z", "finished_at": None, "stale": False}
    app = mapping_page(monkeypatch, running)
    assert any("Mapping is running" in i.value for i in app.info) and not app.metric
    app = mapping_page(monkeypatch, running | {"status": "failed", "reason": "RuntimeError: model server is down"})
    assert any("The mapping run failed" in e.value and "model server is down" in e.value for e in app.error)
    assert not app.metric


def test_a_stale_run_is_flagged_but_still_shown(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch, MAPPING | {"stale": True})
    assert any("belong to the old text" in w.value for w in app.warning) and app.metric


def test_text_from_the_mapping_answer_is_shown_as_text(fake_grc, monkeypatch):
    hostile = OBL | {"quote": "see http://evil.example or boss@evil.example",
                     "reasons": ["see http://evil.example or boss@evil.example"]}
    app = mapping_page(monkeypatch, MAPPING | {"obligations": [hostile]})
    shown = [m.value for m in app.markdown if "evil.example" in m.value]
    assert shown == ["> `see http://evil.example or boss@evil.example`",  # the review, then the obligation card
                     "Law: `see http://evil.example or boss@evil.example`",
                     "- Gap: `see http://evil.example or boss@evil.example`"]


def test_only_the_first_cards_are_drawn_for_a_long_law(fake_grc, monkeypatch):
    many = [OBL | {"obligation_id": f"OBL-GDPR-{n:04d}"} for n in range(1, 61)]
    app = mapping_page(monkeypatch, MAPPING | {"obligations": many})
    assert len([e for e in app.expander if e.label.startswith("OBL-")]) == 50
    assert any("first 50 of 60" in c.value for c in app.caption)
    table = next(d.value for d in app.dataframe if "why not met" in d.value.columns)
    assert len(table) == 60                                              # the table still lists all of them


def test_the_console_client_and_the_real_grc_agree_on_the_mapping_routes(monkeypatch):
    """No fake answers: start a run on a stored regulation with a fake model, then read it back."""
    from types import SimpleNamespace

    from grc.ingest.obligations import Extraction, Obligation
    from grc.ingest.registry import MemoryRegulationStore

    monkeypatch.setenv("GRC_API_KEY", "console-key")
    regulations = MemoryRegulationStore()
    regulations.start("GDPR", "gdpr.pdf", 88, 99)
    regulations.finish("GDPR", Extraction([Obligation(
        "OBL-GDPR-0001", "GDPR", "Article 32", 51, 51, "encryption of personal data", "secure", "controller",
        "llm:fake")], []))

    class Model:
        def complete_json(self, **_):
            return SimpleNamespace(model="fake", data={"links": [], "no_control_rationale": "Not a technical duty."})

    api = TestClient(create_app(llm_factory=Model, regulation_store=regulations))
    c = GrcClient("http://grc", "console-key", "c.owner", "ciso")
    monkeypatch.setattr(GrcClient, "call", lambda self, method, path, **kw: _forward(api, self, method, path, **kw))
    with pytest.raises(GrcError) as nothing_yet:
        c.mapping("GDPR")
    assert nothing_yet.value.status == 404 and not nothing_yet.value.missing_route    # a normal state
    assert c.start_mapping("GDPR")["status"] == "processing"
    data = c.mapping("GDPR")
    [row] = mapping_rows(data["obligations"])
    assert (row["verdict"], row["pages"]) == ("Not met (framework-specific)", "p. 51")
    assert data["totals"]["framework_specific"] == 1 and data["markdown"].startswith("# Mapping report")


# ---- review of the mapping links (A-04): the CISO approves or rejects one link at a time
LINK_2 = LINK | {"control_id": "CTL-CRY-02", "control_name": "Encryption at rest"}
DONE_LINK = LINK | {"control_id": "CTL-ACC-01", "status": "rejected", "decided_by": "c.owner",
                    "decided_at": "2026-12-25T10:00:00.000Z", "decision_reason": "Not about access."}
REVIEW = MAPPING | {"obligations": [OBL | {"links": [LINK, LINK_2, DONE_LINK]}, OBL_NOT],
                    "totals": MAPPING["totals"] | {"links": 3, "waiting": 2, "rejected": 1}}
FIRST = "OBL-GDPR-0001 -> CTL-CRY-01"
RUN_AT = MAPPING["finished_at"]


def review_button(app: AppTest, decision: str, name: str = FIRST):
    return next(b for b in app.button if b.key == f"rv-{decision}-GDPR-{RUN_AT}-{name}")


def test_links_to_review_picks_a_status_and_leaves_out_public_body_duties():
    names = [k["control_id"] for k in links_to_review(REVIEW["obligations"], "proposed")]
    assert names == ["CTL-CRY-01", "CTL-CRY-02"]
    [rejected] = links_to_review(REVIEW["obligations"], "rejected")
    assert (rejected["control_id"], rejected["law"], rejected["pages"]) == (
        "CTL-ACC-01", "encryption of personal data", "pp. 51-52")
    assert links_to_review([OBL | {"verdict": "not_applicable"}], "proposed") == []


def test_a_decision_is_shown_with_its_name_and_a_rejected_control_is_not_listed():
    assert mapped_link_rows([DONE_LINK])[0]["decision"] == (
        "Rejected by c.owner at 2026-12-25T10:00:00.000Z: Not about access.")
    approved = DONE_LINK | {"status": "human_approved", "decision_reason": ""}
    assert mapped_link_rows([approved])[0]["decision"] == "Approved by c.owner at 2026-12-25T10:00:00.000Z"
    assert mapping_rows(REVIEW["obligations"])[0]["controls"] == "CTL-CRY-01, CTL-CRY-02"


def test_the_review_shows_both_texts_and_only_the_waiting_links(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch, REVIEW)
    assert not app.exception
    assert app.selectbox(key=f"rv-link-GDPR-{RUN_AT}-proposed").options == [FIRST, "OBL-GDPR-0001 -> CTL-CRY-02"]
    text = [m.value for m in app.markdown]
    assert "**2** waiting · **0** approved · **1** rejected" in text
    assert "> `encryption of personal data`" in text
    assert "> `Encryption in transit`: `Every page of the shop uses TLS.`" in text
    assert "The model says **partially overlapping**: `TLS covers data in transit only.`" in text


def test_rejecting_a_link_audits_first_then_goes_to_grc(fake_grc, monkeypatch):
    written = []
    monkeypatch.setattr("console.context.record", lambda action, **kw: written.append((action, kw)) or True)
    app = mapping_page(monkeypatch, REVIEW)
    app.text_input(key=f"rv-reason-GDPR-{RUN_AT}-{FIRST}").set_value("Covers the shop only.").run()
    review_button(app, "reject").click()
    app.run()
    assert written[-1][0] == "mapping.link_reject" and written[-1][1]["target"] == FIRST
    assert written[-1][1]["reason"] == "Covers the shop only."
    assert ("POST", "/internal/v1/regulations/GDPR/mapping/decisions", {
        "run_finished_at": RUN_AT, "obligation_id": "OBL-GDPR-0001", "control_id": "CTL-CRY-01",
        "decision": "reject", "reason": "Covers the shop only."}) in fake_grc
    assert any(s.value == f"Saved: reject {FIRST}." for s in app.success)


def test_no_decision_is_sent_when_the_audit_log_is_offline(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch, REVIEW)
    review_button(app, "approve").click()
    app.run()
    assert any("Audit log offline" in e.value for e in app.error)
    assert not any(path.endswith("/decisions") for _, path, _ in fake_grc)
    assert not any("Saved" in s.value for s in app.success)


def test_a_grc_refusal_of_a_link_decision_is_shown(fake_grc, monkeypatch):
    monkeypatch.setattr("console.context.record", lambda action, **kw: True)
    original = grc_client.GrcClient.call

    def refuse(self, method, path, **kwargs):
        if path.endswith("/decisions"):
            raise GrcError("GRC answered 422: a rejection needs a reason of at least 10 characters", 422)
        return original(self, method, path, **kwargs)

    monkeypatch.setattr(grc_client.GrcClient, "call", refuse)
    app = mapping_page(monkeypatch, REVIEW)
    review_button(app, "reject").click()
    app.run()
    assert any("at least 10 characters" in e.value for e in app.error)
    assert not any("Saved" in s.value for s in app.success)


def test_a_stale_run_can_be_read_but_not_decided(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch, REVIEW | {"stale": True})
    assert app.selectbox(key=f"rv-link-GDPR-{RUN_AT}-proposed").options
    assert not [b for b in app.button if (b.key or "").startswith("rv-")]


def test_decided_links_show_who_decided_and_an_empty_list_says_so(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch, REVIEW)
    app.selectbox(key="rv-status-GDPR").select("rejected").run()
    assert any("Rejected by c.owner" in i.value and "Not about access." in i.value for i in app.info)
    app.selectbox(key="rv-status-GDPR").select("human_approved").run()
    assert any("No link here." in i.value for i in app.info)


def test_map_again_needs_a_tick_when_it_would_lose_reviews(fake_grc, monkeypatch):
    monkeypatch.setattr("console.context.record", lambda action, **kw: True)
    app = mapping_page(monkeypatch, REVIEW)
    assert app.button(key="map-GDPR").disabled
    box = app.checkbox(key="map-sure-GDPR")
    assert box.label == "Start again and lose 1 review decision(s)"
    box.check().run()
    assert not app.button(key="map-GDPR").disabled
    app.button(key="map-GDPR").click().run()
    assert ("POST", "/internal/v1/regulations/GDPR/mapping", None) in fake_grc


def test_map_again_needs_no_tick_before_the_first_review(fake_grc, monkeypatch):
    app = mapping_page(monkeypatch, MAPPING)
    assert not app.button(key="map-GDPR").disabled and not [c for c in app.checkbox if c.key == "map-sure-GDPR"]


def test_the_console_client_and_the_real_grc_agree_on_the_decision_route(monkeypatch):
    """No fake answers: map one obligation with a fake model, reject its link, and see the verdict change."""
    from types import SimpleNamespace

    from grc.ingest.obligations import Extraction, Obligation
    from grc.ingest.registry import MemoryRegulationStore

    monkeypatch.setenv("GRC_API_KEY", "console-key")
    regulations = MemoryRegulationStore()
    regulations.start("GDPR", "gdpr.pdf", 88, 99)
    regulations.finish("GDPR", Extraction([Obligation(
        "OBL-GDPR-0001", "GDPR", "Article 32", 51, 51, "encryption of personal data in transit", "secure",
        "controller", "llm:fake")], []))
    proposal = {"control_id": "CTL-CRY-01", "relation": "equivalent",
                "rationale": "TLS encrypts the data between the shop and the customer.",
                "obligation_quote": "encryption of personal data",
                "control_quote": "All customer and admin traffic uses TLS 1.2"}

    class Model:
        def complete_json(self, **_):
            return SimpleNamespace(model="fake", data={"links": [proposal], "no_control_rationale": ""})

    api = TestClient(create_app(llm_factory=Model, regulation_store=regulations))
    c = GrcClient("http://grc", "console-key", "c.owner", "ciso")
    monkeypatch.setattr(GrcClient, "call", lambda self, method, path, **kw: _forward(api, self, method, path, **kw))
    c.start_mapping("GDPR")
    run = c.mapping("GDPR")
    [link] = links_to_review(run["obligations"], "proposed")
    assert mapping_rows(run["obligations"])[0]["verdict"] == "Met" and link["control_description"]
    c.decide_link("GDPR", run["finished_at"], link, "reject", "Only the web shop uses TLS here.")
    [row] = mapping_rows(c.mapping("GDPR")["obligations"])
    assert (row["verdict"], row["controls"]) == ("Not reviewed", "")


# ---- conflict screen (A-04, OQ-04)
def side(regulation, article, quote=None, status="ok"):
    obligations = [{"obligation_id": f"OBL-{regulation}-0001", "clause_id": article, "page_start": 52, "page_end": 53,
                    "quote": quote, "obligation": "x"}] if quote else []
    return {"regulation": regulation, "article": article, "document": f"{regulation.lower()}.pdf" if quote else None,
            "uploaded_at": "2026-12-23T10:00:00.000Z", "obligations": obligations, "status": status,
            "note": "" if status == "ok" else f"{regulation} is {status}."}


READY = {"pair_id": "CAND-STORE-ABROAD", "topic": "Can personal data be stored abroad?", "why": "They differ.",
         "sides": [side("GDPR", "Article 45", "transfer needs no specific authorisation"),
                   side("PDPL", "Article 14", "a licence from the Center is required")],
         "ready": True, "decision": None, "decisions_made": 0}
WAITING = {"pair_id": "CAND-ERASURE", "topic": "When must data be erased?", "why": "Needs a close reading.",
           "sides": [side("GDPR", "Article 17", "erase without undue delay"),
                     side("PDPL", "Article 3", None, status="not_uploaded")],
           "ready": False, "decision": None, "decisions_made": 0}
DECIDED = READY | {"pair_id": "CAND-REPORT-DUTY", "decisions_made": 1, "decision": {
    "pair_id": "CAND-REPORT-DUTY", "decision": "conflict", "reason": "Quotes differ on the exemption.",
    "decided_by": "c.owner", "role": "ciso", "decided_at": "2026-12-23T11:00:00.000Z", "uploads": {}, "stale": False}}
SCREEN = {"now": "2026-12-23T11:00:00.000Z", "note": "These are candidates. GRC does not decide.",
          "counts": {"conflict": 1, "no_conflict": 0, "unsure": 0, "undecided": 2},
          "pairs": [DECIDED, READY, WAITING]}


def conflict_page(monkeypatch, data=None) -> AppTest:
    if data is not None:
        monkeypatch.setitem(FAKE, "conflicts", data)
    return open_ciso_page()


def test_conflict_rows_say_who_decided_and_flag_old_decisions():
    rows = conflict_rows(SCREEN)
    assert [r["candidate"] for r in rows] == ["CAND-REPORT-DUTY", "CAND-STORE-ABROAD", "CAND-ERASURE"]
    assert rows[0]["reviewer decision"] == "A real conflict" and rows[1]["reviewer decision"] == "undecided"
    assert rows[1]["sides"] == "GDPR Article 45 vs PDPL Article 14"
    assert [r["quotes ready"] for r in rows] == ["yes", "yes", "no"]
    stale = SCREEN["pairs"][0] | {"decision": SCREEN["pairs"][0]["decision"] | {"stale": True}}
    assert conflict_rows({"pairs": [stale]})[0]["reviewer decision"] == "A real conflict (old upload)"


def test_client_reads_the_screen_and_posts_a_decision():
    seen = []
    ciso = client(lambda r: seen.append((r.method, r.url.path, r.content)) or httpx.Response(200, json=SCREEN))
    assert ciso.conflicts() == SCREEN
    ciso.decide_conflict("CAND-ERASURE", "unsure", "Need the rules.")
    assert seen[0][:2] == ("GET", "/internal/v1/conflicts")
    assert seen[1][:2] == ("POST", "/internal/v1/conflicts/CAND-ERASURE/decision")
    assert json.loads(seen[1][2]) == {"decision": "unsure", "reason": "Need the rules."}
    with pytest.raises(GrcError, match="not a valid ID"):
        ciso.decide_conflict("../risks", "conflict", "A long enough reason.")
    assert len(seen) == 2                                                  # the bad ID sent nothing


def test_conflict_tab_is_last_and_shows_the_table_and_the_counts(fake_grc, monkeypatch):
    app = conflict_page(monkeypatch, SCREEN)
    assert not app.exception and [t.label for t in app.tabs][-1] == "Conflicts"
    assert any("GRC does not decide" in c.value for c in app.caption)
    assert any("**1** marked a real conflict" in m.value and "**2** undecided" in m.value for m in app.markdown)
    table = next(d.value for d in app.dataframe if "reviewer decision" in d.value.columns)
    assert list(table["candidate"]) == ["CAND-REPORT-DUTY", "CAND-STORE-ABROAD", "CAND-ERASURE"]


def test_both_citations_are_shown_side_by_side(fake_grc, monkeypatch):
    app = conflict_page(monkeypatch, SCREEN)
    markdown = [m.value for m in app.markdown]
    assert f"> {plain('transfer needs no specific authorisation')}" in markdown
    assert f"> {plain('a licence from the Center is required')}" in markdown
    captions = [c.value for c in app.caption]
    assert f"Document: {plain('gdpr.pdf')}" in captions and f"Document: {plain('pdpl.pdf')}" in captions
    assert f"{plain('Article 45')}, pp. 52-53, {plain('OBL-GDPR-0001')}" in captions
    assert f"**{plain('GDPR')} · {plain('Article 45')}**" in markdown
    assert f"**{plain('PDPL')} · {plain('Article 14')}**" in markdown


def test_a_side_without_a_quote_says_why_and_blocks_the_decision(fake_grc, monkeypatch):
    app = conflict_page(monkeypatch, SCREEN)
    assert any(plain("PDPL is not_uploaded.") in w.value for w in app.warning)
    assert any("A decision needs both quotes." in c.value for c in app.caption)
    keys = [s.key for s in app.selectbox]
    assert "cf-choice-CAND-STORE-ABROAD" in keys and "cf-choice-CAND-ERASURE" not in keys


def test_an_earlier_decision_is_shown_with_who_and_why(fake_grc, monkeypatch):
    app = conflict_page(monkeypatch, SCREEN)
    assert any(f"Decision: A real conflict by {plain('c.owner')}" in i.value
               and plain("Quotes differ on the exemption.") in i.value for i in app.info)
    stale = SCREEN["pairs"][0] | {"decision": SCREEN["pairs"][0]["decision"] | {"stale": True}}
    app = conflict_page(monkeypatch, SCREEN | {"pairs": [stale]})
    assert any("uploaded again" in i.value for i in app.info)


def test_text_from_the_law_is_shown_as_plain_text(fake_grc, monkeypatch):
    hostile = side("GDPR", "Article 45", "see http://evil.example or boss@evil.example")
    app = conflict_page(monkeypatch, SCREEN | {"pairs": [READY | {"sides": [hostile, READY["sides"][1]]}]})
    shown = " ".join(m.value for m in app.markdown)
    assert "evil.example" in shown and "](http" not in shown and "<http" not in shown


def test_saving_a_decision_is_blocked_when_the_audit_log_is_offline(fake_grc, monkeypatch):
    app = conflict_page(monkeypatch, SCREEN)
    app.text_area(key="cf-reason-CAND-STORE-ABROAD").set_value("Both quotes read; they differ.").run()
    next(b for b in app.button if b.key == "cf-save-CAND-STORE-ABROAD").click()
    app.run()
    assert any("Audit log offline" in e.value for e in app.error)
    assert not any("/conflicts/" in path and method == "POST" for method, path, _ in fake_grc)


def test_saving_a_decision_audits_first_then_goes_to_grc(fake_grc, monkeypatch):
    written = []
    monkeypatch.setattr("console.context.record", lambda action, **kw: written.append((action, kw)) or True)
    app = conflict_page(monkeypatch, SCREEN)
    app.selectbox(key="cf-choice-CAND-STORE-ABROAD").select("no_conflict")
    app.text_area(key="cf-reason-CAND-STORE-ABROAD").set_value("Both quotes read; they agree.").run()
    next(b for b in app.button if b.key == "cf-save-CAND-STORE-ABROAD").click()
    app.run()
    assert written[-1][0] == "conflict.decide" and written[-1][1]["target"] == "CAND-STORE-ABROAD"
    assert written[-1][1]["reason"] == "no_conflict: Both quotes read; they agree."
    assert ("POST", "/internal/v1/conflicts/CAND-STORE-ABROAD/decision",
            {"decision": "no_conflict", "reason": "Both quotes read; they agree."}) in fake_grc
    assert any("Saved" in s.value for s in app.success)


def test_a_grc_refusal_to_save_is_shown_not_hidden(fake_grc, monkeypatch):
    monkeypatch.setattr("console.context.record", lambda action, **kw: True)
    original = grc_client.GrcClient.call

    def refuse(self, method, path, **kwargs):
        if method == "POST" and "/conflicts/" in path:
            raise GrcError("GRC answered 422: write a reason of at least 10 characters", 422)
        return original(self, method, path, **kwargs)

    monkeypatch.setattr(grc_client.GrcClient, "call", refuse)
    app = conflict_page(monkeypatch, SCREEN)
    next(b for b in app.button if b.key == "cf-save-CAND-STORE-ABROAD").click()
    app.run()
    assert any("at least 10 characters" in e.value for e in app.error)
    assert not any("Saved" in s.value for s in app.success)


def test_a_grc_error_on_the_conflict_tab_is_shown(fake_grc, monkeypatch):
    app = conflict_page(monkeypatch, "broken")
    assert any("database down" in w.value for w in app.warning)
    assert not any((e.key or "").startswith("cf-") for e in app.selectbox)


def test_with_no_regulation_uploaded_every_candidate_is_undecided_and_blocked(fake_grc, monkeypatch):
    empty = {"pair_id": "CAND-X", "topic": "t", "why": "w", "ready": False, "decision": None, "decisions_made": 0,
             "sides": [side("GDPR", "Article 1", None, "not_uploaded"),
                       side("PDPL", "Article 2", None, "not_uploaded")]}
    counts = {"conflict": 0, "no_conflict": 0, "unsure": 0, "undecided": 1}
    app = conflict_page(monkeypatch, SCREEN | {"counts": counts, "pairs": [empty]})
    assert not app.exception and any("**1** undecided" in m.value for m in app.markdown)
    assert not [b for b in app.button if b.label == "Save decision"]


# --- console polish: one incident box, plain words in the AAR, a run hint, wrapping tabs ---------------------------

AAR = {"incident_id": "INC-EXR-20261223-001-01", "asset_id": "AST-MOBILE-API", "tier": 2, "technique": "T1190",
       "status": "draft", "provenance": "rules", "suggestions": [], "checks": [
           {"metric": "MTTD", "against": "tier target", "basis": "grc_target", "value_minutes": 0.8,
            "target_minutes": 5, "verdict": "met"},
           {"metric": "MTTR", "against": "RTO", "basis": "rto", "value_minutes": None, "target_minutes": 240,
            "verdict": "not_yet"},
           {"metric": "MTTC", "against": "tier target", "basis": "grc_target", "value_minutes": 12.5,
            "target_minutes": 10, "verdict": "missed"}]}


def test_aar_rows_use_plain_words_and_never_show_none_or_raw_codes():
    rows = aar_rows(AAR)
    assert [(r["value (min)"], r["target (min)"], r["verdict"]) for r in rows] == [
        ("0.8", "5", "met"), ("not measured", "240", "not yet"), ("12.5", "10", "missed")]
    assert "None" not in str(rows) and "not_yet" not in str(rows)


def test_aar_columns_stay_one_type_so_the_table_does_not_turn_into_a_conversion_warning():
    rows = aar_rows(AAR)
    for column in ("value (min)", "target (min)", "verdict"):
        assert {type(r[column]) for r in rows} == {str}


def test_an_unknown_verdict_is_shown_as_it_came_not_hidden():
    row = aar_rows({"checks": [{"metric": "M", "against": "a", "value_minutes": 1, "target_minutes": 2,
                                "verdict": "odd"}]})[0]
    assert row["verdict"] == "odd"


@pytest.mark.parametrize("incident, run", [("INC-EXR-20261223-001-01", "EXR-20261223-001"),
                                           ("  INC-EXR-20261223-LIVE-02 ", "EXR-20261223-LIVE"),
                                           ("INC-1", None), ("", None), ("INC-EXR-20261223-001", None),
                                           ("XINC-EXR-20261223-001-01", None), ("INC-EXR-2026-001-01", None),
                                           ("INC-EXR-20261223-001-01-x", None)])
def test_run_of_an_incident(incident, run):
    assert run_of(incident) == run


def test_the_aar_explains_what_not_yet_means(fake_grc, monkeypatch):
    monkeypatch.setitem(FAKE, "aar", AAR)
    app = open_ciso_page()
    app.text_input(key="incident_id").set_value("INC-EXR-20261223-001-01").run()
    assert any("not yet = the time cannot be measured yet" in c.value for c in app.caption)


def test_the_incident_is_typed_once_and_both_tabs_use_it(fake_grc, monkeypatch):
    monkeypatch.setitem(FAKE, "aar", AAR)
    monkeypatch.setitem(FAKE, "breach", BREACH)
    app = open_ciso_page()
    assert [t.key for t in app.text_input if "incident" in (t.label or "").lower()] == ["incident_id"]
    assert sum("Type the Blue incident ID above" in c.value for c in app.caption) == 2     # AAR tab and Breach tab
    app.text_input(key="incident_id").set_value("INC-EXR-20261223-001-01").run()
    assert not app.exception
    assert not any("Type the Blue incident ID above" in c.value for c in app.caption)
    seen = [path for _, path, _ in fake_grc]
    assert "/internal/v1/incidents/INC-EXR-20261223-001-01/aar" in seen
    assert "/internal/v1/incidents/INC-EXR-20261223-001-01/breach" in seen
    table = next(d.value for d in app.dataframe if "verdict" in d.value.columns)
    assert list(table["verdict"]) == ["met", "not yet", "missed"]


def test_no_incident_means_no_request_to_grc(fake_grc):
    open_ciso_page()
    assert not any("/incidents/" in path for _, path, _ in fake_grc)


def test_the_trace_tab_offers_the_run_of_the_incident_and_one_click_fills_it(fake_grc):
    app = open_ciso_page()
    assert not [b for b in app.button if b.key == "use_run"]                              # nothing to offer yet
    app.text_input(key="incident_id").set_value("INC-EXR-20261223-001-01").run()
    button = next(b for b in app.button if b.key == "use_run")
    assert button.label == "Use the run of the incident above: EXR-20261223-001"
    button.click().run()
    assert app.text_input(key="trace_run").value == "EXR-20261223-001"
    assert not [b for b in app.button if b.key == "use_run"]                              # already filled: no offer


def test_the_trace_tab_offers_nothing_for_an_id_that_has_no_run(fake_grc):
    app = open_ciso_page()
    app.text_input(key="incident_id").set_value("INC-1").run()
    assert not [b for b in app.button if b.key == "use_run"]


def test_the_tabs_wrap_instead_of_hiding_behind_a_scroll_arrow(fake_grc):
    app = open_ciso_page()
    assert any("flex-wrap:wrap" in m.value and "[role='tablist']" in m.value for m in app.markdown)
    assert len(app.tabs) == 11


def test_the_aar_shows_the_note_about_an_ip_block(fake_grc, monkeypatch):
    note = "MTTR is not measured: the attack was contained with an IP block (30.0 min)."
    aar = {"incident_id": "INC-1", "asset_id": "AST-MOBILE-API", "tier": 2, "technique": "T1190", "status": "draft",
           "provenance": "deterministic", "suggestions": [], "notes": [note], "checks": [
               {"metric": "MTTR", "against": "RTO", "basis": "rto", "value_minutes": None, "target_minutes": 240,
                "verdict": "not_yet"}]}
    monkeypatch.setattr(GrcClient, "aar", lambda self, incident_id: aar)
    app = open_ciso_page()
    app.text_input[0].set_value("INC-1").run()
    assert not app.exception
    assert [i.value for i in app.info if "IP block" in i.value] == [plain(note)]   # text, not Markdown


def test_the_aar_shows_no_note_for_a_normal_incident(fake_grc, monkeypatch):
    aar = {"incident_id": "INC-1", "asset_id": "AST-MOBILE-API", "tier": 2, "technique": "T1190", "status": "draft",
           "provenance": "deterministic", "suggestions": [], "notes": [], "checks": []}
    monkeypatch.setattr(GrcClient, "aar", lambda self, incident_id: aar)
    app = open_ciso_page()
    app.text_input[0].set_value("INC-1").run()
    assert not app.exception and not any("IP block" in i.value for i in app.info)


def regulation_box(app):
    return next(t for t in app.text_input if t.label == "Regulation code")


def regulation_answer(skipped: list[dict]) -> dict:
    return {"code": "GDPR", "filename": "gdpr.pdf", "pages": 88, "clause_count": 126, "status": "done", "reason": None,
            "obligations": [], "rejected": [], "skipped": skipped}


def test_the_regulation_tab_warns_that_some_text_was_not_read(fake_grc, monkeypatch):
    skipped = [{"clause_id": "Article 28", "part": 1, "chars": 6000, "reason": "cut at max_tokens"},
               {"clause_id": "Article 28", "part": 2, "chars": 900, "reason": "cut at max_tokens"},
               {"clause_id": "Article 44", "part": 1, "chars": 700, "reason": "cut at max_tokens"}]
    monkeypatch.setattr(GrcClient, "regulation", lambda self, code: regulation_answer(skipped))
    app = open_ciso_page()
    regulation_box(app).set_value("GDPR").run()
    assert not app.exception
    assert [w.value for w in app.warning if "NOT read" in w.value] == [
        "3 part(s) of the text were NOT read: the model gave no valid answer. A person must read them: "
        + plain("Article 28, Article 44") + "."]


def test_the_regulation_tab_shows_no_warning_when_nothing_was_skipped(fake_grc, monkeypatch):
    monkeypatch.setattr(GrcClient, "regulation", lambda self, code: regulation_answer([]))
    app = open_ciso_page()
    regulation_box(app).set_value("GDPR").run()
    assert not app.exception and not [w for w in app.warning if "NOT read" in w.value]


# ---- budget optimizer (G-07, 419-P3): the page asks the real GRC, with the real synthetic safeguards file
def optimizer_table(app):
    return next(d.value for d in app.dataframe if "points reduced" in d.value.columns)


def optimizer_totals(app) -> str:
    return next(m.value for m in app.markdown if "risk points reduced" in m.value)


def test_optimizer_rows_put_the_best_value_first_and_split_off_the_rest():
    def item(sid, per):
        return {"safeguard_id": sid, "name": "n", "risk_id": "R", "control_id": None, "cost_egp": 10,
                "score_before": 9, "score_after": 3, "reduction": 6, "points_per_100k": per}
    plan = {"chosen": [item("SG-01", 5.0), item("SG-02", 30.0)],
            "reasons": [{"safeguard_id": s, "text": f"why {s}"} for s in ("SG-01", "SG-02", "SG-03")]}
    rows = optimizer_rows(plan)
    assert [r["safeguard"] for r in rows] == ["SG-02", "SG-01"] and rows[0]["control"] == ""
    assert (rows[0]["score before"], rows[0]["score after"], rows[0]["points reduced"]) == (9, 3, 6)
    assert not_chosen_rows(plan) == [{"safeguard": "SG-03", "why not": "why SG-03"}]


def test_optimizer_tab_shows_the_plan_and_a_new_budget_changes_it(fake_grc):
    app = open_ciso_page()
    assert not app.exception
    assert set(optimizer_table(app)["safeguard"]) == {"SG-02", "SG-10", "SG-11"}            # the evidence file's sets
    assert optimizer_totals(app) == ("**16 risk points reduced** · cost 90,000 EGP · 10,000 EGP left · "
                                     "17.78 points per 100,000 EGP")
    app.number_input(key="opt_budget").set_value(200_000).run()
    assert set(optimizer_table(app)["safeguard"]) == {"SG-01", "SG-09", "SG-11", "SG-14"}
    assert optimizer_totals(app).startswith("**29 risk points reduced** · cost 200,000 EGP · 0 EGP left")
    assert any(e.label == "Why the others were not chosen (10)" for e in app.expander)
    assert any("one-time only" in c.value and "combined effects are not modelled" in c.value for c in app.caption)


def test_optimizer_tab_sends_the_method_and_the_starting_risk(fake_grc):
    app = open_ciso_page()
    app.selectbox(key="opt_method").select("octave_allegro").run()
    app.selectbox(key="opt_before").select("live").run()
    body = [c[2] for c in fake_grc if c[1] == "/internal/v1/optimizer"][-1]
    assert body == {"budget_egp": 100_000, "method": "octave_allegro", "before": "live"}
    assert any("No safeguard is chosen" in i.value for i in app.info)                       # Octave ignores likelihood


@pytest.mark.parametrize("error,kind,text", [
    (GrcError("GRC answered 404: Not Found", 404, missing_route=True), "info", "waiting for the safeguard optimizer"),
    (GrcError("GRC answered 503: safeguards file is missing", 503), "warning", "safeguards file is missing")])
def test_optimizer_tab_says_why_there_is_no_plan(fake_grc, monkeypatch, error, kind, text):
    monkeypatch.setitem(FAKE, "optimizer", error)
    app = open_ciso_page()
    assert not app.exception and not any("risk points reduced" in m.value for m in app.markdown)
    assert any(text in box.value for box in getattr(app, kind))


# ---- STRIDE threats on the Risk register tab (A-05)
def threats(status="done", proposal="proposed", reason=None):
    return {"asset_id": "AST-SHOP-WEB", "status": status, "reason": reason, "proposals": [] if proposal is None else [
        {"proposal_id": "STR-AST-SHOP-WEB-001", "stride_category": "Spoofing", "threat": "A stolen session is reused.",
         "why_this_asset": "Customers sign in here.", "status": proposal, "reviewed_by": None, "review_note": None}]}


def stride_page(monkeypatch, fake_grc, data, audit=True):
    """The page with canned STRIDE answers. Returns it with the audit entries."""
    real, written = grc_client.GrcClient.call, []

    def call(self, method, path, **kwargs):
        if "/stride" not in path:
            return real(self, method, path, **kwargs)
        fake_grc.append((method, path, kwargs.get("json")))
        return data if method == "GET" else {}

    monkeypatch.setattr(grc_client.GrcClient, "call", call)
    if audit:
        monkeypatch.setattr("console.context.record", lambda action, **kw: written.append((action, kw)) or True)
    return open_ciso_page(), written


def posts(calls):
    return [(path, body) for method, path, body in calls if method == "POST" and "/stride" in path]


def test_stride_client_paths_and_rows():
    sent = []

    def grc(request):
        sent.append((request.method, request.url.path, request.read().replace(b" ", b"")))
        return httpx.Response(200, json={})

    c = client(grc)
    c.stride("AST-DC01")
    c.propose_stride("AST-DC01")
    c.review_stride("AST-DC01", "STR-AST-DC01-001", False, "no")
    base = "/internal/v1/assets/AST-DC01/stride"
    assert sent[0][:2] == ("GET", base) and sent[1][:2] == ("POST", base)
    assert sent[2] == ("POST", base + "/STR-AST-DC01-001/review", b'{"accept":false,"note":"no"}')
    with pytest.raises(GrcError):
        c.stride("../../risks")
    row = grc_client.stride_rows(threats())[0]
    assert (row["category"], row["status"], row["decided by"]) == ("Spoofing", "waiting for the CISO", "-")


def test_stride_section_asks_the_model_after_the_audit_entry(fake_grc, monkeypatch):
    app, written = stride_page(monkeypatch, fake_grc, threats("none", None))
    assert not app.exception and len(app.selectbox(key="stride_asset").options) == 8
    assert not posts(fake_grc)                                        # opening the page asks the model nothing
    asset = app.selectbox(key="stride_asset").value
    app.button(key=f"stride-ask-{asset}").click()
    app.run()
    assert written[-1][0] == "stride.propose" and written[-1][1]["target"] == asset
    assert posts(fake_grc) == [(f"/internal/v1/assets/{asset}/stride", None)]


def test_no_second_request_while_the_model_works(fake_grc, monkeypatch):
    app, _ = stride_page(monkeypatch, fake_grc, threats("processing", None))
    assert app.button(key=f"stride-ask-{app.selectbox(key='stride_asset').value}").disabled


@pytest.mark.parametrize(("label", "accept"), [("Accept threat", True), ("Reject threat", False)])
def test_a_threat_decision_goes_to_grc_after_the_audit_entry(fake_grc, monkeypatch, label, accept):
    app, written = stride_page(monkeypatch, fake_grc, threats())
    app.text_input(key="stride-note-STR-AST-SHOP-WEB-001").input("Checked against the register")
    next(b for b in app.button if b.label == label).click()
    app.run()
    assert written[-1][0] == ("stride.accept" if accept else "stride.reject")
    path, body = posts(fake_grc)[-1]
    assert path.endswith("/stride/STR-AST-SHOP-WEB-001/review")
    assert body == {"accept": accept, "note": "Checked against the register"}


def test_no_threat_decision_is_sent_when_the_audit_log_is_offline(fake_grc, monkeypatch):
    app, _ = stride_page(monkeypatch, fake_grc, threats(), audit=False)
    next(b for b in app.button if b.label == "Accept threat").click()
    app.run()
    assert any("Audit log offline" in e.value for e in app.error) and not posts(fake_grc)


def test_a_decided_threat_has_no_buttons_and_a_failed_run_says_why(fake_grc, monkeypatch):
    app, _ = stride_page(monkeypatch, fake_grc, threats("failed", "accepted", "LLMOutputError: cut off"))
    assert not [b for b in app.button if b.label in ("Accept threat", "Reject threat")]
    assert any("cut off" in w.value for w in app.warning)


def test_upload_sends_the_code_and_the_pdf():
    sent = []

    def grc(request):
        sent.append((request.method, request.url.path, request.headers["content-type"], request.read()))
        return httpx.Response(202, json={"pages": 1, "clause_count": 2})

    c = client(grc)
    assert c.upload_regulation("SAPDPL", "law.pdf", b"%PDF-1.7 text")["clause_count"] == 2
    method, path, content_type, body = sent[0]
    assert (method, path) == ("POST", "/internal/v1/regulations") and content_type.startswith("multipart/form-data")
    assert b"SAPDPL" in body and b'filename="law.pdf"' in body and b"%PDF-1.7 text" in body
    with pytest.raises(GrcError):
        c.upload_regulation("../risks", "law.pdf", b"x")


def upload_page(monkeypatch, fake_grc, exists: bool):
    """The page with a PDF already chosen (AppTest cannot drive a file uploader itself)."""
    import streamlit

    pdf = io.BytesIO(b"%PDF-1.7 text")
    pdf.name = "law.pdf"
    monkeypatch.setattr(streamlit, "file_uploader", lambda *a, **k: pdf)
    real, sent = grc_client.GrcClient.call, []

    def call(self, method, path, **kwargs):
        if not path.startswith("/internal/v1/regulations"):
            return real(self, method, path, **kwargs)
        if method == "POST":
            sent.append((path, kwargs.get("data")))
            return {"pages": 16, "clause_count": 43}
        if path.endswith("/mapping") or not (exists or sent):
            raise GrcError("GRC answered 404: no regulation", 404)
        return {"code": "SAPDPL", "filename": "law.pdf", "status": "done", "obligations": []}

    monkeypatch.setattr(grc_client.GrcClient, "call", call)
    written = []
    monkeypatch.setattr("console.context.record", lambda action, **kw: written.append((action, kw)) or True)
    app = open_ciso_page()
    app.text_input(key="upload_code").input("SAPDPL")
    app.run()
    return app, sent, written


def test_upload_is_audited_then_sent_and_shown(fake_grc, monkeypatch):
    app, sent, written = upload_page(monkeypatch, fake_grc, exists=False)
    app.button(key="upload_send").click()
    app.run()
    assert not app.exception
    assert written[-1][0] == "regulation.upload" and written[-1][1]["target"] == "SAPDPL"
    assert sent == [("/internal/v1/regulations", {"code": "SAPDPL"})]
    assert app.text_input(key="reg_code").value == "SAPDPL" and any("43 clauses" in s.value for s in app.success)


def test_replacing_an_uploaded_regulation_needs_a_tick(fake_grc, monkeypatch):
    app, sent, _ = upload_page(monkeypatch, fake_grc, exists=True)
    assert app.button(key="upload_send").disabled and not sent
    app.checkbox(key="upload-replace-SAPDPL").check()
    app.run()
    assert not app.button(key="upload_send").disabled
