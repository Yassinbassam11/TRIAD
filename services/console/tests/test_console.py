"""H-11: role workspaces, Red findings loader, asset table, LLM routing, and the app itself (Streamlit AppTest)."""

import json
import shutil
from pathlib import Path

import httpx
import pytest
from console.data import fetch_assets, finding_rows, llm_routing, load_findings
from console.roles import PAGES, ROLES, USERS, can_open, pages_for, role_of
from streamlit.runtime.pages_manager import PagesManager
from streamlit.testing.v1 import AppTest

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
APP = ROOT / "services/console/console/app.py"
EXAMPLES = ROOT / "contracts/examples"


# ---- roles
@pytest.mark.parametrize("role, own_page", [("red_operator", "red_operator"), ("soc_analyst", "soc_analyst"),
                                            ("ciso", "ciso"), ("admin", "admin")])
def test_each_role_sees_home_and_only_its_own_workspace(role, own_page):
    assert [page.key for page in pages_for(role)] == ["home", own_page]
    others = {"red_operator", "soc_analyst", "ciso", "admin"} - {own_page}
    assert not any(can_open(role, page) for page in others)


def test_every_user_has_a_role_and_every_page_file_exists():
    assert set(USERS.values()) == set(ROLES)
    assert all((APP.parent / page.file).exists() for page in PAGES)
    with pytest.raises(KeyError):
        role_of("mallory")
    with pytest.raises(KeyError):
        pages_for("root")


# ---- Red findings
def test_valid_findings_are_shown_and_invalid_files_are_listed(tmp_path):
    shutil.copy(EXAMPLES / "valid/finding_single.json", tmp_path / "f1.json")
    shutil.copy(EXAMPLES / "valid/finding_chain.json", tmp_path / "f2.json")
    shutil.copy(EXAMPLES / "invalid/finding_missing_cwe.json", tmp_path / "bad.json")
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "run.sarif").write_text("{}", encoding="utf-8")
    findings, problems, sarif = load_findings(tmp_path)
    assert len(findings) == 2
    assert any(p.startswith("bad.json") for p in problems) and any(p.startswith("broken.json") for p in problems)
    assert [p.name for p in sarif] == ["run.sarif"]
    rows = finding_rows(findings)
    assert {"finding", "CWE", "ATT&CK", "status"} <= set(rows[0]) and any(r["chain"] for r in rows)


def test_missing_reports_folder_is_not_an_error(tmp_path):
    findings, problems, sarif = load_findings(tmp_path / "nothing-yet")
    assert findings == [] and sarif == [] and "does not exist yet" in problems[0]


# ---- Admin data
def test_assets_from_grc_api():
    body = json.loads((EXAMPLES / "valid/asset_profiles.json").read_text(encoding="utf-8"))

    def grc(request):
        assert request.url.path == "/api/v1/assets/profile"
        return httpx.Response(200, json=body)

    rows, meta = fetch_assets("http://grc-api:8000", transport=httpx.MockTransport(grc))
    assert len(rows) == len(body["profiles"]) and meta["profile_version"] == body["profile_version"]
    assert {"asset_id", "criticality_tier", "protected"} <= set(rows[0])


def test_llm_routing_reads_the_shared_settings():
    rows = llm_routing({"LLM_PROVIDER": "ollama", "LLM_BASE_URL": "http://host.docker.internal:11434/v1",
                        "LLM_MODEL_TRIAGE": "qwen3.5:4b"})
    triage = next(r for r in rows if r["role"] == "triage")
    assert (triage["model"], triage["host"], triage["local"]) == ("qwen3.5:4b", "host.docker.internal", True)
    assert next(r for r in rows if r["role"] == "planner")["model"] == "(not set)"


# ---- the app (no database: the audit log is offline, pages must still work and say so)
def run_app(user: str) -> AppTest:
    # AppTest reruns only the page under st.navigation, so pick the user before the first run (a fresh session).
    app = AppTest.from_file(str(APP), default_timeout=30)
    app.session_state["user_picker"] = user
    app.run()
    return app


@pytest.mark.parametrize("user, own, hidden", [("r.operator", "Red run", "Admin"), ("a.admin", "Admin", "Red run"),
                                               ("s.analyst", "SOC alerts", "Red run"),
                                               ("c.owner", "GRC and sign-off", "Admin")])
def test_app_shows_only_the_users_workspace(monkeypatch, user, own, hidden):
    monkeypatch.delenv("CONSOLE_DATABASE_URL", raising=False)
    app = run_app(user)
    assert not app.exception
    pages = next(m.value for m in app.markdown if m.value.startswith("Your pages:"))
    assert own in pages and hidden not in pages
    assert any("Audit log offline" in e.value for e in app.error)     # sign-in could not be recorded, and says so


def test_the_first_user_pick_after_a_server_start_is_kept(monkeypatch):
    """A folder called pages/ next to app.py makes a freshly started Streamlit run the first script in its old
    multipage mode. Widgets then get other IDs than in later runs, so the first pick was thrown away."""
    monkeypatch.delenv("CONSOLE_DATABASE_URL", raising=False)
    monkeypatch.setattr(PagesManager, "uses_pages_directory", None)   # as in a server that has just started
    app = AppTest.from_file(str(APP), default_timeout=30).run()
    app.selectbox(key="user_picker").select("c.owner").run()
    assert app.session_state["user"] == "c.owner"
