"""BIA what-if scenarios (A-07, 419-V4): the loader's checks, the real scenario file, the API and the evidence file."""
from __future__ import annotations

import copy
import importlib.util
from pathlib import Path

import pytest
import yaml

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.assets import default_register_path, load_register  # noqa: E402
from grc.bia.scenarios import (  # noqa: E402
    ScenarioError,
    build_scenario,
    default_scenarios_dir,
    load_scenarios,
    worked_numbers,
)
from grc.bia.validator import RULE_1, RULE_2, check_asset  # noqa: E402

pytestmark = pytest.mark.unit
GRC_KEY = "test-grc-key"
CONSOLE = {"X-TRIAD-Key": GRC_KEY}
ROOT = Path(__file__).resolve().parents[3]

ASSETS = [
    {"asset_id": "A", "mtd_minutes": 100, "rto_minutes": 40, "wrt_minutes": 20, "rpo_minutes": 30,
     "backup_interval_minutes": 30},
    {"asset_id": "B", "mtd_minutes": 100, "rto_minutes": 40, "wrt_minutes": 20, "rpo_minutes": 30,
     "backup_interval_minutes": 30},
]


def spec(*changes, description="d"):
    return {"description": description, "changes": list(changes)}


def change(asset="A", field="wrt_minutes", value=70, why="because"):
    return {"asset_id": asset, "field": field, "value": value, "why": why}


def test_a_change_is_applied_to_a_copy_and_recorded():
    scenario = build_scenario("s", spec(change()), ASSETS)
    assert scenario.assets[0]["wrt_minutes"] == 70
    assert ASSETS[0]["wrt_minutes"] == 20                                            # the input is not touched
    assert scenario.changes == [{"asset_id": "A", "field": "wrt_minutes", "from": 20, "to": 70, "why": "because"}]
    assert scenario.assets[1] == ASSETS[1]


@pytest.mark.parametrize("bad, text", [
    (change(asset="NOPE"), "unknown asset"),
    (change(field="criticality_tier"), "not a BIA number"),
    (change(value=-5), "cannot be negative"),
    (change(value="70"), "whole number"),
    (change(value=True), "whole number"),
    (change(value=None), "missing"),
    (change(value=20), "no change"),
    (change(why="  "), "reason"),
])
def test_a_wrong_change_is_refused_with_the_reason(bad, text):
    with pytest.raises(ScenarioError, match=text):
        build_scenario("s", spec(bad), ASSETS)


def test_the_same_number_changed_twice_is_refused():
    with pytest.raises(ScenarioError, match="changed twice"):
        build_scenario("s", spec(change(value=70), change(value=80)), ASSETS)


@pytest.mark.parametrize("bad", [{"changes": [change()]}, {"description": "d"}, {"description": "d", "changes": []}])
def test_description_and_changes_are_required(bad):
    with pytest.raises(ScenarioError, match="at least one change"):
        build_scenario("s", bad, ASSETS)


def test_the_loader_rejects_a_bad_file_name_and_reads_good_ones(tmp_path):
    (tmp_path / "Bad-Name.yaml").write_text(yaml.safe_dump(spec(change())), encoding="utf-8")
    with pytest.raises(ScenarioError, match="file name"):
        load_scenarios({"assets": ASSETS}, tmp_path)
    (tmp_path / "Bad-Name.yaml").unlink()
    (tmp_path / "good_one.yaml").write_text(yaml.safe_dump(spec(change())), encoding="utf-8")
    assert list(load_scenarios({"assets": ASSETS}, tmp_path)) == ["good_one"]


def test_worked_numbers_show_the_arithmetic_of_both_rules():
    scenario = build_scenario("s", spec(change(value=70), change(field="backup_interval_minutes", value=90)), ASSETS)
    (row,) = worked_numbers(ASSETS, scenario)
    assert row["before"]["rule1"] == {"sum": 60, "limit": 100, "over_by": 0, "ok": True}
    assert row["after"]["rule1"] == {"sum": 110, "limit": 100, "over_by": 10, "ok": False}
    assert row["after"]["rule2"] == {"backup": 90, "limit": 30, "over_by": 60, "ok": False}


# --- the real scenario file ---------------------------------------------------------------------------------------

def test_the_real_register_has_no_violation_and_the_scenario_breaks_each_rule_as_planned():
    register = load_register()
    assert [check_asset(a) for a in register["assets"] if check_asset(a)] == []
    scenario = load_scenarios(register)["bia_what_if"]
    failed = {a["asset_id"]: {v.rule for v in check_asset(a)} for a in scenario.assets if check_asset(a)}
    assert failed == {"AST-SHOP-WEB": {RULE_1}, "AST-MOBILE-API": {RULE_2}, "AST-DC01": {RULE_1, RULE_2}}


def test_the_scenario_changes_only_what_it_lists():
    register = load_register()
    scenario = load_scenarios(register)["bia_what_if"]
    changed = {(c["asset_id"], c["field"]) for c in scenario.changes}
    for before, after in zip(register["assets"], scenario.assets, strict=True):
        for field in before:
            same = before[field] == after[field]
            assert same != ((before["asset_id"], field) in changed), (before["asset_id"], field)


# --- the API ------------------------------------------------------------------------------------------------------

@pytest.fixture
def client(monkeypatch) -> TestClient:
    monkeypatch.setenv("GRC_API_KEY", GRC_KEY)
    return TestClient(create_app())


def test_without_a_scenario_the_answer_is_the_real_register(client):
    body = client.get("/internal/v1/bia", headers=CONSOLE).json()
    assert body["scenario"] is None and body["available_scenarios"] == ["bia_what_if"]
    assert all(a["violations"] == [] and a["changed"] == [] for a in body["assets"])


def test_a_scenario_shows_the_violations_the_changes_and_marks_changed_numbers(client):
    body = client.get("/internal/v1/bia?scenario=bia_what_if", headers=CONSOLE).json()
    assert body["scenario"]["name"] == "bia_what_if" and len(body["scenario"]["changes"]) == 5
    rows = {a["asset_id"]: a for a in body["assets"]}
    assert {k: [v["rule"] for v in a["violations"]] for k, a in rows.items() if a["violations"]} == {
        "AST-SHOP-WEB": [RULE_1], "AST-MOBILE-API": [RULE_2], "AST-DC01": [RULE_1, RULE_2]}
    assert rows["AST-SHOP-WEB"]["changed"] == ["wrt_minutes"] and rows["AST-SHOP-WEB"]["wrt_minutes"] == 150
    assert rows["AST-DC01"]["changed"] == ["rto_minutes", "wrt_minutes", "backup_interval_minutes"]
    assert rows["AST-WAF-PROXY"]["changed"] == []


def test_a_scenario_does_not_change_the_real_answer_afterwards(client):
    client.get("/internal/v1/bia?scenario=bia_what_if", headers=CONSOLE)
    body = client.get("/internal/v1/bia", headers=CONSOLE).json()
    assert all(a["violations"] == [] for a in body["assets"])
    assert next(a for a in body["assets"] if a["asset_id"] == "AST-SHOP-WEB")["wrt_minutes"] == 60


def test_a_scenario_changes_the_site_recommendation_when_the_rto_changes(client):
    real = {a["asset_id"]: a for a in client.get("/internal/v1/bia", headers=CONSOLE).json()["assets"]}
    what_if = {a["asset_id"]: a
               for a in client.get("/internal/v1/bia?scenario=bia_what_if", headers=CONSOLE).json()["assets"]}
    assert real["AST-DC01"]["rto_minutes"] == 60 and what_if["AST-DC01"]["rto_minutes"] == 90
    assert real["AST-DC01"]["site"]["site"] == "mirrored" and what_if["AST-DC01"]["site"]["site"] == "mirrored"


def test_an_unknown_scenario_is_a_404_that_names_the_choices(client):
    response = client.get("/internal/v1/bia?scenario=nope", headers=CONSOLE)
    assert response.status_code == 404 and "bia_what_if" in response.json()["detail"]


def test_the_scenario_needs_the_console_key(client):
    assert client.get("/internal/v1/bia?scenario=bia_what_if").status_code == 401
    red = {"X-TRIAD-Key": "test-red-key"}
    assert client.get("/internal/v1/bia?scenario=bia_what_if", headers=red).status_code == 403


def test_red_and_blue_never_get_the_scenario(client):
    """The asset profile GRC serves to Red and Blue comes from the real register, before and after a scenario."""
    client.get("/internal/v1/bia?scenario=bia_what_if", headers=CONSOLE)
    body = client.get("/api/v1/assets/profile", headers={"X-TRIAD-Key": "test-red-key"}).text
    assert "scenario" not in body and "what-if" not in body.lower()
    real = {a["asset_id"]: a for a in load_register()["assets"]}
    assert real["AST-SHOP-WEB"]["wrt_minutes"] == 60                                 # the register itself is unchanged


def test_the_scenario_folder_is_found_from_the_short_path_of_the_docker_image(monkeypatch):
    monkeypatch.setattr("grc.bia.scenarios.__file__", "/app/grc/bia/scenarios.py")
    assert (default_scenarios_dir() / "bia_what_if.yaml").is_file()


def test_a_bad_scenario_file_stops_the_service_at_start(monkeypatch, tmp_path):
    (tmp_path / "broken.yaml").write_text(yaml.safe_dump(spec(change(asset="NOPE"))), encoding="utf-8")
    monkeypatch.setattr("grc.bia.scenarios.default_scenarios_dir", lambda: tmp_path)
    monkeypatch.setenv("GRC_API_KEY", GRC_KEY)
    with pytest.raises(ScenarioError, match="unknown asset"):
        create_app()


# --- the evidence file --------------------------------------------------------------------------------------------

def load_script():
    spec_ = importlib.util.spec_from_file_location("bia_worked_numbers", ROOT / "scripts" / "bia_worked_numbers.py")
    module = importlib.util.module_from_spec(spec_)
    spec_.loader.exec_module(module)
    return module


def test_the_committed_evidence_is_what_the_script_makes_now():
    script = load_script()
    evidence = next((ROOT / "docs" / "evidence" / "grc").glob("*_bia-what-if_bia_what_if.md"))
    date = evidence.name[:10]
    fresh = script.render(load_register(), date, script.digest(default_register_path()),
                          script.digest(ROOT / "data" / "horusmart" / "scenarios" / "bia_what_if.yaml"))
    assert evidence.read_text(encoding="utf-8").replace("\r\n", "\n") == fresh, "run scripts/bia_worked_numbers.py"


def test_the_evidence_says_what_it_is_and_what_fails():
    script = load_script()
    text = script.render(load_register(), "2027-01-01", "aaa", "bbb")
    assert "synthetic what-if" in text and "fails 0 of 8 assets" in text and "3 of 8 assets fail" in text
    assert "270 <= 240: **FAILS by 30 min**" in text and "240 <= 60: **FAILS by 180 min**" in text
    assert "Rule 1 only: AST-SHOP-WEB. Rule 2 only: AST-MOBILE-API. Both: AST-DC01." in text


def test_main_writes_the_file(tmp_path, capsys):
    out = tmp_path / "sub" / "x.md"
    assert load_script().main(["--out", str(out), "--date", "2027-01-01"]) == 0
    assert "Date: 2027-01-01" in out.read_text(encoding="utf-8") and "wrote" in capsys.readouterr().out


def test_the_register_is_not_changed_by_building_a_scenario():
    register = load_register()
    before = copy.deepcopy(register)
    load_scenarios(register)
    assert register == before
