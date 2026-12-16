"""Tests for the risk scenarios, data/horusmart/risks.yaml (A-05)."""
from __future__ import annotations

import copy

import pytest
import yaml
from grc.assets import load_register
from grc.risk.scenarios import ScenarioError, check_scenario, default_scenarios_path, load_scenarios

DATA = load_scenarios()
AREAS = DATA["impact_areas"]
ASSET_IDS = {a["asset_id"] for a in load_register()["assets"]}
GOOD = DATA["scenarios"][0]


@pytest.mark.unit
def test_register_file_loads_and_covers_every_asset():
    assert {s["asset_id"] for s in DATA["scenarios"]} == ASSET_IDS  # at least one scenario per asset


@pytest.mark.unit
def test_impact_areas_are_the_five_octave_areas():
    assert AREAS == ["reputation", "financial", "productivity", "safety_health", "fines_legal"]


@pytest.mark.unit
@pytest.mark.parametrize("change,message", [
    ({"asset_id": "AST-NOPE"}, "not in the asset register"),
    ({"risk_id": "RSK-DC01-001"}, "risk_id must be RSK-"),          # wrong asset name for AST-SHOP-WEB
    ({"stride_category": "Phishing"}, "stride_category must be one of"),
    ({"likelihood": 6}, "likelihood must be a whole number 0-5"),
    ({"likelihood": True}, "likelihood must be a whole number 0-5"),
    ({"threat": " "}, "threat must be a non-empty text"),
    ({"impact": {"reputation": 3}}, "impact must rate exactly these areas"),
])
def test_bad_scenario_is_reported(change, message):
    assert any(message in p for p in check_scenario({**GOOD, **change}, AREAS, ASSET_IDS))


@pytest.mark.unit
def test_impact_rating_out_of_range_is_reported():
    bad = copy.deepcopy(GOOD)
    bad["impact"]["financial"] = 9
    assert any("every impact rating" in p for p in check_scenario(bad, AREAS, ASSET_IDS))


@pytest.mark.unit
def test_good_scenario_has_no_problems():
    assert check_scenario(GOOD, AREAS, ASSET_IDS) == []


@pytest.mark.unit
def test_duplicate_risk_id_stops_loading(tmp_path):
    data = yaml.safe_load(default_scenarios_path().read_text(encoding="utf-8"))
    data["scenarios"].append(copy.deepcopy(data["scenarios"][0]))
    path = tmp_path / "risks.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ScenarioError, match="RSK-SHOP-WEB-001: risk_id is used twice"):
        load_scenarios(path)
