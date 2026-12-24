"""Tests for the adapted CRAMM and MEHARI methods (A-05): GRC's own scales, never presented as the published ones."""
from __future__ import annotations

import pytest
from grc.risk.methods import METHODS
from grc.risk.methods.cramm_adapted import MAX_SCORE, CrammAdapted
from grc.risk.methods.cramm_adapted import level_for as cramm_level
from grc.risk.methods.mehari_adapted import LEVEL, TO_FOUR, MehariAdapted
from grc.risk.scenarios import load_scenarios

CRAMM, MEHARI = CrammAdapted(), MehariAdapted()
DATA = load_scenarios()
AREAS = DATA["impact_areas"]


def scenario(likelihood: int = 3, **impact: int) -> dict:
    return {"risk_id": "RSK-TEST-001", "asset_id": "AST-TEST", "likelihood": likelihood,
            "impact": {a: 0 for a in AREAS} | impact}


# ---------------------------------------------------------------- both

@pytest.mark.unit
@pytest.mark.parametrize("method", [CRAMM, MEHARI], ids=lambda m: m.name)
def test_registered_and_labelled_as_adapted(method):
    assert METHODS[method.name] is not method and type(METHODS[method.name]) is type(method)
    assert method.name.endswith("_adapted")
    assert "adaptation" in method.source and "not the published" in method.source
    result = method.score(scenario(likelihood=4, reputation=5), AREAS)
    assert "adapted" in result.scale and "not its scales" in result.steps[-1]


@pytest.mark.unit
@pytest.mark.parametrize("method", [CRAMM, MEHARI], ids=lambda m: m.name)
def test_zero_in_either_means_not_applicable(method):
    for result in (method.score(scenario(likelihood=0, reputation=5), AREAS), method.score(scenario(), AREAS)):
        assert (result.score, result.level) == (0, "N/A") and "not applicable" in result.steps[-1]


@pytest.mark.unit
@pytest.mark.parametrize("method", [CRAMM, MEHARI], ids=lambda m: m.name)
def test_the_worst_area_counts_and_the_first_wins_a_tie(method):
    result = method.score(scenario(likelihood=3, financial=4, fines_legal=4, productivity=2), AREAS)
    assert "the worst area (financial)" in result.steps[1]
    assert result.score == method.score(scenario(likelihood=3, financial=4), AREAS).score


# ---------------------------------------------------------------- CRAMM, adapted

@pytest.mark.unit
def test_cramm_shop_scenario_by_hand():
    # worst impact 5 -> asset value 10; likelihood 4; 10 x 4 = 40 of 50 -> High.
    shop = next(s for s in DATA["scenarios"] if s["risk_id"] == "RSK-SHOP-WEB-001")
    result = CRAMM.score(shop, AREAS)
    assert (result.score, result.level, result.method) == (40, "High", "cramm_adapted")
    assert "asset value = 2 x impact = 10" in result.steps[2]


@pytest.mark.unit
@pytest.mark.parametrize("impact,value", [(1, 2), (2, 4), (3, 6), (4, 8), (5, 10)])
def test_cramm_asset_value_is_twice_the_impact(impact, value):
    assert CRAMM.score(scenario(likelihood=1, reputation=impact), AREAS).score == value


@pytest.mark.unit
@pytest.mark.parametrize("likelihood", [1, 2, 3, 4, 5])
def test_cramm_score_grows_with_the_likelihood(likelihood):
    assert CRAMM.score(scenario(likelihood=likelihood, reputation=3), AREAS).score == 6 * likelihood


@pytest.mark.unit
@pytest.mark.parametrize("score,level", [(0, "N/A"), (1, "Low"), (16, "Low"), (17, "Medium"), (33, "Medium"),
                                         (34, "High"), (50, "High")])
def test_cramm_level_bands(score, level):
    assert MAX_SCORE == 50 and cramm_level(score) == level


# ---------------------------------------------------------------- MEHARI, adapted

@pytest.mark.unit
def test_mehari_shop_scenario_by_hand():
    # impact 5 -> 4, likelihood 4 -> 3; 4 + 3 - 2 = 5, kept at the top of the scale: 4, Very high.
    shop = next(s for s in DATA["scenarios"] if s["risk_id"] == "RSK-SHOP-WEB-001")
    result = MEHARI.score(shop, AREAS)
    assert (result.score, result.level, result.method) == (4, "Very high", "mehari_adapted")
    assert result.scale == "0-4 (seriousness, adapted)"


@pytest.mark.unit
def test_mehari_levels_and_the_rating_map():
    assert TO_FOUR == {1: 1, 2: 1, 3: 2, 4: 3, 5: 4}
    assert LEVEL == {1: "Low", 2: "Medium", 3: "High", 4: "Very high"}


@pytest.mark.unit
@pytest.mark.parametrize("impact,likelihood,seriousness", [
    (1, 1, 1), (3, 3, 2), (5, 5, 4), (5, 1, 3), (1, 5, 3), (4, 4, 4), (2, 5, 3), (3, 5, 4), (5, 3, 4), (1, 3, 1)])
def test_mehari_seriousness_is_the_two_levels_added_minus_two_within_one_to_four(impact, likelihood, seriousness):
    # (2, 5): 1 + 4 - 2 = 3; (4, 4): 3 + 3 - 2 = 4; (1, 1): 1 + 1 - 2 = 0, raised to 1; (5, 5): 6, cut to 4
    assert MEHARI.score(scenario(likelihood=likelihood, reputation=impact), AREAS).score == seriousness


@pytest.mark.unit
def test_mehari_is_symmetric_in_impact_and_likelihood():
    for i in range(1, 6):
        for p in range(1, 6):
            assert (MEHARI.score(scenario(likelihood=p, reputation=i), AREAS).score
                    == MEHARI.score(scenario(likelihood=i, reputation=p), AREAS).score)
