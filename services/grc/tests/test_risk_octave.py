"""Tests for the OCTAVE Allegro method (A-05): lecture 3 priorities, relative risk score."""
from __future__ import annotations

import pytest
from grc.risk.methods import METHODS
from grc.risk.methods.octave_allegro import MAX_SCORE, PRIORITY, OctaveAllegro, level_for
from grc.risk.scenarios import load_scenarios

METHOD = OctaveAllegro()
DATA = load_scenarios()
AREAS = DATA["impact_areas"]


def scenario(likelihood: int = 3, **impact: int) -> dict:
    return {"risk_id": "RSK-TEST-001", "asset_id": "AST-TEST", "likelihood": likelihood,
            "impact": {a: 0 for a in AREAS} | impact}


@pytest.mark.unit
def test_registered_and_priorities_match_lecture_3_slide_7():
    assert isinstance(METHODS["octave_allegro"], OctaveAllegro)
    assert PRIORITY == {"reputation": 5, "financial": 4, "productivity": 3, "safety_health": 2, "fines_legal": 1}
    assert list(PRIORITY) == AREAS  # same five areas as data/horusmart/risks.yaml


@pytest.mark.unit
def test_all_areas_high_gives_the_maximum_45():
    assert MAX_SCORE == 45
    assert METHOD.score(scenario(**{a: 5 for a in AREAS}), AREAS).score == 45


@pytest.mark.unit
def test_shop_scenario_by_hand():
    # reputation 5 -> High 3 x 5 = 15, financial 4 -> High 3 x 4 = 12, productivity 2 -> Low 1 x 3 = 3,
    # safety_health 0 -> 0, fines_legal 4 -> High 3 x 1 = 3. Total 33 of 45 -> High.
    shop = next(s for s in DATA["scenarios"] if s["risk_id"] == "RSK-SHOP-WEB-001")
    result = METHOD.score(shop, AREAS)
    assert (result.score, result.level) == (33, "High")
    assert result.steps[0] == "reputation: rating 5 -> High (3) x priority 5 = 15"


@pytest.mark.unit
@pytest.mark.parametrize("rating,value", [(0, 0), (1, 1), (2, 1), (3, 2), (4, 3), (5, 3)])
def test_rating_to_low_moderate_high(rating, value):
    assert METHOD.score(scenario(reputation=rating), AREAS).score == 5 * value  # reputation has priority 5


@pytest.mark.unit
@pytest.mark.parametrize("score,level", [(0, "N/A"), (1, "Low"), (15, "Low"), (16, "Medium"), (30, "Medium"),
                                         (31, "High"), (45, "High")])
def test_level_bands(score, level):
    assert level_for(score) == level


@pytest.mark.unit
def test_likelihood_does_not_change_the_score():
    low, high = (METHOD.score(scenario(likelihood=x, financial=4), AREAS) for x in (1, 5))
    assert low.score == high.score == 12
    assert "is not part of this score" in high.steps[-1]
