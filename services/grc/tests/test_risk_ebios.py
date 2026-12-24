"""Tests for the EBIOS Risk Manager method (A-05): severity G1-G4 x likelihood V1-V4, as in the ANSSI guide."""
from __future__ import annotations

import pytest
from grc.risk.engine import chosen_method
from grc.risk.methods import METHODS
from grc.risk.methods.ebios_rm import ACCEPTANCE, LIKELIHOOD, MAX_SCORE, SEVERITY, EbiosRm, level_for
from grc.risk.scenarios import load_scenarios

METHOD = EbiosRm()
DATA = load_scenarios()
AREAS = DATA["impact_areas"]


def scenario(likelihood: int = 3, **impact: int) -> dict:
    return {"risk_id": "RSK-TEST-001", "asset_id": "AST-TEST", "likelihood": likelihood,
            "impact": {a: 0 for a in AREAS} | impact}


@pytest.mark.unit
def test_registered_and_the_scale_names_are_the_guides():
    assert isinstance(METHODS["ebios_rm"], EbiosRm)
    assert sorted({name for _, name in SEVERITY.values()}) == ["G1 Minor", "G2 Significant", "G3 Serious",
                                                              "G4 Critical"]
    assert sorted({name for _, name in LIKELIHOOD.values()}) == ["V1 Rather unlikely", "V2 Likely",
                                                                 "V3 Very likely", "V4 Nearly certain"]
    assert ACCEPTANCE == {"Low": "acceptable as is", "Moderate": "tolerable under control", "High": "unacceptable"}
    assert MAX_SCORE == 16 == 4 * 4


@pytest.mark.unit
@pytest.mark.parametrize("rating,g", [(1, 1), (2, 1), (3, 2), (4, 3), (5, 4)])
def test_impact_rating_to_severity(rating, g):
    result = METHOD.score(scenario(likelihood=5, reputation=rating), AREAS)      # likelihood 5 = V4
    assert result.score == g * 4
    assert any(f"severity {SEVERITY[rating][1]}" in step for step in result.steps)


@pytest.mark.unit
@pytest.mark.parametrize("rating,v", [(1, 1), (2, 1), (3, 2), (4, 3), (5, 4)])
def test_likelihood_rating_to_likelihood_level(rating, v):
    result = METHOD.score(scenario(likelihood=rating, reputation=5), AREAS)      # impact 5 = G4
    assert result.score == 4 * v
    assert any(LIKELIHOOD[rating][1] in step for step in result.steps)


@pytest.mark.unit
@pytest.mark.parametrize("score,level", [(1, "Low"), (2, "Low"), (3, "Low"), (4, "Low"), (6, "Moderate"),
                                         (8, "Moderate"), (9, "High"), (12, "High"), (16, "High"), (0, "N/A")])
def test_level_bands(score, level):
    assert level_for(score) == level


@pytest.mark.unit
def test_every_possible_product_has_a_level():
    products = {g * v for g in (1, 2, 3, 4) for v in (1, 2, 3, 4)}
    assert products == {1, 2, 3, 4, 6, 8, 9, 12, 16}
    assert {level_for(p) for p in products} == {"Low", "Moderate", "High"}


@pytest.mark.unit
def test_shop_scenario_by_hand():
    # likelihood 4 -> V3 (3); worst impact is reputation 5 -> G4 (4); 3 x 4 = 12 -> High, unacceptable.
    shop = next(s for s in DATA["scenarios"] if s["risk_id"] == "RSK-SHOP-WEB-001")
    result = METHOD.score(shop, AREAS)
    assert (result.score, result.level, result.method) == (12, "High", "ebios_rm")
    assert result.scale == "0-16 (severity G1-G4 x likelihood V1-V4)"
    assert result.steps[-1] == "level: High, unacceptable (EBIOS RM acceptance class)"


@pytest.mark.unit
def test_zero_in_either_means_not_applicable():
    for result in (METHOD.score(scenario(likelihood=0, reputation=5), AREAS),
                   METHOD.score(scenario(likelihood=5), AREAS)):                  # all impact ratings 0
        assert (result.score, result.level) == (0, "N/A") and "not applicable" in result.steps[-1]


@pytest.mark.unit
def test_the_worst_area_sets_the_severity_and_the_first_wins_a_tie():
    result = METHOD.score(scenario(likelihood=3, financial=4, fines_legal=4, productivity=2), AREAS)
    assert result.score == 3 * 2                                                  # G3 x V2
    assert "the worst area (financial)" in result.steps[1]                        # financial comes before fines_legal


@pytest.mark.unit
def test_unlike_octave_the_likelihood_changes_the_score():
    low, high = (METHOD.score(scenario(likelihood=x, financial=4), AREAS) for x in (1, 5))
    assert (low.score, high.score) == (3, 12)


@pytest.mark.unit
def test_the_source_is_cited_and_says_which_part_is_ours():
    assert "ANSSI" in METHOD.source and "assumption" in METHOD.source


@pytest.mark.unit
def test_switching_to_it_is_only_a_config_change(monkeypatch):
    monkeypatch.setenv("GRC_RISK_METHOD", "ebios_rm")
    assert chosen_method().name == "ebios_rm"
