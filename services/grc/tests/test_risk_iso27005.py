"""Tests for the ISO 27005 / NIST SP 800-30 method (A-05): lecture 3 scales and the slide 17 matrix."""
from __future__ import annotations

import pytest
from grc.risk.methods import METHODS
from grc.risk.methods.iso27005_nist80030 import Iso27005Nist80030
from grc.risk.scenarios import load_scenarios

METHOD = Iso27005Nist80030()
DATA = load_scenarios()
AREAS = DATA["impact_areas"]


def scenario(likelihood: int, **impact: int) -> dict:
    areas = {a: 0 for a in AREAS} | impact
    return {"risk_id": "RSK-TEST-001", "asset_id": "AST-TEST", "likelihood": likelihood, "impact": areas}


@pytest.mark.unit
def test_method_is_registered_by_name():
    assert isinstance(METHODS["iso27005_nist80030"], Iso27005Nist80030)


# Every cell of the slide 17 matrix, using the 0-5 -> row/column mapping in the module docstring.
@pytest.mark.unit
@pytest.mark.parametrize("likelihood,impact,level", [
    (5, 1, "Medium"), (5, 3, "Extreme"), (5, 5, "Extreme"),     # Certain
    (4, 2, "Medium"), (4, 3, "High"), (4, 4, "Extreme"),        # Likely
    (3, 1, "Low"), (3, 3, "Medium"), (3, 5, "High"),            # Possible
    (1, 2, "Low"), (2, 3, "Medium"), (2, 4, "High"),            # Rare
])
def test_matrix_level(likelihood, impact, level):
    result = METHOD.score(scenario(likelihood, financial=impact), AREAS)
    assert (result.level, result.score) == (level, likelihood * impact)


@pytest.mark.unit
def test_impact_is_the_worst_area():
    result = METHOD.score(scenario(3, reputation=2, financial=5, productivity=1), AREAS)
    assert result.score == 15
    assert any("worst area (financial)" in step for step in result.steps)


@pytest.mark.unit
@pytest.mark.parametrize("likelihood,impact", [(0, 4), (4, 0)])
def test_zero_means_not_applicable(likelihood, impact):
    result = METHOD.score(scenario(likelihood, reputation=impact), AREAS)
    assert (result.score, result.level) == (0, "N/A")


@pytest.mark.unit
def test_steps_show_how_the_score_was_made():
    result = METHOD.score(scenario(4, reputation=5), AREAS)
    assert result.steps[-2] == "score = likelihood x impact = 4 x 5 = 20 (0-25)"
    assert result.steps[-1] == "matrix: likelihood 4 -> Likely, impact 5 -> Catastrophic -> Extreme"
    assert "Lec. 3" in result.source


@pytest.mark.unit
def test_every_horusmart_scenario_gets_a_score():
    results = {s["risk_id"]: METHOD.score(s, AREAS) for s in DATA["scenarios"]}
    assert all(r.level in {"Low", "Medium", "High", "Extreme"} for r in results.values())
    shop = results["RSK-SHOP-WEB-001"]  # likelihood 4, worst area reputation 5
    assert (shop.score, shop.level) == (20, "Extreme")
