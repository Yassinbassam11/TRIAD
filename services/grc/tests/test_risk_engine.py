"""Tests for the risk engine (A-05): the method comes from config, and one asset can be scored by every method."""
from __future__ import annotations

import pytest
from grc.risk.engine import DEFAULT_METHOD, MethodError, chosen_method, compare, score_all
from grc.risk.methods import METHODS
from grc.risk.scenarios import load_scenarios

DATA = load_scenarios()


@pytest.mark.unit
def test_default_method_when_nothing_is_configured(monkeypatch):
    monkeypatch.delenv("GRC_RISK_METHOD", raising=False)
    assert chosen_method().name == DEFAULT_METHOD


@pytest.mark.unit
@pytest.mark.parametrize("name", sorted(METHODS))
def test_switching_method_is_only_a_config_change(monkeypatch, name):
    monkeypatch.setenv("GRC_RISK_METHOD", name)
    scores = score_all(data=DATA)
    assert {s.method for s in scores} == {name}
    assert [s.risk_id for s in scores] == [s["risk_id"] for s in DATA["scenarios"]]


@pytest.mark.unit
def test_unknown_method_is_refused(monkeypatch):
    monkeypatch.setenv("GRC_RISK_METHOD", "cramm")  # only the adapted CRAMM exists, as cramm_adapted (A-05)
    with pytest.raises(MethodError, match="unknown risk method 'cramm'; choose one of"):
        score_all(data=DATA)


@pytest.mark.unit
def test_same_asset_scored_by_every_method():
    result = compare("AST-SHOP-WEB", DATA)
    assert sorted(result) == sorted(METHODS)
    for name, scores in result.items():
        assert [s.risk_id for s in scores] == ["RSK-SHOP-WEB-001"]
        assert scores[0].method == name and scores[0].steps and scores[0].source  # weights shown, source cited


@pytest.mark.unit
def test_compare_unknown_asset_is_an_error():
    with pytest.raises(ValueError, match="no risk scenario for asset AST-GHOST"):
        compare("AST-GHOST", DATA)
