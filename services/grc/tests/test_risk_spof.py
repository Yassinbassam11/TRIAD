"""Tests for single points of failure from the asset register (A-05, SRS M10-02)."""
from __future__ import annotations

import pytest
from grc.assets import load_register
from grc.risk.spof import DependencyError, find_spofs


def asset(asset_id: str, tier: int, *deps: str) -> dict:
    return {"asset_id": asset_id, "criticality_tier": tier, "business_service": f"svc-{asset_id}",
            "dependencies": list(deps)}


@pytest.mark.unit
def test_horusmart_spofs():
    spofs = find_spofs(load_register())
    assert [(s.asset_id, s.affected, s.worst_tier) for s in spofs] == [
        ("AST-WAF-PROXY", ["AST-ASSIST-LLM", "AST-MOBILE-API", "AST-SHOP-WEB"], 1),
        ("AST-FW-OPNSENSE", ["AST-DC01", "AST-LNX-APP01"], 1),   # LNX-APP01 directly and through DC01
        ("AST-DC01", ["AST-LNX-APP01"], 3),
    ]


@pytest.mark.unit
def test_failure_flows_down_a_chain():
    # C needs B, B needs A: if A fails, B and C stop. A is only needed directly by B.
    [a, b] = find_spofs({"assets": [asset("A", 3), asset("B", 3, "A"), asset("C", 1, "B")]})
    assert (a.asset_id, a.direct, a.affected, a.worst_tier) == ("A", ["B"], ["B", "C"], 1)
    assert (b.asset_id, b.affected) == ("B", ["C"])


@pytest.mark.unit
def test_asset_nobody_needs_is_not_a_spof():
    assert find_spofs({"assets": [asset("A", 1), asset("B", 1)]}) == []


@pytest.mark.unit
def test_most_critical_first_then_widest_reach():
    register = {"assets": [asset("X", 4), asset("Y", 4), asset("low1", 4, "X"), asset("low2", 4, "X"),
                           asset("top", 1, "Y")]}
    assert [s.asset_id for s in find_spofs(register)] == ["Y", "X"]  # Y hits a Tier 1 asset, X only Tier 4


@pytest.mark.unit
def test_reason_names_the_reach_and_tier():
    [waf, *_] = find_spofs(load_register())
    assert waf.reason.startswith("3 asset(s) stop if AST-WAF-PROXY fails")
    assert "Tier 1" in waf.reason and "no alternative is recorded" in waf.reason
    assert waf.services == ["Customer support", "Mobile app", "Online shop"]


@pytest.mark.unit
def test_cycle_is_reported_not_looped_forever():
    with pytest.raises(DependencyError, match="dependency cycle: A -> B -> A"):
        find_spofs({"assets": [asset("A", 1, "B"), asset("B", 1, "A")]})


@pytest.mark.unit
def test_unknown_dependency_is_reported():
    with pytest.raises(DependencyError, match="A depends on unknown asset GHOST"):
        find_spofs({"assets": [asset("A", 1, "GHOST")]})
