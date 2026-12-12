"""Tests for the BIA validator (A-07, SRS M12-01): pass and fail cases of both rules, and bad input."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from grc.bia.validator import RULE_1, RULE_2, BiaInputError, check_asset, check_assets


def make_asset(**changes) -> dict:
    """A valid asset (both rules pass); each test changes only what it needs."""
    asset = {
        "asset_id": "AST-TEST",
        "mtd_minutes": 240,
        "rto_minutes": 120,
        "wrt_minutes": 60,
        "rpo_minutes": 15,
        "backup_interval_minutes": 10,
    }
    asset.update(changes)
    return asset


# ---------------------------------------------------------------- rule 1: RTO + WRT <= MTD

@pytest.mark.unit
def test_rule_1_passes():
    assert check_asset(make_asset()) == []


@pytest.mark.unit
def test_rule_1_passes_when_exactly_equal():
    assert check_asset(make_asset(rto_minutes=180, wrt_minutes=60)) == []  # 240 = 240


@pytest.mark.unit
def test_rule_1_fails():
    # The old LNX-APP01 values of the contract example (fixed in the contract-change PR): 300 + 90 = 390 > 360.
    violations = check_asset(make_asset(mtd_minutes=360, rto_minutes=300, wrt_minutes=90))
    assert [v.rule for v in violations] == [RULE_1]
    assert "390 > MTD 360" in violations[0].message


# ---------------------------------------------------------------- rule 2: backup interval <= RPO

@pytest.mark.unit
def test_rule_2_passes_when_exactly_equal():
    assert check_asset(make_asset(rpo_minutes=60, backup_interval_minutes=60)) == []


@pytest.mark.unit
def test_rule_2_fails():
    violations = check_asset(make_asset(rpo_minutes=30, backup_interval_minutes=60))
    assert [v.rule for v in violations] == [RULE_2]
    assert "60 min > RPO 30" in violations[0].message


# ---------------------------------------------------------------- both rules are separate (TESTING.md G-3)

@pytest.mark.unit
def test_both_rules_reported_separately():
    asset = make_asset(mtd_minutes=360, rto_minutes=300, wrt_minutes=90, rpo_minutes=30, backup_interval_minutes=60)
    assert [v.rule for v in check_asset(asset)] == [RULE_1, RULE_2]


@pytest.mark.unit
def test_check_assets_collects_all_violations():
    good = make_asset(asset_id="AST-GOOD")
    bad_1 = make_asset(asset_id="AST-BAD-1", rto_minutes=500)
    bad_2 = make_asset(asset_id="AST-BAD-2", backup_interval_minutes=30)
    result = [(v.asset_id, v.rule) for v in check_assets([good, bad_1, bad_2])]
    assert result == [("AST-BAD-1", RULE_1), ("AST-BAD-2", RULE_2)]


# ---------------------------------------------------------------- invalid input is rejected

@pytest.mark.unit
@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"rto_minutes": -5}, "rto_minutes cannot be negative"),
        ({"wrt_minutes": None}, "wrt_minutes is missing"),
        ({"mtd_minutes": "240"}, "mtd_minutes must be a whole number"),
        ({"rpo_minutes": 15.5}, "rpo_minutes must be a whole number"),
        ({"backup_interval_minutes": True}, "backup_interval_minutes must be a whole number"),
    ],
)
def test_invalid_input_is_rejected(changes, expected):
    with pytest.raises(BiaInputError, match=expected):
        check_asset(make_asset(**changes))


@pytest.mark.unit
def test_missing_field_is_rejected():
    asset = make_asset()
    del asset["rpo_minutes"]
    with pytest.raises(BiaInputError, match="AST-TEST: rpo_minutes is missing"):
        check_asset(asset)


# ---------------------------------------------------------------- "valid" contract examples must pass BIA too

@pytest.mark.contract
def test_valid_asset_example_passes_bia():
    """A 'valid' example must pass the business rules, not only the schema (Yassin, 2026-12-11)."""
    path = Path(__file__).resolve().parents[3] / "contracts" / "examples" / "valid" / "asset_profiles.json"
    profiles = json.loads(path.read_text(encoding="utf-8"))["profiles"]
    assert check_assets(profiles) == []
