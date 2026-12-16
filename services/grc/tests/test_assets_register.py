"""Tests for the HorusMart asset register, data/horusmart/assets.yaml (A-01).

Each asset must match the asset_profile contract and pass the GRC rules written at the top of the YAML file.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

REPO = Path(__file__).resolve().parents[3]
ASSETS_FILE = REPO / "data" / "horusmart" / "assets.yaml"
SCHEMA_FILE = REPO / "contracts" / "schemas" / "asset_profile.schema.json"
EXAMPLES_DIR = REPO / "contracts" / "examples" / "valid"

# Highest MTD allowed per tier (docs/integration/CONVENTIONS.md section 3). Tier 4 means MTD > 1440.
TIER_MAX_MTD = {1: 240, 2: 480, 3: 1440}

ASSETS = yaml.safe_load(ASSETS_FILE.read_text(encoding="utf-8"))["assets"]
BY_ID = {a["asset_id"]: a for a in ASSETS}


def _ids(asset: dict) -> str:
    return asset["asset_id"]


@pytest.mark.contract
@pytest.mark.parametrize("asset", ASSETS, ids=_ids)
def test_asset_matches_contract(asset):
    schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    errors = [e.message for e in Draft202012Validator(schema).iter_errors(asset)]
    assert errors == []


@pytest.mark.unit
def test_asset_ids_are_unique_and_well_formed():
    ids = [a["asset_id"] for a in ASSETS]
    assert len(ids) == len(set(ids)), "duplicate asset_id"
    for asset_id in ids:
        assert re.fullmatch(r"AST-[A-Z0-9]+(-[A-Z0-9]+)*", asset_id), asset_id


@pytest.mark.unit
@pytest.mark.parametrize("asset", ASSETS, ids=_ids)
def test_asset_has_business_owner(asset):
    assert asset.get("owner_role"), "every asset needs a business owner (SRS M01-01)"


@pytest.mark.unit
@pytest.mark.parametrize("asset", ASSETS, ids=_ids)
def test_tier_matches_mtd(asset):
    tier, mtd = asset["criticality_tier"], asset["mtd_minutes"]
    if tier == 4:
        assert mtd > 1440
    else:
        assert mtd <= TIER_MAX_MTD[tier], f"tier {tier} allows at most {TIER_MAX_MTD[tier]} min"


@pytest.mark.unit
@pytest.mark.parametrize("asset", ASSETS, ids=_ids)
def test_bia_rule_1_rto_plus_wrt_within_mtd(asset):
    assert asset["rto_minutes"] + asset["wrt_minutes"] <= asset["mtd_minutes"]


@pytest.mark.unit
@pytest.mark.parametrize("asset", ASSETS, ids=_ids)
def test_bia_rule_2_backup_within_rpo(asset):
    assert asset["backup_interval_minutes"] <= asset["rpo_minutes"]


@pytest.mark.unit
@pytest.mark.parametrize("asset", ASSETS, ids=_ids)
def test_dependencies_exist_and_recover_in_time(asset):
    for dep_id in asset.get("dependencies", []):
        assert dep_id in BY_ID, f"unknown dependency {dep_id}"
        assert BY_ID[dep_id]["mtd_minutes"] <= asset["mtd_minutes"], f"{dep_id} has a longer MTD"


@pytest.mark.contract
def test_example_payloads_use_register_asset_ids():
    """Red and Blue examples must use asset_ids that exist in the register (A-01 acceptance)."""
    used = set()
    for path in EXAMPLES_DIR.glob("*.json"):
        used |= set(re.findall(r"AST-[A-Z0-9]+(?:-[A-Z0-9]+)*", path.read_text(encoding="utf-8")))
    assert used, "no asset_ids found in the examples"
    assert used - BY_ID.keys() == set()


# Fields where the contract example must agree with the register. The mock GRC (tests/mocks/mock_grc.py) serves the
# example to Red and Blue, so a difference here means the mock and the real GRC API answer differently.
SHARED_FIELDS = ("criticality_tier", "mtd_minutes", "rto_minutes", "wrt_minutes", "rpo_minutes",
                 "backup_interval_minutes")
EXAMPLE_PROFILES = json.loads((EXAMPLES_DIR / "asset_profiles.json").read_text(encoding="utf-8"))["profiles"]


@pytest.mark.contract
@pytest.mark.parametrize("example", EXAMPLE_PROFILES, ids=_ids)
def test_example_profile_matches_register(example):
    """Tier and BIA values in the asset example equal the register (Omar, 2026-12-11: LNX-APP01 was Tier 2 vs 3)."""
    registered = BY_ID[example["asset_id"]]
    differences = {f: (example.get(f), registered.get(f)) for f in SHARED_FIELDS if example.get(f) != registered.get(f)}
    assert not differences, f"example vs register (example, register): {differences}"
