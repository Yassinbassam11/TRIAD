"""A-06 / M09-03: a verified Red finding flags drift for every implemented or partial control on that asset."""
from __future__ import annotations

import copy
import json

import pytest
from grc.contracts import find_contracts_dir
from grc.mapping.controls import Control, load_controls
from grc.mapping.drift import assets_reached, clauses_in_doubt, find_drift

pytestmark = pytest.mark.unit
EXAMPLES = find_contracts_dir() / "examples" / "valid"
SINGLE = json.loads((EXAMPLES / "finding_single.json").read_text(encoding="utf-8"))     # AST-MOBILE-API, verified
CHAIN = json.loads((EXAMPLES / "finding_chain.json").read_text(encoding="utf-8"))
CATALOG = load_controls()


def control(cid: str, status: str, assets: tuple[str, ...], refs: dict | None = None) -> Control:
    return Control(cid, "n", "d" * 20, "preventive", "CISO", status, assets, "e", refs or {"ISO27001": ("A.8.5",)})


def finding(fid: str, asset: str, status: str = "verified") -> dict:
    return {**copy.deepcopy(SINGLE), "finding_id": fid, "target_asset": asset, "exploit_status": status}


def test_every_claiming_control_on_the_asset_is_flagged_and_planned_ones_are_not():
    flags = find_drift([SINGLE], CATALOG)
    on_asset = [c for c in CATALOG if "AST-MOBILE-API" in c.assets]
    expected = {c.control_id for c in on_asset if c.status in ("implemented", "partial")}
    assert {f.control_id for f in flags} == expected and len(expected) == 17
    assert not {c.control_id for c in on_asset if c.status == "planned"} & {f.control_id for f in flags}
    assert all(f.asset_id == "AST-MOBILE-API" and f.finding_ids == (SINGLE["finding_id"],) for f in flags)


@pytest.mark.parametrize("status", ["unverified", "rejected", "inconclusive"])
def test_only_verified_findings_count(status):
    assert find_drift([finding("FND-X", "AST-MOBILE-API", status)], CATALOG) == []


def test_other_assets_are_not_flagged():
    controls = [control("CTL-A-01", "implemented", ("AST-SHOP-WEB",)),
                control("CTL-B-01", "implemented", ("AST-DC01",))]
    assert [f.control_id for f in find_drift([finding("FND-1", "AST-SHOP-WEB")], controls)] == ["CTL-A-01"]


def test_one_flag_per_control_and_asset_listing_every_finding():
    controls = [control("CTL-A-01", "partial", ("AST-SHOP-WEB", "AST-DC01"))]
    flags = find_drift([finding("FND-1", "AST-SHOP-WEB"), finding("FND-2", "AST-SHOP-WEB"),
                        finding("FND-1", "AST-SHOP-WEB"), finding("FND-3", "AST-DC01")], controls)
    assert [(f.asset_id, f.finding_ids) for f in flags] == [("AST-DC01", ("FND-3",)),
                                                            ("AST-SHOP-WEB", ("FND-1", "FND-2"))]
    assert "CTL-A-01 is partial for AST-SHOP-WEB" in flags[1].reason and "FND-1, FND-2" in flags[1].reason


def test_a_chain_reaches_every_asset_in_its_verified_steps():
    chain = copy.deepcopy(CHAIN)
    chain["target_asset"] = "AST-SHOP-WEB"
    chain["chain_steps"][0]["target_asset"] = "AST-MOBILE-API"
    chain["chain_steps"].append({**chain["chain_steps"][-1], "target_asset": "AST-DC01", "verdict": "rejected"})
    assert assets_reached(chain) == {"AST-SHOP-WEB", "AST-MOBILE-API"}
    controls = [control("CTL-A-01", "implemented", ("AST-MOBILE-API",)),
                control("CTL-B-01", "implemented", ("AST-DC01",))]
    assert [f.control_id for f in find_drift([chain], controls)] == ["CTL-A-01"]


def test_clauses_in_doubt_per_framework():
    controls = [control("CTL-A-01", "implemented", ("AST-SHOP-WEB",), {"ISO27001": ("A.8.5",), "GDPR": ("Art. 32",)}),
                control("CTL-B-01", "partial", ("AST-SHOP-WEB",), {"ISO27001": ("A.5.17",)})]
    doubt = clauses_in_doubt(find_drift([finding("FND-1", "AST-SHOP-WEB")], controls))
    assert doubt == {"GDPR": ["Art. 32"], "ISO27001": ["A.5.17", "A.8.5"]}


def test_no_findings_no_drift():
    assert find_drift([], CATALOG) == [] and clauses_in_doubt([]) == {}
