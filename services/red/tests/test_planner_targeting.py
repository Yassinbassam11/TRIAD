import pytest
from red.planner.targeting import order_targets

pytestmark = pytest.mark.unit


def profile(asset_id, tier, standards=None):
    return {"asset_id": asset_id, "hostname": asset_id.lower(), "ip_or_url": f"http://{asset_id}",
            "criticality_tier": tier, "applicable_standards": standards or []}


def test_orders_by_criticality_tier_first():
    ranked = order_targets([profile("LOW", 3), profile("HIGH", 1), profile("MID", 2)])
    assert [t.asset_id for t in ranked] == ["HIGH", "MID", "LOW"]


def test_regulated_asset_goes_first_within_the_same_tier():
    ranked = order_targets([profile("PLAIN", 2), profile("CARD", 2, ["PCI-DSS"])])
    assert [t.asset_id for t in ranked] == ["CARD", "PLAIN"]


def test_tier_still_dominates_over_regulation():
    ranked = order_targets([profile("CARD_T3", 3, ["PCI-DSS"]), profile("PLAIN_T1", 1)])
    assert [t.asset_id for t in ranked] == ["PLAIN_T1", "CARD_T3"]


def test_missing_tier_sorts_last():
    ranked = order_targets([{"asset_id": "NOTIER", "hostname": "x", "ip_or_url": "http://x"}, profile("TIERED", 1)])
    assert [t.asset_id for t in ranked] == ["TIERED", "NOTIER"]


def test_gdpr_counts_as_regulated_too():
    ranked = order_targets([profile("PLAIN", 1), profile("EUDATA", 1, ["GDPR"])])
    assert [t.asset_id for t in ranked] == ["EUDATA", "PLAIN"]


def test_stable_order_for_equal_rank():
    ranked = order_targets([profile("A", 2), profile("B", 2)])
    assert [t.asset_id for t in ranked] == ["A", "B"]
