"""Tests for the resumption-site recommender (A-07, SRS M12-02)."""
from __future__ import annotations

import pytest
from grc.bia.sites import recommend_site
from grc.bia.validator import BiaInputError


def asset_with_rto(rto: int) -> dict:
    return {"asset_id": "AST-TEST", "rto_minutes": rto}


@pytest.mark.unit
@pytest.mark.parametrize(
    ("rto", "expected_site"),
    [
        (0, "mirrored"),
        (239, "mirrored"),
        (240, "hot"),  # boundary: hot resumes in 240 min, exactly fast enough
        (1439, "hot"),
        (1440, "warm"),
        (4320, "shared"),
        (10079, "shared"),
        (10080, "cold"),
        (50000, "cold"),
    ],
)
def test_cheapest_site_that_meets_rto(rto, expected_site):
    assert recommend_site(asset_with_rto(rto), "high").site == expected_site


@pytest.mark.unit
def test_within_budget():
    rec = recommend_site(asset_with_rto(1440), "medium")  # warm, cost 3 <= medium
    assert (rec.site, rec.within_budget) == ("warm", True)


@pytest.mark.unit
def test_over_budget_still_meets_rto_and_asks_ciso():
    rec = recommend_site(asset_with_rto(120), "low")  # needs mirrored; low budget cannot pay for it
    assert rec.site == "mirrored"  # never a slower site that misses the RTO
    assert rec.within_budget is False
    assert "CISO" in rec.reason


@pytest.mark.unit
def test_bad_budget_is_rejected():
    with pytest.raises(BiaInputError, match="budget must be one of"):
        recommend_site(asset_with_rto(120), "huge")


@pytest.mark.unit
def test_bad_rto_is_rejected():
    with pytest.raises(BiaInputError, match="rto_minutes cannot be negative"):
        recommend_site(asset_with_rto(-1), "high")
