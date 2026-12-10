"""Resumption-site recommender (A-07, SRS M12-02).

The site must bring the asset back within its RTO (the downtime the business commits to; rule 1 already
checks RTO + WRT <= MTD). We pick the cheapest site that is fast enough, and only then look at the budget:
  - we never recommend a site that misses the RTO, even if the budget is too small;
  - if the needed site is over budget, we say so, and the CISO decides (pay more or accept a longer RTO).

TEAM ASSUMPTION (not from a standard or the course): the recovery times and cost order below are our own
planning values for the HorusMart case. Change them here if the course gives other ranges.
"""
from __future__ import annotations

from dataclasses import dataclass

from grc.bia.validator import BiaInputError, read_minutes

# (site, typical time to resume in minutes, cost rank 1 = cheapest), cheapest first.
SITES = [
    ("cold", 7 * 24 * 60, 1),  # empty room: buy/ship hardware, install, restore -> about a week
    ("shared", 3 * 24 * 60, 2),  # site shared with other companies: capacity not guaranteed -> about 3 days
    ("warm", 24 * 60, 3),  # hardware ready, restore data from backup -> about 1 day
    ("hot", 4 * 60, 4),  # hardware and recent data ready, switch over -> about 4 hours
    ("mirrored", 0, 5),  # second live copy already running -> no real downtime
]

# Most expensive cost rank each budget level can pay for.
BUDGET_MAX_COST = {"low": 2, "medium": 3, "high": 5}


@dataclass(frozen=True)
class SiteRecommendation:
    asset_id: str
    site: str
    within_budget: bool
    reason: str


def recommend_site(asset: dict, budget: str) -> SiteRecommendation:
    """Recommend a resumption site for one asset and a budget level ('low', 'medium' or 'high')."""
    asset_id = asset.get("asset_id") or "<no asset_id>"
    if budget not in BUDGET_MAX_COST:
        raise BiaInputError(f"{asset_id}: budget must be one of {sorted(BUDGET_MAX_COST)}, got {budget!r}")
    rto = read_minutes(asset, "rto_minutes", asset_id)

    # Cheapest site that resumes within the RTO. 'mirrored' (0 min) always qualifies, so one is found.
    site, resume_minutes, cost = next(s for s in SITES if s[1] <= rto)

    within_budget = cost <= BUDGET_MAX_COST[budget]
    reason = f"RTO {rto} min; {site} site resumes in about {resume_minutes} min (cheapest that is fast enough)"
    if not within_budget:
        reason += f"; over the {budget} budget: CISO must approve more budget or a longer RTO"
    return SiteRecommendation(asset_id, site, within_budget, reason)
