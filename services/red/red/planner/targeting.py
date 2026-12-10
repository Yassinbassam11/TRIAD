"""Target ordering (Y-09, SRS M02-01).

Ranks GRC asset profiles by `criticality_tier` first (1 = most critical), then, within a tier,
puts assets with regulated data first (`applicable_standards` names a standard such as
PCI-DSS or GDPR). The order is computed here in plain code; the LLM never sees or changes it,
it only chooses among the targets this module has already ordered.
"""

from dataclasses import dataclass
from typing import Any

# Standards that make an asset "regulatory exposure" for ranking purposes (SRS M02-01 examples).
REGULATED_STANDARDS = frozenset({"PCI-DSS", "GDPR"})


@dataclass(frozen=True)
class RankedTarget:
    asset_id: str
    hostname: str
    ip_or_url: str
    criticality_tier: int
    regulated: bool
    profile: dict[str, Any]


def _is_regulated(profile: dict[str, Any]) -> bool:
    standards = profile.get("applicable_standards") or []
    return any(s in REGULATED_STANDARDS for s in standards)


def order_targets(asset_profiles: list[dict[str, Any]]) -> list[RankedTarget]:
    """Order by criticality_tier ascending, then regulated assets before unregulated ones.

    Profiles missing `criticality_tier` sort last (tier 5, below the schema's lowest tier 4),
    so a bad or incomplete profile never jumps ahead of a known-critical one.
    """
    ranked = [
        RankedTarget(
            asset_id=p.get("asset_id", ""),
            hostname=p.get("hostname", ""),
            ip_or_url=p.get("ip_or_url", ""),
            criticality_tier=p.get("criticality_tier") or 5,
            regulated=_is_regulated(p),
            profile=p,
        )
        for p in asset_profiles
    ]
    # Python's sort is stable: equal (tier, regulated) keys keep the input order.
    ranked.sort(key=lambda t: (t.criticality_tier, not t.regulated))
    return ranked
