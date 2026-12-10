"""BIA validator (A-07, SRS M12-01).

Rule 1: RTO + WRT <= MTD. The system must be back (RTO) and its data checked (WRT) before the business
        can no longer survive the outage (MTD).
Rule 2: backup interval <= RPO. In the worst case we lose everything since the last backup, so backups
        must run at least as often as the data loss the business accepts (RPO).

The two rules are checked separately, so one asset can break one rule, both, or none.
Bad input (missing, not a whole number, negative) is rejected with a clear message, not checked.
"""
from __future__ import annotations

from dataclasses import dataclass

RULE_1 = "RTO_WRT_WITHIN_MTD"
RULE_2 = "BACKUP_WITHIN_RPO"

BIA_FIELDS = ("mtd_minutes", "rto_minutes", "wrt_minutes", "rpo_minutes", "backup_interval_minutes")


class BiaInputError(ValueError):
    """The BIA values of an asset are missing or invalid."""


@dataclass(frozen=True)
class Violation:
    asset_id: str
    rule: str
    message: str


def read_minutes(asset: dict, field: str, asset_id: str) -> int:
    """Return one BIA value in minutes, or raise BiaInputError with a clear message."""
    if field not in asset or asset[field] is None:
        raise BiaInputError(f"{asset_id}: {field} is missing")
    value = asset[field]
    # bool is a subclass of int in Python, so reject it on purpose.
    if isinstance(value, bool) or not isinstance(value, int):
        raise BiaInputError(f"{asset_id}: {field} must be a whole number of minutes, got {value!r}")
    if value < 0:
        raise BiaInputError(f"{asset_id}: {field} cannot be negative, got {value}")
    return value


def check_asset(asset: dict) -> list[Violation]:
    """Return the BIA rule violations of one asset (empty list = both rules pass)."""
    asset_id = asset.get("asset_id") or "<no asset_id>"
    mtd, rto, wrt, rpo, backup = (read_minutes(asset, f, asset_id) for f in BIA_FIELDS)

    violations = []
    if rto + wrt > mtd:
        violations.append(Violation(asset_id, RULE_1, f"RTO {rto} + WRT {wrt} = {rto + wrt} > MTD {mtd} minutes"))
    if backup > rpo:
        violations.append(Violation(asset_id, RULE_2, f"backup every {backup} min > RPO {rpo} min"))
    return violations


def check_assets(assets: list[dict]) -> list[Violation]:
    """Check every asset and return all violations together."""
    violations = []
    for asset in assets:
        violations.extend(check_asset(asset))
    return violations
