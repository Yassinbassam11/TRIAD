"""HorusMart asset register (A-01) served as API-01 (A-02, SRS M01-02).

The register is read and checked once when the API starts, so each request only filters a list in memory.
That keeps GET /api/v1/assets/profile far below the 500 ms target.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from grc.contracts import find_contracts_dir, validate

# How long Red and Blue may trust a profile before they switch to stale-context mode (CONTRACTS.md section 4).
# Team choice: 12 hours, the same gap as in contracts/examples/valid/asset_profiles.json.
PROFILE_TTL = timedelta(hours=12)


class RegisterError(ValueError):
    """The asset register file is missing or breaks the asset_profile contract."""


def default_register_path() -> Path:
    return find_contracts_dir().parent / "data" / "horusmart" / "assets.yaml"


def load_register(path: Path | None = None) -> dict:
    """Read assets.yaml and refuse to start if any asset breaks the contract."""
    path = path or default_register_path()
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    errors = []
    for asset in data["assets"]:
        errors += [f"{asset.get('asset_id', '?')}: {e}" for e in validate(asset, "asset_profile.schema.json")]
    if errors:
        raise RegisterError(f"{path}: " + "; ".join(errors))
    return data


def utc_iso(moment: datetime) -> str:
    """UTC ISO 8601 with milliseconds and Z (CONTRACTS.md rule 5)."""
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def profile_response(register: dict, asset_id: str | None = None, now: datetime | None = None) -> dict:
    """Build the asset_profile_response body. With asset_id, return that asset only (empty list if unknown)."""
    now = now or datetime.now(UTC)
    version = register["profile_version"]
    assets = register["assets"]
    if asset_id:
        assets = [a for a in assets if a["asset_id"] == asset_id]
    return {
        "profile_version": version,
        "generated_at": utc_iso(now),
        "valid_until": utc_iso(now + PROFILE_TTL),
        "profiles": [{**a, "profile_version": version} for a in assets],
    }
