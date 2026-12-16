"""Single points of failure from the asset register (A-05, SRS M10-02). Deterministic: no LLM decides this.

In data/horusmart/assets.yaml, `dependencies: [X]` means "this asset needs X to work". So when X fails, every
asset that needs X fails too, and so do the assets that need those (failure flows along the links).

An asset is a single point of failure (SPOF) when at least one other asset needs it and the register records no
alternative for it. The register has no redundancy field today, so every needed asset is reported; the report
shows how far each failure reaches, so the analyst can rank them.

Why not "articulation points" (docs/ARCHITECTURE.md, tools table): they find nodes whose removal splits the
graph. Our links mean "needs", not "is connected to": on HorusMart they would find only the WAF proxy and miss that
DC01 and OPNsense failing also stops LNX-APP01.
"""
from __future__ import annotations

from dataclasses import dataclass


class DependencyError(ValueError):
    """The dependency links cannot be analysed (unknown asset or a cycle)."""


@dataclass(frozen=True)
class Spof:
    asset_id: str
    direct: list[str]          # assets that list this one in `dependencies`
    affected: list[str]        # everything that stops when it fails (direct + further down the chain)
    worst_tier: int            # most critical tier among the affected assets (1 = most critical)
    services: list[str]        # business services hit
    reason: str                # one sentence for the analyst


def dependents_map(assets: list[dict]) -> dict[str, list[str]]:
    """asset_id -> the assets that need it directly. Raises DependencyError on an unknown asset."""
    ids = {a["asset_id"] for a in assets}
    needed_by: dict[str, list[str]] = {i: [] for i in ids}
    for asset in assets:
        for dep in asset.get("dependencies") or []:
            if dep not in ids:
                raise DependencyError(f"{asset['asset_id']} depends on unknown asset {dep}")
            needed_by[dep].append(asset["asset_id"])
    return needed_by


def affected_by(asset_id: str, needed_by: dict[str, list[str]], path: tuple[str, ...] = ()) -> set[str]:
    """Every asset that stops when `asset_id` fails. Raises DependencyError on a cycle (A needs B needs A)."""
    if asset_id in path:
        raise DependencyError("dependency cycle: " + " -> ".join((*path, asset_id)))
    result = set()
    for dependent in needed_by[asset_id]:
        result |= {dependent} | affected_by(dependent, needed_by, (*path, asset_id))
    return result


def find_spofs(register: dict) -> list[Spof]:
    """All SPOFs, most serious first: most critical affected tier, then the widest reach, then asset_id."""
    assets = register["assets"]
    by_id = {a["asset_id"]: a for a in assets}
    needed_by = dependents_map(assets)
    spofs = []
    for asset_id in sorted(by_id):
        if not needed_by[asset_id]:
            continue
        affected = sorted(affected_by(asset_id, needed_by))
        worst = min(by_id[a]["criticality_tier"] for a in affected)
        services = sorted({by_id[a].get("business_service", "?") for a in affected})
        reason = (f"{len(affected)} asset(s) stop if {asset_id} fails ({', '.join(affected)}); "
                  f"most critical is Tier {worst}; no alternative is recorded in the register")
        spofs.append(Spof(asset_id, sorted(needed_by[asset_id]), affected, worst, services, reason))
    return sorted(spofs, key=lambda s: (s.worst_tier, -len(s.affected), s.asset_id))
