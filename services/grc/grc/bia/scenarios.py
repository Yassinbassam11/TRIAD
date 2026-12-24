"""BIA what-if scenarios (A-07, 419-V4). Synthetic changes to a COPY of the register, for the CISO console and the
report evidence. The real register is never changed and Red and Blue never see a scenario.

A scenario file (data/horusmart/scenarios/<name>.yaml) lists changes to BIA numbers only. A change is refused if it
names an unknown asset, a field that is not a BIA number, a value that is not a whole number of minutes, no reason,
the same field twice, or a value equal to the current one (probably a mistake).
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from grc.bia.validator import BIA_FIELDS, BiaInputError, check_asset, read_minutes
from grc.contracts import find_contracts_dir

NAME = re.compile(r"^[a-z][a-z0-9_]{0,39}$")


class ScenarioError(ValueError):
    """A scenario file is wrong; the service refuses to start with it."""


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    changes: list[dict]        # asset_id, field, from, to, why
    assets: list[dict]         # a copy of the register's assets with the changes applied


def default_scenarios_dir() -> Path:
    return find_contracts_dir().parent / "data" / "horusmart" / "scenarios"    # also right in the Docker image


def build_scenario(name: str, spec: dict, register_assets: list[dict]) -> Scenario:
    where = f"scenario {name}"
    if not spec.get("description") or not spec.get("changes"):
        raise ScenarioError(f"{where}: description and at least one change are required")
    assets = copy.deepcopy(register_assets)
    by_id = {a["asset_id"]: a for a in assets}
    seen, changes = set(), []
    for change in spec["changes"]:
        asset_id, field = change.get("asset_id"), change.get("field")
        if asset_id not in by_id:
            raise ScenarioError(f"{where}: unknown asset {asset_id!r}")
        if field not in BIA_FIELDS:
            raise ScenarioError(f"{where}: {asset_id}: {field!r} is not a BIA number ({', '.join(BIA_FIELDS)})")
        if (asset_id, field) in seen:
            raise ScenarioError(f"{where}: {asset_id}.{field} is changed twice")
        seen.add((asset_id, field))
        if not str(change.get("why", "")).strip():
            raise ScenarioError(f"{where}: {asset_id}.{field}: a reason (why) is required")
        try:
            new = read_minutes({field: change.get("value")}, field, asset_id)
        except BiaInputError as error:
            raise ScenarioError(f"{where}: {error}") from error
        old = by_id[asset_id][field]
        if new == old:
            raise ScenarioError(f"{where}: {asset_id}.{field} is already {old}: no change")
        by_id[asset_id][field] = new
        changes.append({"asset_id": asset_id, "field": field, "from": old, "to": new, "why": change["why"].strip()})
    return Scenario(name, " ".join(spec["description"].split()), changes, assets)


def load_scenarios(register: dict, directory: Path | None = None) -> dict[str, Scenario]:
    """All scenarios in the folder, by file name. A bad file stops the service at start."""
    scenarios = {}
    for path in sorted((directory or default_scenarios_dir()).glob("*.yaml")):
        if not NAME.match(path.stem):
            raise ScenarioError(f"{path.name}: the file name must be lower-case letters, digits and _")
        scenarios[path.stem] = build_scenario(path.stem, yaml.safe_load(path.read_text(encoding="utf-8")),
                                              register["assets"])
    return scenarios


def worked_numbers(register_assets: list[dict], scenario: Scenario) -> list[dict]:
    """For every changed asset: the numbers before and after, and the arithmetic of each rule, as data."""
    before = {a["asset_id"]: a for a in register_assets}
    after = {a["asset_id"]: a for a in scenario.assets}
    rows = []
    for asset_id in dict.fromkeys(c["asset_id"] for c in scenario.changes):
        entry = {"asset_id": asset_id}
        for label, asset in (("before", before[asset_id]), ("after", after[asset_id])):
            mtd, rto, wrt, rpo, backup = (asset[f] for f in BIA_FIELDS)
            failed = {v.rule for v in check_asset(asset)}
            entry[label] = {
                "numbers": dict(zip(BIA_FIELDS, (mtd, rto, wrt, rpo, backup), strict=True)),
                "rule1": {"sum": rto + wrt, "limit": mtd, "over_by": max(0, rto + wrt - mtd),
                          "ok": "RTO_WRT_WITHIN_MTD" not in failed},
                "rule2": {"backup": backup, "limit": rpo, "over_by": max(0, backup - rpo),
                          "ok": "BACKUP_WITHIN_RPO" not in failed}}
        rows.append(entry)
    return rows
