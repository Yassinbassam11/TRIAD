"""Load and check the risk scenarios in data/horusmart/risks.yaml (A-05).

Every method scores the same checked input, so a bad file stops here, with all problems listed, before any score
is computed.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from grc.assets import load_register

STRIDE = ("Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service",
          "Elevation of Privilege")  # same names as stride_category in contracts/schemas/finding.schema.json
SCALE = range(0, 6)  # 0-5 for likelihood and impact (CNC 419 Lec. 3, slides 15-16)


class ScenarioError(ValueError):
    """The risk scenario file breaks a rule."""


def default_scenarios_path() -> Path:
    for folder in Path(__file__).resolve().parents:
        candidate = folder / "data" / "horusmart" / "risks.yaml"
        if candidate.is_file():
            return candidate
    raise ScenarioError("data/horusmart/risks.yaml not found")


def is_rating(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value in SCALE


def check_scenario(s: dict, areas: list[str], asset_ids: set[str]) -> list[str]:
    """All problems of one scenario, as 'risk_id: message'."""
    rid = s.get("risk_id", "<no risk_id>")
    asset_id = s.get("asset_id", "")
    problems = []
    if asset_id not in asset_ids:
        problems.append(f"asset_id '{asset_id}' is not in the asset register")
    if not re.fullmatch(rf"RSK-{re.escape(asset_id.removeprefix('AST-'))}-\d{{3}}", str(rid)):
        problems.append("risk_id must be RSK-<asset name>-<nnn> (CONVENTIONS.md section 1)")
    for field in ("threat", "weakness"):
        if not isinstance(s.get(field), str) or not s[field].strip():
            problems.append(f"{field} must be a non-empty text")
    if s.get("stride_category") not in STRIDE:
        problems.append(f"stride_category must be one of {', '.join(STRIDE)}")
    if not is_rating(s.get("likelihood")):
        problems.append("likelihood must be a whole number 0-5")
    impact = s.get("impact")
    if not isinstance(impact, dict) or sorted(impact) != sorted(areas):
        problems.append(f"impact must rate exactly these areas: {', '.join(areas)}")
    elif not all(is_rating(v) for v in impact.values()):
        problems.append("every impact rating must be a whole number 0-5")
    return [f"{rid}: {p}" for p in problems]


def load_scenarios(path: Path | None = None, register: dict | None = None) -> dict:
    """Return {'risk_version', 'impact_areas', 'scenarios'}; raise ScenarioError listing every problem."""
    data = yaml.safe_load((path or default_scenarios_path()).read_text(encoding="utf-8"))
    register = register or load_register()
    asset_ids = {a["asset_id"] for a in register["assets"]}
    areas = data.get("impact_areas") or []
    problems = [p for s in data.get("scenarios") or [] for p in check_scenario(s, areas, asset_ids)]
    ids = [s.get("risk_id") for s in data.get("scenarios") or []]
    problems += [f"{rid}: risk_id is used twice" for rid in sorted({i for i in ids if ids.count(i) > 1})]
    if not data.get("scenarios"):
        problems.append("no scenarios")
    if problems:
        raise ScenarioError("; ".join(problems))
    return data
