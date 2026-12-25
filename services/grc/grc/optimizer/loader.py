"""Load and check a safeguards file (G-07). Same style as the asset, scenario and control loaders:
every problem is collected and reported at once, so one run shows everything to fix.

The file lists safeguards, each with its cost and the likelihood of its risk after it is in place:

    safeguards_version: 1
    safeguards:
      - safeguard_id: SG-01
        name: Parameterised queries in product search
        risk_id: RSK-SHOP-WEB-001       # must be in risks.yaml
        cost_egp: 80000                 # whole pounds, > 0
        likelihood_after: 1             # 0-5
        control_id: CTL-ACC-03          # optional, must be in controls.yaml
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from grc.mapping.controls import load_controls
from grc.optimizer.model import Safeguard
from grc.risk.scenarios import default_scenarios_path, is_rating, load_scenarios

SAFEGUARD_ID = re.compile(r"^SG-\d{2,3}$")
KEYS = {"safeguard_id", "name", "risk_id", "cost_egp", "likelihood_after", "control_id"}


class SafeguardError(ValueError):
    """The safeguards file breaks a rule; the message lists every problem."""


class SafeguardsMissing(SafeguardError):
    """There is no safeguards file yet (it comes from the GRC owner); nothing is made up in its place."""


def default_safeguards_path() -> Path:
    """GRC_SAFEGUARDS_PATH, else data/horusmart/safeguards.yaml next to risks.yaml."""
    configured = os.environ.get("GRC_SAFEGUARDS_PATH")
    return Path(configured) if configured else default_scenarios_path().parent / "safeguards.yaml"


@dataclass(frozen=True)
class Loaded:
    safeguards: tuple[Safeguard, ...]   # sorted by safeguard_id
    warnings: tuple[str, ...]           # allowed, but the analyst should know


def check_safeguard(raw: dict, estimates: dict[str, int], control_ids: set[str]) -> tuple[list[str], list[str]]:
    """(problems, warnings) of one safeguard, each as 'safeguard_id: message'."""
    sid = str(raw.get("safeguard_id", "<no safeguard_id>"))
    problems, warnings = [], []
    if not SAFEGUARD_ID.match(sid):
        problems.append("safeguard_id must look like SG-01")
    if not str(raw.get("name") or "").strip():
        problems.append("name is empty")
    if unknown := sorted(str(k) for k in set(raw) - KEYS):
        problems.append(f"unknown field {', '.join(map(repr, unknown))} (a name with a comma needs quotes)")
    risk_id = raw.get("risk_id")
    if risk_id not in estimates:
        problems.append(f"risk_id {risk_id!r} is not in risks.yaml")
    cost = raw.get("cost_egp")
    if not isinstance(cost, int) or isinstance(cost, bool) or cost <= 0:
        problems.append(f"cost_egp must be a whole number of pounds above 0 (got {cost!r})")
    after = raw.get("likelihood_after")
    if not is_rating(after):
        problems.append(f"likelihood_after must be a whole number 0-5 (got {after!r})")
    elif risk_id in estimates and after >= estimates[risk_id]:
        warnings.append(f"likelihood_after {after} does not lower the estimate {estimates[risk_id]}: "
                        "reduction will be 0")
    control_id = raw.get("control_id")
    if control_id is not None and control_id not in control_ids:
        problems.append(f"control_id {control_id!r} is not in controls.yaml")
    return [f"{sid}: {p}" for p in problems], [f"{sid}: {w}" for w in warnings]


def load_safeguards(path: Path, scenarios: dict | None = None, control_ids: set[str] | None = None) -> Loaded:
    """Read a safeguards file and check it. Raises SafeguardError listing every problem."""
    if not path.is_file():
        raise SafeguardsMissing(f"the safeguards file is missing: {path.name} (expected in data/horusmart/, or set "
                                "GRC_SAFEGUARDS_PATH). It comes from the GRC owner; nothing is made up in its place")
    scenarios = scenarios or load_scenarios()
    if control_ids is None:
        control_ids = {c.control_id for c in load_controls()}
    estimates = {s["risk_id"]: s["likelihood"] for s in scenarios["scenarios"]}
    raw_list = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("safeguards") or []
    problems, warnings = [], []
    for raw in raw_list:
        p, w = check_safeguard(raw, estimates, control_ids)
        problems += p
        warnings += w
    ids = [raw.get("safeguard_id") for raw in raw_list]
    problems += [f"{i}: safeguard_id is used twice" for i in sorted({i for i in ids if ids.count(i) > 1})]
    if not raw_list:
        problems.append("no safeguards")
    if problems:
        raise SafeguardError("; ".join(problems))
    safeguards = sorted((Safeguard(r["safeguard_id"], r["name"].strip(), r["risk_id"], r["cost_egp"],
                                   r["likelihood_after"], r.get("control_id")) for r in raw_list),
                        key=lambda s: s.safeguard_id)
    return Loaded(tuple(safeguards), tuple(sorted(warnings)))
