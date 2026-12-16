"""The risk engine (A-05, SRS M10-01): score every scenario with the method chosen in config.

Switching method is a config change only: set GRC_RISK_METHOD (see .env.example) to a name in METHODS.
No code changes, and the engine never looks inside a method. compare() scores one asset with every method,
so the analyst can see the methods side by side (A-05 acceptance criterion).
"""
from __future__ import annotations

import logging
import os

from grc.risk.methods import METHODS, RiskMethod, RiskScore
from grc.risk.scenarios import load_scenarios

log = logging.getLogger("grc.risk.engine")

DEFAULT_METHOD = "iso27005_nist80030"


class MethodError(ValueError):
    """The configured method name is not a known plug-in."""


def chosen_method(name: str | None = None) -> RiskMethod:
    """The method named by `name`, else by GRC_RISK_METHOD, else the default. Unknown name -> MethodError."""
    name = (name or os.environ.get("GRC_RISK_METHOD") or DEFAULT_METHOD).strip()
    if name not in METHODS:
        raise MethodError(f"unknown risk method {name!r}; choose one of {sorted(METHODS)}")
    return METHODS[name]


def score_all(method: RiskMethod | None = None, data: dict | None = None) -> list[RiskScore]:
    """Score every scenario with one method (the configured one by default)."""
    method = method or chosen_method()
    data = data or load_scenarios()
    scores = [method.score(s, data["impact_areas"]) for s in data["scenarios"]]
    log.info("scored %d scenario(s) with %s", len(scores), method.name)
    return scores


def compare(asset_id: str, data: dict | None = None) -> dict[str, list[RiskScore]]:
    """method name -> the scores of every scenario on this asset, for all methods."""
    data = data or load_scenarios()
    on_asset = [s for s in data["scenarios"] if s["asset_id"] == asset_id]
    if not on_asset:
        raise ValueError(f"no risk scenario for asset {asset_id}")
    return {name: [m.score(s, data["impact_areas"]) for s in on_asset] for name, m in sorted(METHODS.items())}
