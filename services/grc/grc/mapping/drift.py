"""Compliance drift from verified Red findings (A-06, SRS M09-03). Deterministic: no LLM.

A control in data/horusmart/controls.yaml claims that it protects some assets and meets some clauses.
When Red verifies an attack on one of those assets, that claim did not hold in practice for that asset:
the control has "drifted" and must be re-checked before we rely on it for those clauses.

Rule (Ahmed, 2026-12-14, rule A): flag EVERY implemented or partial control that lists the attacked asset.
Planned controls claim nothing yet, so they are not flagged. We do not guess which control the attack beat:
the catalog has no link from attack type to control, so the CISO narrows it down when re-checking.
A chain counts for every asset in its verified steps (the same reach as the live risk rule in grc/risk/live.py).
"""
from __future__ import annotations

from dataclasses import dataclass

from grc.mapping.controls import Control

CLAIMING = ("implemented", "partial")


@dataclass(frozen=True)
class Drift:
    control_id: str
    asset_id: str
    status: str                             # the control's claimed status
    finding_ids: tuple[str, ...]            # the verified findings that contradict it
    refs: dict[str, tuple[str, ...]]        # the clauses whose evidence is now in doubt
    reason: str


def assets_reached(finding: dict) -> set[str]:
    """The finding's asset plus every asset in a verified chain step."""
    steps = finding.get("chain_steps") or (finding.get("chain") or {}).get("steps") or []
    return {finding["target_asset"]} | {s["target_asset"] for s in steps
                                        if s.get("verdict") == "verified" and s.get("target_asset")}


def find_drift(findings: list[dict], controls: list[Control]) -> list[Drift]:
    """One flag per (control, asset), listing every verified finding behind it. Sorted for a stable report."""
    hits: dict[str, list[str]] = {}          # asset -> verified finding ids, in arrival order
    for finding in findings:
        if finding.get("exploit_status") != "verified":
            continue
        for asset in assets_reached(finding):
            if finding["finding_id"] not in hits.setdefault(asset, []):
                hits[asset].append(finding["finding_id"])
    flags = []
    for control in controls:
        if control.status not in CLAIMING:
            continue
        for asset in sorted(set(control.assets) & set(hits)):
            ids = tuple(hits[asset])
            flags.append(Drift(control.control_id, asset, control.status, ids, control.refs,
                               f"{control.control_id} is {control.status} for {asset}, but Red verified "
                               f"{', '.join(ids)} there: re-check it before relying on it"))
    return sorted(flags, key=lambda d: (d.asset_id, d.control_id))


def clauses_in_doubt(flags: list[Drift]) -> dict[str, list[str]]:
    """Per framework, every clause whose evidence comes from a drifted control: what the auditor must re-check."""
    result: dict[str, set[str]] = {}
    for flag in flags:
        for framework, clauses in flag.refs.items():
            result.setdefault(framework, set()).update(clauses)
    return {framework: sorted(clauses) for framework, clauses in sorted(result.items())}
