"""Live risk updates from Red findings and Blue incidents (A-06, SRS M10-03, M10-04). Deterministic: no LLM.

Each scenario in risks.yaml has an estimated likelihood (0-5, Lec. 3 slide 15). We keep two live values per risk:
  - inherent likelihood: how likely the threat is, ignoring the fix Blue made;
  - residual likelihood: how likely it is now, after Blue's containment or remediation.
Both start at the estimate. Impact never changes here. The scores come from the chosen A-05 method at read time.

TEAM ASSUMPTION (Ahmed, 2026-12-14; not from a standard):
  - A verified Red finding on an asset sets inherent AND residual likelihood of that asset's risks to 5
    ("almost certain"): the attack was shown to work, so our controls did not stop it.
    A chain does the same for every asset named in its verified steps.
  - Blue incident residual_status "contained": residual goes back to the estimate (path blocked, not fixed).
    "remediated": residual goes to 1 ("rare"). Any other status leaves it unchanged (SRS M10-04).
    Blue can only lower residual risk, never raise it, and never touches inherent risk.
Every change is returned as a Change naming the event that caused it, so the history can be stored.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

from grc.intake import utc_now

PROVEN = 5      # "almost certain"
REMEDIATED = 1  # "rare"


@dataclass(frozen=True)
class Live:
    risk_id: str
    asset_id: str
    estimate: int       # likelihood from risks.yaml
    inherent: int
    residual: int


@dataclass(frozen=True)
class Change:
    risk_id: str
    field: str          # inherent | residual
    before: int
    after: int
    reason: str
    source: str         # finding | incident
    source_id: str      # finding_id or incident_id
    event_id: str       # envelope event_id: the exact event that caused the change
    at: str


def start(scenarios: dict) -> dict[str, Live]:
    """Live values before any event: both equal the estimate."""
    return {s["risk_id"]: Live(s["risk_id"], s["asset_id"], s["likelihood"], s["likelihood"], s["likelihood"])
            for s in scenarios["scenarios"]}


def finding_assets(finding: dict) -> set[str]:
    """The finding's asset plus every asset in a verified chain step."""
    steps = finding.get("chain_steps") or (finding.get("chain") or {}).get("steps") or []
    return {finding["target_asset"]} | {s["target_asset"] for s in steps
                                        if s.get("verdict") == "verified" and s.get("target_asset")}


def set_value(live: Live, field: str, after: int, reason: str, source: str, source_id: str,
              event_id: str) -> tuple[Live, Change | None]:
    before = getattr(live, field)
    if after == before:
        return live, None
    updated = replace(live, **{field: after})
    return updated, Change(live.risk_id, field, before, after, reason, source, source_id, event_id, utc_now())


def apply_finding(state: dict[str, Live], finding: dict, event_id: str) -> tuple[dict[str, Live], list[Change]]:
    """A verified finding raises inherent and residual likelihood to 5 on every asset it reached."""
    if finding.get("exploit_status") != "verified":
        return state, []
    assets = finding_assets(finding)
    kind = "chain" if finding.get("chain") or finding.get("chain_steps") else "finding"
    reason = f"verified Red {kind} {finding['finding_id']} on {', '.join(sorted(assets))}: the attack worked"
    state, changes = dict(state), []
    for risk_id, live in state.items():
        if live.asset_id not in assets:
            continue
        for field in ("inherent", "residual"):
            live, change = set_value(live, field, PROVEN, reason, "finding", finding["finding_id"], event_id)
            changes += [change] if change else []
        state[risk_id] = live
    return state, changes


def apply_incident(state: dict[str, Live], incident: dict, event_id: str) -> tuple[dict[str, Live], list[Change]]:
    """Blue's residual_status lowers residual likelihood: contained -> estimate, remediated -> 1, else nothing."""
    status = incident.get("residual_status")
    if status not in ("contained", "remediated"):
        return state, []
    reason = f"Blue incident {incident['incident_id']} reports {status}"
    state, changes = dict(state), []
    for risk_id, live in state.items():
        if live.asset_id != incident["target_asset"]:
            continue
        goal = live.estimate if status == "contained" else REMEDIATED
        live, change = set_value(live, "residual", min(live.residual, goal), reason, "incident",
                                 incident["incident_id"], event_id)
        state[risk_id] = live
        changes += [change] if change else []
    return state, changes
