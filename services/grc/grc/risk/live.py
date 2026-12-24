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
    Blue never touches inherent risk, and a Blue result never raises residual, with ONE exception (D-036):
  - Blue incident residual_status "monitoring" means its containment ended (rolled back or expired). If this
    incident was the one holding residual down, residual goes back up to inherent: the path is open again.
    A fix ("remediated") or another incident's containment still holds, so they are not undone.
  - Order (Hamza's review on #100): what counts is when things happened, not which event reached GRC first. Red
    sends a finding only after verifying it, and its outbox retries, so Blue's "contained" often arrives first.
    So each risk keeps the time of Blue's last containment/remediation, and a finding raises RESIDUAL only if
    it was verified after that time. Inherent is always raised: the attack worked either way.
    The other direction too: each risk keeps the time of the newest proof, and a Blue result that happened
    before it does not lower residual, however late it arrives.
    Times: finding verified_at (else event_time); incident contained_at / recovered_at (else event_time).
    Clocks: LAB_SETUP check P7 keeps the skew between hosts under 2 s, so events less than 2 s apart on
    different hosts may be ordered wrongly (a known limit, written in D-026).
Every change is returned as a Change naming the event that caused it, so the history can be stored.
"""
from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, replace
from datetime import datetime

log = logging.getLogger("grc.risk")
PROVEN = 5      # "almost certain"
REMEDIATED = 1  # "rare"


@dataclass(frozen=True)
class Live:
    risk_id: str
    asset_id: str
    estimate: int       # likelihood from risks.yaml
    inherent: int
    residual: int
    lowered_at: str | None = None   # when Blue last contained or remediated it (not when GRC heard of it)
    proven_at: str | None = None    # when Red last proved an attack on it
    held_by: str | None = None      # the incident whose containment is holding residual down now (D-036)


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
    at: str             # the event's event_time, so replaying the same events gives the same history


def start(scenarios: dict) -> dict[str, Live]:
    """Live values before any event: both equal the estimate."""
    return {s["risk_id"]: Live(s["risk_id"], s["asset_id"], s["likelihood"], s["likelihood"], s["likelihood"])
            for s in scenarios["scenarios"]}


def moment(text: str) -> datetime:
    """The time as a comparable value, or ValueError. A time without a zone cannot be compared with one that has."""
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError(f"time without a zone: {text!r}")
    return value


def later(a: str | None, b: str) -> str:
    return b if a is None or moment(b) > moment(a) else a


def finding_assets(finding: dict) -> set[str]:
    """The finding's asset plus every asset in a verified chain step."""
    steps = finding.get("chain_steps") or (finding.get("chain") or {}).get("steps") or []
    return {finding["target_asset"]} | {s["target_asset"] for s in steps
                                        if s.get("verdict") == "verified" and s.get("target_asset")}


def set_value(live: Live, field: str, after: int, reason: str, source: str, source_id: str, event_id: str,
              at: str) -> tuple[Live, Change | None]:
    before = getattr(live, field)
    if after == before:
        return live, None
    updated = replace(live, **{field: after})
    return updated, Change(live.risk_id, field, before, after, reason, source, source_id, event_id, at)


def apply_finding(state: dict[str, Live], finding: dict, event_id: str,
                  at: str) -> tuple[dict[str, Live], list[Change]]:
    """A verified finding raises inherent and residual likelihood to 5 on every asset it reached."""
    if finding.get("exploit_status") != "verified":
        return state, []
    assets = finding_assets(finding)
    kind = "chain" if finding.get("chain") or finding.get("chain_steps") else "finding"
    reason = f"verified Red {kind} {finding['finding_id']} on {', '.join(sorted(assets))}: the attack worked"
    proven_at = finding.get("verified_at") or at
    moment(proven_at)   # a bad time stops here, before anything is stored in the state
    state, changes = dict(state), []
    for risk_id, live in state.items():
        if live.asset_id not in assets:
            continue
        after_blue = live.lowered_at is None or moment(proven_at) > moment(live.lowered_at)
        for field in ("inherent", "residual") if after_blue else ("inherent",):  # Blue's later fix still holds
            live, change = set_value(live, field, PROVEN, reason, "finding", finding["finding_id"], event_id, at)
            changes += [change] if change else []
        state[risk_id] = replace(live, proven_at=later(live.proven_at, proven_at))
    return state, changes


def apply_incident(state: dict[str, Live], incident: dict, event_id: str,
                   at: str) -> tuple[dict[str, Live], list[Change]]:
    """Blue's residual_status lowers residual likelihood: contained -> estimate, remediated -> 1. "monitoring" ends
    a containment (see release); anything else changes nothing."""
    status = incident.get("residual_status")
    if status == "monitoring":
        return release(state, incident, event_id, at)
    if status not in ("contained", "remediated"):
        return state, []
    reason = f"Blue incident {incident['incident_id']} reports {status}"
    done_at = (incident.get("contained_at") if status == "contained"
               else incident.get("recovered_at") or incident.get("contained_at")) or at
    moment(done_at)     # as above
    state, changes = dict(state), []
    for risk_id, live in state.items():
        if live.asset_id != incident["target_asset"]:
            continue
        goal = live.estimate if status == "contained" else REMEDIATED
        stale = live.proven_at is not None and moment(done_at) < moment(live.proven_at)   # proven again since
        live, change = set_value(live, "residual", live.residual if stale else min(live.residual, goal), reason,
                                 "incident", incident["incident_id"], event_id, at)
        holds = not stale and live.residual == goal      # this result is what sets the residual now
        held_by = (incident["incident_id"] if status == "contained" else None) if holds else live.held_by
        live = replace(live, lowered_at=later(live.lowered_at, done_at), held_by=held_by)
        state[risk_id] = live
        changes += [change] if change else []
    return state, changes


def release(state: dict[str, Live], incident: dict, event_id: str,
            at: str) -> tuple[dict[str, Live], list[Change]]:
    """Blue reports "monitoring": every containment of this incident ended. Where this incident was the one holding
    residual down, residual goes back up to inherent (the attack was proven and nothing holds it now). Where a fix
    or another incident holds it, nothing changes. If this incident never lowered anything, nothing changes."""
    incident_id = incident["incident_id"]
    reason = f"Blue incident {incident_id} reports monitoring: its containment ended"
    state, changes = dict(state), []
    for risk_id, live in state.items():
        if live.asset_id != incident["target_asset"] or live.held_by != incident_id:
            continue
        live, change = set_value(live, "residual", max(live.residual, live.inherent), reason, "incident", incident_id,
                                 event_id, at)
        state[risk_id] = replace(live, held_by=None, lowered_at=None)   # nothing holds it now, so any proof counts
        changes += [change] if change else []
    return state, changes


class LiveRisk:
    """The live values and their history, rebuilt from GRC's stored events on start (replay) and kept current as
    new events arrive. No table of its own: the stored events ARE the record, and the rules are deterministic,
    so replaying the same events in the same order always gives the same values and history.
    """

    def __init__(self, scenarios: dict) -> None:
        self.state = start(scenarios)
        self.history: list[Change] = []
        self._lock = threading.Lock()

    def on_event(self, envelope: dict) -> list[Change]:
        """Apply one NEW accepted event (the caller skips duplicates). Other event types change nothing."""
        kind = envelope["event_type"].split(".")[0]
        rule = {"finding": apply_finding, "incident": apply_incident}.get(kind)
        if rule is None:
            return []
        with self._lock:
            self.state, changes = rule(self.state, envelope["payload"], envelope["event_id"], envelope["event_time"])
            self.history.extend(changes)
        return changes

    def replay(self, envelopes: list[dict]) -> int:
        """Rebuild from the stored events, oldest first. Returns how many changes they made.

        A stored event with an unreadable time (accepted before GRC checked times) is skipped and logged, so that
        one bad record cannot stop the service from starting."""
        changes = 0
        for envelope in envelopes:
            try:
                changes += len(self.on_event(envelope))
            except (ValueError, TypeError) as error:
                log.warning("live risk: skipped stored event %s: %s", envelope.get("event_id"), error)
        return changes
