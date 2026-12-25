"""Build one contract incident from what Blue knows about it (O-06). Pure functions: no database, no clock.

Times (CONVENTIONS.md section 6):
- first attack: the run's start marker when there is one (the O-02 manifest), else the first event of the evidence.
- detected:     when Blue raised the first detection.
- contained:    when blue-soar saw the effect on a device ("contained" in blue.soar_actions), or when the replay of
                Red's PoC was blocked by a virtual patch (O-07).
- recovered:    when every containment was rolled back, by an analyst or because it expired, and no virtual patch is
                in place any more. For an automatic block that is its 30-minute timer, so MTTR then says how long
                the block lasted, not how fast a person was.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from blue.gate.explanation import build as build_explanation
from blue.incidents.contracts import utc

SEVERITIES = ("info", "low", "medium", "high", "critical")
UNKNOWN_ASSET = "AST-UNKNOWN"
MAX_EVIDENCE = 50
CLOCK_SKEW = timedelta(seconds=2)          # two lab hosts may differ by this much (preflight P7)


@dataclass
class Facts:
    """Rows as they are in the database. detections: oldest first."""
    incident_id: str
    run_id: str
    detections: list[dict]
    run_started_at: datetime | None = None
    decisions: list[dict] = field(default_factory=list)      # blue.decisions
    steps: list[dict] = field(default_factory=list)          # blue.soar_actions, in order
    findings: list[dict] = field(default_factory=list)       # Red's findings for this run and asset
    triage: dict | None = None                               # blue.triage of the main detection
    patch: dict | None = None                                # blue.virtual_patches for one of the findings


@dataclass
class Containment:
    action: str = "none"
    action_id: str | None = None
    residual: str = "open"
    contained_at: datetime | None = None
    recovered_at: datetime | None = None


def main_detection(detections: list[dict]) -> dict:
    """The most severe one; then the most certain one (a chain is more certain than its steps)."""
    return max(detections, key=lambda d: (SEVERITIES.index(d["severity"]), d["confidence"]))


def containment_of(steps: list[dict], patch: dict | None) -> Containment:
    actions: dict[str, list[dict]] = {}
    for step in steps:
        actions.setdefault(step["action_id"], []).append(step)
    held = [(next(s for s in rows if s["status"] == "contained"), rows) for rows in actions.values()
            if any(s["status"] == "contained" for s in rows)]
    patched = bool(patch and patch["poc_blocked"])            # it was validated and kept
    removed_at = patch.get("removed_at") if patched else None
    if held:
        first = min((s for s, _ in held), key=lambda s: s["logged_at"])
        undone = [next((s["logged_at"] for s in rows if s["status"] == "rolled_back"), None) for _, rows in held]
        result = Containment(first["kind"], first["action_id"], "contained", first["logged_at"])
        if patched:                                           # the block may expire while the patch still holds
            undone.append(removed_at)
        if all(undone):
            result.residual, result.recovered_at = "monitoring", max(undone)
        return result
    if patched:
        return Containment("virtual_patch", None, "monitoring" if removed_at else "contained", patch["finished_at"],
                           removed_at)
    failed = next((s for s in steps if s["status"] == "failed_containment"), None)
    return Containment(failed["kind"], failed["action_id"], "failed_containment") if failed else Containment()


def validation_of(patch: dict) -> dict | None:
    """What GRC may use as proof. None when the replay was blocked but the patch is not in place (rolled back at once,
    or removed later): "blocked" would prove a control that is gone, and "not blocked" is not what the replay saw."""
    if patch["validation"]["poc_blocked"] and (not patch["poc_blocked"] or patch.get("removed_at")):
        return None
    return patch["validation"]


def main_decision(decisions: list[dict], action_id: str | None) -> dict | None:
    """The contract has room for one decision: the one that contained it, else one that waits, else the newest."""
    acted = [d for d in decisions if action_id and d["action_id"] == action_id]
    waiting = [d for d in decisions if d["status"] == "pending"]
    newest = sorted(decisions, key=lambda d: d["created_at"], reverse=True)
    return next(iter([*acted, *waiting, *newest]), None)


def gate_and_approval(decision: dict) -> tuple[dict, dict]:
    kind = {"auto": "auto", "denied": "deny"}.get(decision["status"], "approval")
    gate = {"decision": kind, "reason": decision["reason"], "stale_context": decision["stale_context"]}
    if decision["asset_tier"] is not None:
        gate["asset_tier"] = decision["asset_tier"]
    if kind != "approval":
        return gate, {"required": False}
    approval = {"required": True, "decision": decision["status"], "decision_id": decision["decision_id"],
                "proposed_action": decision["proposed_action"]}
    if decision["decided_by"]:
        approval |= {"approved_by": decision["decided_by"], "approved_at": utc(decision["decided_at"]),
                     "comment": decision["comment"]}
    return gate, approval


def seconds(start: datetime, end: datetime | None) -> float | None:
    """None when it did not happen, or when the end is before the start: a virtual patch made before the alert has no
    response time, and 0 would be a false result. Up to CLOCK_SKEW early is two lab clocks that differ: that is 0."""
    if end is None or start - end > CLOCK_SKEW:
        return None
    return round(max(0.0, (end - start).total_seconds()), 3)


def build(facts: Facts) -> dict:
    main = main_detection(facts.detections)
    held = containment_of(facts.steps, facts.patch)
    decision = main_decision(facts.decisions, held.action_id)
    detected_at = min(d["detected_at"] for d in facts.detections)
    first_attack = facts.run_started_at or min(d["first_event_at"] for d in facts.detections)
    others = [d for d in facts.detections if d is not main]
    evidence = list(dict.fromkeys(i for d in [main, *others] for i in d["evidence_event_ids"]))[:MAX_EVIDENCE]
    why = main["explanation"]
    indicators = [*why.get("indicators", []), *(d["explanation"]["summary"] for d in others)]
    techniques = dict.fromkeys(d["mitre_technique_id"] for d in others)

    human = decision is not None and decision["status"] in ("approved", "rejected")
    status = "triaged" if human or facts.triage else "open"
    if held.contained_at:
        status = "recovered" if held.recovered_at else "contained"
    incident = {
        "incident_id": facts.incident_id, "exercise_run_id": facts.run_id,
        "target_asset": main["asset_id"] or UNKNOWN_ASSET, "mitre_technique_id": main["mitre_technique_id"],
        "mttd_sec": seconds(first_attack, detected_at), "mttc_sec": seconds(detected_at, held.contained_at),
        "mttr_sec": seconds(detected_at, held.recovered_at), "containment_action": held.action,
        "residual_status": held.residual, "status": status,
        "severity": max((d["severity"] for d in facts.detections), key=SEVERITIES.index),
        "first_attack_event_at": utc(first_attack), "detected_at": utc(detected_at),
        "related_finding_ids": sorted(f["finding_id"] for f in facts.findings),
        "related_technique_ids": [t for t in techniques if t != main["mitre_technique_id"]],
        "explanation": build_explanation(why["summary"], evidence, rule_id=main["rule_id"],
                                         features=why.get("features"), indicators=list(dict.fromkeys(indicators))),
    }
    for name, moment in (("contained_at", held.contained_at), ("recovered_at", held.recovered_at)):
        if moment:
            incident[name] = utc(moment)
    if decision:
        incident["gate"], incident["approval"] = gate_and_approval(decision)
    elif held.action == "virtual_patch":          # O-07: a person approves it on the command line, not in the gate
        incident["approval"] = {"required": True, "decision": "approved", "approved_by": facts.patch["approved_by"],
                                "approved_at": utc(facts.patch["finished_at"]), "proposed_action": "virtual_patch"}
    if facts.triage:
        incident["narrative"] = {"text": "\n".join(line["text"] for line in facts.triage["lines"]),
                                 "provenance": facts.triage["provenance"]}
    if facts.patch and (validation := validation_of(facts.patch)):
        incident["virtual_patch_validation"] = validation
    return incident
