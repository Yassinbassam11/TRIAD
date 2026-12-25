"""After-action review from a Blue incident (A-08, SRS M12-04). Deterministic: fixed rules, no LLM.

Input: one incident payload (contracts/schemas/incident.schema.json), the asset register, the response targets
(data/horusmart/response_targets.yaml) and the SLAs (data/horusmart/slas/). Output: an AAR with
  - the timeline from Blue's timestamps;
  - checks: MTTD and MTTC against the GRC target for the asset's tier, MTTR against the asset's RTO and against the
    restore time of every SLA that covers the asset (A-07 check_mttr). Verdict met | missed | not_yet;
  - policy-update suggestions, each from a fixed rule with its reason;
  - status "draft": an AAR is an artifact a human approves (CONVENTIONS.md section 5).
Two cases change this (review by Hamza on #87):
  - false positive (status or residual_status): there was no real attack, so detection and recovery times mean
    nothing. No checks; one suggestion: tune the rule that fired.
  - not finished yet (residual_status "open" and status not recovered / closed): Blue may simply not have acted,
    so there is nothing to review yet. build_aar raises AarNotReady (the API answers 409).
Third case (Omar on #181): Blue's gate gives every IP block a 30-minute timer, also a block that a person approved. When
the block ends, Blue reports that as mttr_sec, but it is not a recovery. So for containment_action "block_ip" it is not
used: MTTR is "not measured" and a note says why. The gate decision does not matter.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from grc.assets import default_register_path
from grc.bia.sla_audit import check_mttr
from grc.intake import utc_now

TIMELINE = (("first_attack_event_at", "first attack event"), ("detected_at", "detected"),
            ("contained_at", "containment verified"), ("recovered_at", "recovered"))
SLA_VERDICT = {"met": "met", "breached": "missed", "not_recovered": "not_yet"}  # A-07 names -> AAR names


class AarError(ValueError):
    """The incident or the targets cannot be used (unknown asset, bad targets file)."""


class AarNotReady(Exception):
    """The incident is still open: no AAR until Blue reports an outcome."""


FINISHED = ("recovered", "closed")
TIMER_ACTION = "block_ip"   # containment_action for which Blue's mttr_sec is when the block ended, not a recovery time


@dataclass(frozen=True)
class Check:
    metric: str                 # MTTD | MTTC | MTTR
    basis: str                  # grc_target | rto | sla  (what the rules below look at)
    against: str                # label for people, e.g. "GRC target, Tier 2", "SLA-HOSTING restore time"
    value_minutes: float | None
    target_minutes: float
    verdict: str                # met | missed | not_yet


@dataclass(frozen=True)
class Suggestion:
    text: str
    reason: str


@dataclass
class Aar:
    incident_id: str
    asset_id: str
    tier: int
    technique: str
    timeline: list[tuple[str, str]]
    checks: list[Check]
    suggestions: list[Suggestion]
    status: str = "draft"
    provenance: str = "deterministic"
    created_at: str = field(default_factory=utc_now)
    notes: list[str] = field(default_factory=list)   # facts a reader needs to read the checks correctly


def data_dir() -> Path:
    return default_register_path().parent


def load_targets(path: Path | None = None) -> dict[int, dict]:
    """Tier -> {mttd_minutes, mttc_minutes}. Every tier 1-4 must be there, with detection before containment."""
    tiers = yaml.safe_load((path or data_dir() / "response_targets.yaml").read_text(encoding="utf-8"))["tiers"]
    problems = []
    for tier in (1, 2, 3, 4):
        t = tiers.get(tier)
        if not t or not all(isinstance(t.get(k), int) and t[k] > 0 for k in ("mttd_minutes", "mttc_minutes")):
            problems.append(f"tier {tier}: needs whole positive mttd_minutes and mttc_minutes")
        elif t["mttd_minutes"] > t["mttc_minutes"]:
            problems.append(f"tier {tier}: mttd_minutes must not be larger than mttc_minutes")
    if problems:
        raise AarError("; ".join(problems))
    return tiers


def load_slas(folder: Path | None = None) -> list[dict]:
    files = sorted((folder or data_dir() / "slas").glob("*.yaml"))
    return [yaml.safe_load(f.read_text(encoding="utf-8")) for f in files]


def verdict(value_minutes: float | None, target: float) -> str:
    if value_minutes is None:
        return "not_yet"
    return "met" if value_minutes <= target else "missed"


def minutes(seconds: float | None) -> float | None:
    return None if seconds is None else round(seconds / 60, 1)


def build_aar(incident: dict, register: dict, targets: dict[int, dict], slas: list[dict]) -> Aar:
    asset_id = incident["target_asset"]
    asset = next((a for a in register["assets"] if a["asset_id"] == asset_id), None)
    if asset is None:
        raise AarError(f"{incident['incident_id']}: target_asset {asset_id} is not in the asset register")
    tier, technique = asset["criticality_tier"], incident["mitre_technique_id"]
    timeline = [(label, incident[key]) for key, label in TIMELINE if incident.get(key)]
    if "false_positive" in (incident.get("status"), incident["residual_status"]):
        rule = (incident.get("explanation") or {}).get("rule_id")
        return Aar(incident["incident_id"], asset_id, tier, technique, timeline, [],
                   [Suggestion(f"Tune the detection rule that fired{f' ({rule})' if rule else ''}",
                               "Blue marked it a false positive: no real attack, so no response times to judge")])
    if incident["residual_status"] == "open" and incident.get("status") not in FINISHED:
        raise AarNotReady(f"{incident['incident_id']} is still open (status {incident.get('status')}): "
                          "the AAR is made once Blue reports an outcome")
    goal = targets[tier]
    mttr_sec, notes = incident["mttr_sec"], []
    if incident["containment_action"] == TIMER_ACTION:
        if mttr_sec is not None:
            notes.append("MTTR is not measured: the attack was contained with an IP block, and Blue's mttr_sec "
                         f"({minutes(mttr_sec)} min) says when the block ended, not when the service recovered.")
        mttr_sec = None
    mttd, mttc, mttr = minutes(incident["mttd_sec"]), minutes(incident["mttc_sec"]), minutes(mttr_sec)

    label = f"GRC target, Tier {tier}"
    checks = [Check("MTTD", "grc_target", label, mttd, goal["mttd_minutes"], verdict(mttd, goal["mttd_minutes"])),
              Check("MTTC", "grc_target", label, mttc, goal["mttc_minutes"], verdict(mttc, goal["mttc_minutes"])),
              Check("MTTR", "rto", "RTO", mttr, asset["rto_minutes"], verdict(mttr, asset["rto_minutes"]))]
    for sla in slas:
        if asset_id in sla.get("covers_assets", []) and sla.get("restore_minutes") is not None:
            result = check_mttr(sla, mttr_sec)
            checks.append(Check("MTTR", "sla", f"{sla['sla_id']} restore time", mttr, sla["restore_minutes"],
                                SLA_VERDICT[result.status]))

    return Aar(incident["incident_id"], asset_id, tier, technique, timeline, checks,
               suggest(incident, checks, technique, asset_id), notes=notes)


def suggest(incident: dict, checks: list[Check], technique: str, asset_id: str) -> list[Suggestion]:
    """Fixed rules: each suggestion says which fact triggered it. Same text twice is kept once."""
    missed = {(c.metric, c.basis) for c in checks if c.verdict == "missed"}
    action, residual = incident["containment_action"], incident["residual_status"]
    out: list[Suggestion] = []
    if ("MTTD", "grc_target") in missed:
        out.append(Suggestion(f"Review detection coverage for {technique} on {asset_id}",
                              "MTTD was above the GRC target for this tier"))
    if ("MTTC", "grc_target") in missed:
        out.append(Suggestion(f"Review the containment playbook ({action}) and its approval path",
                              "MTTC was above the GRC target for this tier"))
    if residual == "failed_containment":
        out.append(Suggestion(f"Fix or replace the containment playbook ({action}) for {technique}",
                              "containment was tried and failed"))
    if action == "none" and residual in ("open", "failed_containment"):
        out.append(Suggestion(f"Add a containment playbook for {technique}", "no containment action was taken"))
    if ("MTTR", "rto") in missed:
        out.append(Suggestion(f"Review the recovery plan for {asset_id}", "MTTR was above the asset's RTO"))
    for c in checks:
        if c.basis == "sla" and c.verdict == "missed":
            sla_id = c.against.removesuffix(" restore time")
            out.append(Suggestion(f"Raise the {sla_id} breach with the provider and claim the service credit",
                                  f"MTTR was above the {sla_id} restore time"))
    return list({s.text: s for s in out}.values())
