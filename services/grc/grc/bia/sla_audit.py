"""SLA auditor (A-07, SRS M12-02).

1. audit_sla: flag clauses with vague words that cannot be measured, and an SLA with no restore time.
2. check_mttr: compare Blue's measured MTTR (incident.mttr_sec) with the SLA restore time.

Deterministic on purpose: a fixed phrase list, no LLM. A human reads the findings and decides.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

VAGUE_TERM = "VAGUE_TERM"
NO_RESTORE_TARGET = "NO_RESTORE_TARGET"

# Words that promise nothing measurable. Our own list; extend it when a new sample SLA shows one.
VAGUE_PHRASES = [
    "as soon as possible",
    "best effort",
    "commercially reasonable",
    "industry standard",
    "promptly",
    "reasonable efforts",
    "timely",
    "where possible",
]


@dataclass(frozen=True)
class SlaFinding:
    sla_id: str
    clause_id: str
    kind: str
    message: str


@dataclass(frozen=True)
class MttrCheck:
    sla_id: str
    status: str  # met | breached | not_recovered | no_target
    message: str


def audit_sla(sla: dict) -> list[SlaFinding]:
    """Return the problems found in one SLA (empty list = nothing vague found)."""
    sla_id = sla["sla_id"]
    findings = []
    for clause in sla.get("clauses", []):
        text = clause["text"].lower()
        for phrase in VAGUE_PHRASES:
            if re.search(rf"\b{re.escape(phrase)}\b", text):
                findings.append(SlaFinding(sla_id, clause["id"], VAGUE_TERM, f"'{phrase}' is not measurable"))
    if sla.get("restore_minutes") is None:
        findings.append(SlaFinding(sla_id, "-", NO_RESTORE_TARGET, "no restore time in minutes: cannot be enforced"))
    return findings


def check_mttr(sla: dict, mttr_sec: float | None) -> MttrCheck:
    """Compare one incident's MTTR (seconds, from Blue) with the SLA restore time (minutes)."""
    sla_id = sla["sla_id"]
    target = sla.get("restore_minutes")
    if target is None:
        return MttrCheck(sla_id, "no_target", "SLA gives no restore time, so MTTR cannot be checked")
    if mttr_sec is None:
        return MttrCheck(sla_id, "not_recovered", "incident is not recovered yet (mttr_sec is null)")
    mttr_min = mttr_sec / 60
    if mttr_min <= target:
        return MttrCheck(sla_id, "met", f"MTTR {mttr_min:.1f} min <= SLA {target} min")
    return MttrCheck(sla_id, "breached", f"MTTR {mttr_min:.1f} min > SLA {target} min")
