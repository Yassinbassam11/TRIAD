"""Risk treatment and CISO sign-off (A-08, SRS M11-01, M11-03). Deterministic: no LLM decides here.

Life cycle (docs/integration/CONVENTIONS.md section 5):
    assessed -> treatment_proposed -> treatment_approved          (in_treatment, monitored come later)
                       |  CISO rejects
                       +-> assessed (a new treatment can be proposed)

While a treatment is proposed, its approval is PENDING_CISO_APPROVAL (SRS M11-03). Rules:
  - every treatment (Mitigate, Transfer, Avoid, Accept) needs a CISO sign-off with a written rationale;
  - Accept needs a longer rationale (MIN_ACCEPT_RATIONALE), because accepting means doing nothing about the risk;
  - only the role "ciso" may sign, and not a treatment they proposed themselves (separation of duties);
  - every proposal and decision is written to the audit log FIRST; if that fails, nothing changes.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Protocol

from grc.intake import utc_now

TREATMENTS = ("mitigate", "transfer", "avoid", "accept")
PENDING = "PENDING_CISO_APPROVAL"
MIN_RATIONALE = 10
MIN_ACCEPT_RATIONALE = 30
MAX_TEXT = 2000                  # plan and rationale: a few paragraphs, not a document (they go into the audit log)
SIGNER_ROLE = "ciso"


class TreatmentError(ValueError):
    """The request breaks a rule (422)."""


class NotAllowed(PermissionError):
    """The user may not do this (403)."""


class WrongState(RuntimeError):
    """The risk is not in the state this step needs (409)."""


class Auditor(Protocol):
    def record(self, **fields: object) -> object: ...  # triad_common.audit_log.AuditLog.record


class MemoryAuditor:
    """For GRC_STORE=memory and tests: keeps the entries in a list. Not hash-chained and lost on restart; with a
    database, GRC writes to triad_common.audit_log.AuditLog (common.audit_log, hash chain, append-only) instead."""

    def __init__(self) -> None:
        self.entries: list[dict] = []

    def record(self, **fields: object) -> dict:
        self.entries.append(fields)
        return {"id": len(self.entries)}


@dataclass(frozen=True)
class Treatment:
    risk_id: str
    state: str                       # assessed | treatment_proposed | treatment_approved
    treatment: str | None = None     # mitigate | transfer | avoid | accept
    plan: str | None = None          # what will be done (or, for accept, why nothing will be done)
    approval: str | None = None      # PENDING_CISO_APPROVAL | APPROVED | REJECTED
    proposed_by: str | None = None
    proposed_at: str | None = None
    signed_by: str | None = None
    signed_at: str | None = None
    rationale: str | None = None


def propose(current: Treatment, treatment: str, plan: str, user: str, role: str, audit: Auditor) -> Treatment:
    if current.state != "assessed":
        raise WrongState(f"{current.risk_id} is {current.state}; a treatment can be proposed only when assessed")
    if treatment not in TREATMENTS:
        raise TreatmentError(f"treatment must be one of {list(TREATMENTS)}, got {treatment!r}")
    if len(plan.strip()) < MIN_RATIONALE:
        raise TreatmentError(f"plan must say what will be done (at least {MIN_RATIONALE} characters)")
    if len(plan) > MAX_TEXT:
        raise TreatmentError(f"plan is too long (at most {MAX_TEXT} characters)")
    audit.record(actor=user, role=role, action="risk.treatment_propose", target=current.risk_id,
                 reason=plan.strip(), details={"treatment": treatment}, source="grc/treatment")
    return Treatment(current.risk_id, "treatment_proposed", treatment, plan.strip(), PENDING, user, utc_now())


def sign(current: Treatment, approve: bool, rationale: str, user: str, role: str, audit: Auditor) -> Treatment:
    if role != SIGNER_ROLE:
        raise NotAllowed(f"only the CISO may sign a risk treatment (your role: {role})")
    if current.approval != PENDING:
        raise WrongState(f"{current.risk_id} has no treatment waiting for sign-off")
    if user == current.proposed_by:
        raise NotAllowed("you proposed this treatment, so someone else must sign it (separation of duties)")
    needed = MIN_ACCEPT_RATIONALE if approve and current.treatment == "accept" else MIN_RATIONALE
    if len(rationale.strip()) < needed:
        raise TreatmentError(f"a signed rationale of at least {needed} characters is required")
    if len(rationale) > MAX_TEXT:
        raise TreatmentError(f"rationale is too long (at most {MAX_TEXT} characters)")
    decision = "APPROVED" if approve else "REJECTED"
    audit.record(actor=user, role=role, action=f"risk.treatment_{decision.lower()}", target=current.risk_id,
                 reason=rationale.strip(), details={"treatment": current.treatment}, source="grc/treatment")
    return replace(current, state="treatment_approved" if approve else "assessed", approval=decision,
                   signed_by=user, signed_at=utc_now(), rationale=rationale.strip())
