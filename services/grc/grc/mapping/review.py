"""Human review of mapping links (A-04, SRS M09-02). Deterministic: a person decides, code only checks the rules.

A link starts as `proposed` (the model proposed it and the checks accepted it). The CISO then moves it to
`human_approved` or `rejected` (CONVENTIONS.md section 5). Rules:
- only the CISO may decide, one link at a time: there is no "approve all";
- a rejection needs a written reason, because it changes the result (gaps.py no longer counts the link);
- a decision may be changed later; every decision stays in the history and in the audit log;
- the audit entry is written first: if that fails, nothing changes.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

from grc.intake import utc_now
from grc.mapping.links import PROPOSED, MappingSet
from grc.risk.treatment import Auditor

REVIEWER_ROLE = "ciso"
APPROVED, REJECTED = "human_approved", "rejected"
DECISIONS = {"approve": APPROVED, "reject": REJECTED}
MIN_REASON, MAX_REASON = 10, 2000


class ReviewError(ValueError):
    """The decision or its reason breaks a rule."""


class NotTheReviewer(PermissionError):
    """Only the CISO may decide."""


class UnknownLink(KeyError):
    """The run has no such link."""


@dataclass(frozen=True)
class LinkDecision:
    obligation_id: str
    control_id: str
    status: str          # human_approved | rejected
    reason: str          # may be empty for an approval
    decided_by: str
    decided_at: str


def decide_link(code: str, mapping: MappingSet, obligation_id: str, control_id: str, decision: str, reason: str,
                user: str, role: str, audit: Auditor) -> tuple[MappingSet, LinkDecision]:
    """Check the rules, write the audit entry, and return the mapping with this one link's new status."""
    if role != REVIEWER_ROLE:
        raise NotTheReviewer(f"only the CISO may decide on a mapping link (your role: {role})")
    if decision not in DECISIONS:
        raise ReviewError(f"decision must be one of {', '.join(DECISIONS)}")
    reason = reason.strip()
    if decision == "reject" and len(reason) < MIN_REASON:
        raise ReviewError(f"a rejection needs a reason of at least {MIN_REASON} characters")
    if len(reason) > MAX_REASON:
        raise ReviewError(f"the reason is too long (at most {MAX_REASON} characters)")
    pair = (obligation_id, control_id)
    link = next((k for k in mapping.links if (k.obligation_id, k.control_id) == pair), None)
    if link is None:
        raise UnknownLink(f"no link {obligation_id} -> {control_id} in this run")
    status = DECISIONS[decision]
    audit.record(actor=user, role=role, action=f"mapping.link_{status}", target=f"{obligation_id} -> {control_id}",
                 reason=reason or "approved without a comment",
                 details={"regulation": code, "relation": link.relation, "before": link.status}, source="grc/mapping")
    links = [replace(k, status=status) if k is link else k for k in mapping.links]
    return replace(mapping, links=links), LinkDecision(obligation_id, control_id, status, reason, user, utc_now())


def review_counts(mapping: MappingSet, not_applicable: set[str]) -> dict[str, int]:
    """How far the review is. Links of an obligation that is not HorusMart's are not counted as waiting."""
    return {"approved": sum(k.status == APPROVED for k in mapping.links),
            "rejected": sum(k.status == REJECTED for k in mapping.links),
            "waiting": sum(k.status == PROPOSED and k.obligation_id not in not_applicable for k in mapping.links)}
