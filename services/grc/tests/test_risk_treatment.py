"""Tests for the treatment rules and CISO sign-off (A-08, SRS M11-01, M11-03)."""
from __future__ import annotations

import pytest
from grc.risk.treatment import (
    PENDING,
    MemoryAuditor,
    NotAllowed,
    Treatment,
    TreatmentError,
    WrongState,
    propose,
    sign,
)

RISK = Treatment("RSK-SHOP-WEB-001", "assessed")
PLAN = "Parameterise the product search query and add a WAF rule."
WHY = "Low exposure: no customer data reachable, cost of the fix far above the expected loss this year."


def proposed(treatment: str = "mitigate", audit: MemoryAuditor | None = None) -> Treatment:
    return propose(RISK, treatment, PLAN, "a.admin", "admin", audit or MemoryAuditor())


class BrokenAuditor:
    def record(self, **_: object) -> None:
        raise ConnectionError("audit database down")


@pytest.mark.unit
@pytest.mark.parametrize("treatment", ["mitigate", "transfer", "avoid", "accept"])
def test_every_treatment_waits_for_the_ciso(treatment):
    t = proposed(treatment)
    assert (t.state, t.treatment, t.approval, t.proposed_by) == ("treatment_proposed", treatment, PENDING, "a.admin")


@pytest.mark.unit
def test_ciso_approval_moves_to_treatment_approved_and_is_audited():
    audit = MemoryAuditor()
    t = sign(proposed(audit=audit), True, "Fix is cheap and closes the main path.", "c.owner", "ciso", audit)
    assert (t.state, t.approval, t.signed_by) == ("treatment_approved", "APPROVED", "c.owner")
    assert t.signed_at.endswith("Z")
    assert [(e["action"], e["actor"], e["target"]) for e in audit.entries] == [
        ("risk.treatment_propose", "a.admin", "RSK-SHOP-WEB-001"),
        ("risk.treatment_approved", "c.owner", "RSK-SHOP-WEB-001")]


@pytest.mark.unit
def test_rejection_goes_back_to_assessed_and_a_new_proposal_is_allowed():
    t = sign(proposed(), False, "Plan does not cover the mobile API.", "c.owner", "ciso", MemoryAuditor())
    assert (t.state, t.approval) == ("assessed", "REJECTED")
    assert propose(t, "avoid", PLAN, "a.admin", "admin", MemoryAuditor()).approval == PENDING


@pytest.mark.unit
@pytest.mark.parametrize("role", ["admin", "soc_analyst", "red_operator"])
def test_only_the_ciso_may_sign(role):
    with pytest.raises(NotAllowed, match="only the CISO"):
        sign(proposed("accept"), True, WHY, "someone", role, MemoryAuditor())


@pytest.mark.unit
def test_ciso_cannot_sign_their_own_proposal():
    own = propose(RISK, "accept", PLAN, "c.owner", "ciso", MemoryAuditor())
    with pytest.raises(NotAllowed, match="separation of duties"):
        sign(own, True, WHY, "c.owner", "ciso", MemoryAuditor())


@pytest.mark.unit
def test_accept_needs_a_longer_rationale_than_other_treatments():
    short = "Cost too high."  # 14 chars: enough for mitigate, not for accept
    assert sign(proposed("mitigate"), True, short, "c.owner", "ciso", MemoryAuditor()).approval == "APPROVED"
    with pytest.raises(TreatmentError, match="at least 30"):
        sign(proposed("accept"), True, short, "c.owner", "ciso", MemoryAuditor())
    assert sign(proposed("accept"), True, WHY, "c.owner", "ciso", MemoryAuditor()).approval == "APPROVED"


@pytest.mark.unit
def test_nothing_to_sign_and_double_proposal_are_wrong_state():
    with pytest.raises(WrongState, match="no treatment waiting"):
        sign(RISK, True, WHY, "c.owner", "ciso", MemoryAuditor())
    with pytest.raises(WrongState, match="treatment_proposed"):
        propose(proposed(), "avoid", PLAN, "a.admin", "admin", MemoryAuditor())
    approved = sign(proposed(), True, WHY, "c.owner", "ciso", MemoryAuditor())
    with pytest.raises(WrongState):
        sign(approved, False, WHY, "c.owner", "ciso", MemoryAuditor())  # a decision is final


@pytest.mark.unit
@pytest.mark.parametrize("treatment,plan,problem", [("ignore", PLAN, "must be one of"), ("mitigate", "fix", "plan")])
def test_bad_proposal_is_refused(treatment, plan, problem):
    with pytest.raises(TreatmentError, match=problem):
        propose(RISK, treatment, plan, "a.admin", "admin", MemoryAuditor())


@pytest.mark.unit
def test_audit_failure_means_no_change():
    with pytest.raises(ConnectionError):
        propose(RISK, "mitigate", PLAN, "a.admin", "admin", BrokenAuditor())
    pending = proposed()
    with pytest.raises(ConnectionError):
        sign(pending, True, WHY, "c.owner", "ciso", BrokenAuditor())
    assert pending.approval == PENDING  # records are frozen: the caller keeps the old one
