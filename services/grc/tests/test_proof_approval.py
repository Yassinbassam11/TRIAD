"""A-12 step 3: the CISO decides on a control test request before Red may run it."""
from __future__ import annotations

from dataclasses import replace

import pytest
from grc.mapping.controls import load_controls
from grc.proof import ProofError, load_plans
from grc.proof_approval import MemoryProofStore, UnknownRequest, decide, propose
from grc.risk.treatment import MAX_TEXT, MemoryAuditor, NotAllowed, WrongState

pytestmark = pytest.mark.unit
CONTROLS = load_controls()
PLANS = load_plans(CONTROLS)
ACC03 = next(c for c in CONTROLS if c.control_id == "CTL-ACC-03")
PLAN = PLANS["CTL-ACC-03"]
ASSET = "AST-MOBILE-API"
RID = f"PTP-CTL-ACC-03-{ASSET}"
WHY = "Lab window is booked for Thursday and the target is the synthetic API."


@pytest.fixture
def audit() -> MemoryAuditor:
    return MemoryAuditor()


def proposed(audit, user="r.operator", role="red_operator"):
    return propose(None, ACC03, PLAN, ASSET, user, role, audit)


def test_a_proposal_waits_for_a_decision_and_is_audited(audit):
    tracked = proposed(audit)
    assert tracked.request.status == "proposed" and tracked.request.request_id == RID
    assert (tracked.proposed_by, tracked.decided_by, tracked.rationale) == ("r.operator", None, None)
    [entry] = audit.entries
    assert (entry["action"], entry["target"], entry["actor"], entry["role"]) == \
        ("proof.test_propose", RID, "r.operator", "red_operator")


def test_a_test_that_cannot_run_is_refused_and_not_audited(audit):
    with pytest.raises(ProofError, match="no test plan for AST-SHOP-WEB"):
        propose(None, ACC03, PLAN, "AST-SHOP-WEB", "r.operator", "red_operator", audit)
    with pytest.raises(ProofError, match="only planned"):
        propose(None, replace(ACC03, status="planned"), PLAN, ASSET, "r.operator", "red_operator", audit)
    assert audit.entries == []


@pytest.mark.parametrize("approve", [None, True])
def test_one_open_request_per_control_and_asset(audit, approve):
    tracked = proposed(audit)
    if approve:
        tracked = decide(tracked, True, WHY, "c.owner", "ciso", audit)
    before = len(audit.entries)
    with pytest.raises(WrongState, match="already"):
        propose(tracked, ACC03, PLAN, ASSET, "other.user", "admin", audit)
    assert len(audit.entries) == before


def test_a_rejected_test_can_be_proposed_again(audit):
    rejected = decide(proposed(audit), False, WHY, "c.owner", "ciso", audit)
    again = propose(rejected, ACC03, PLAN, ASSET, "r.operator", "red_operator", audit)
    assert again.request.status == "proposed" and again.decided_by is None and again.rationale is None


def test_the_ciso_approves_with_a_rationale_and_it_is_audited(audit):
    tracked = decide(proposed(audit), True, f"  {WHY}  ", "c.owner", "ciso", audit)
    assert tracked.request.status == "approved"
    assert (tracked.decided_by, tracked.rationale) == ("c.owner", WHY)
    assert tracked.decided_at and tracked.proposed_by == "r.operator"
    entry = audit.entries[-1]
    assert (entry["action"], entry["target"], entry["reason"]) == ("proof.test_approved", RID, WHY)


def test_the_ciso_can_reject_it(audit):
    tracked = decide(proposed(audit), False, WHY, "c.owner", "ciso", audit)
    assert tracked.request.status == "rejected" and audit.entries[-1]["action"] == "proof.test_rejected"


@pytest.mark.parametrize("role", ["admin", "red_operator", "soc_analyst"])
def test_only_the_ciso_may_decide(audit, role):
    tracked = proposed(audit)
    with pytest.raises(NotAllowed, match="only the CISO"):
        decide(tracked, True, WHY, "someone.else", role, audit)
    assert len(audit.entries) == 1 and tracked.request.status == "proposed"


def test_the_proposer_cannot_decide_on_their_own_request(audit):
    tracked = proposed(audit, user="c.owner", role="ciso")
    with pytest.raises(NotAllowed, match="separation of duties"):
        decide(tracked, True, WHY, "c.owner", "ciso", audit)
    assert len(audit.entries) == 1


def test_a_decision_needs_a_request_that_is_waiting(audit):
    decided = decide(proposed(audit), True, WHY, "c.owner", "ciso", audit)
    with pytest.raises(WrongState, match="approved, not waiting"):
        decide(decided, False, WHY, "c.other", "ciso", audit)
    assert len(audit.entries) == 2


@pytest.mark.parametrize("rationale, message", [("too short", "at least 10"), ("x" * (MAX_TEXT + 1), "too long"),
                                                 ("          ", "at least 10")])
def test_the_rationale_must_be_between_10_and_2000_characters(audit, rationale, message):
    tracked = proposed(audit)
    with pytest.raises(ProofError, match=message):
        decide(tracked, True, rationale, "c.owner", "ciso", audit)
    assert len(audit.entries) == 1


def test_a_rationale_of_exactly_the_limits_is_accepted(audit):
    assert decide(proposed(audit), True, "x" * 10, "c.owner", "ciso", audit).request.status == "approved"
    assert decide(proposed(MemoryAuditor()), True, "x" * MAX_TEXT, "c.owner", "ciso",
                  MemoryAuditor()).request.status == "approved"


class BrokenAudit:
    def record(self, **fields):
        raise RuntimeError("audit log is down")


def test_when_the_audit_log_fails_nothing_changes():
    store = MemoryProofStore()
    store.change(RID, lambda _: propose(None, ACC03, PLAN, ASSET, "r.operator", "red_operator", MemoryAuditor()),
                 create=True)
    with pytest.raises(RuntimeError, match="audit log is down"):
        store.change(RID, lambda t: decide(t, True, WHY, "c.owner", "ciso", BrokenAudit()))
    assert [t.request.status for t in store.all()] == ["proposed"]
    empty = MemoryProofStore()
    with pytest.raises(RuntimeError):
        empty.change(RID, lambda _: propose(None, ACC03, PLAN, ASSET, "r", "ciso", BrokenAudit()), create=True)
    assert empty.all() == []                                  # a failed first proposal leaves nothing behind


def test_the_store_does_not_invent_a_request_for_a_decision(audit):
    store = MemoryProofStore()
    with pytest.raises(UnknownRequest):
        store.change(RID, lambda t: decide(t, True, WHY, "c.owner", "ciso", audit))
    assert store.all() == [] and audit.entries == []
