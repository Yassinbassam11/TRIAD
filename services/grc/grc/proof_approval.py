"""Policy-to-Proof, step 3: a CISO approves a control test request before Red may run it (A-12, PROPOSAL-A5).

Step 1 (proof.py) builds a proposed request. Step 2 reads Red and Blue events and says whether the control held.
This step is the human gate between them (CONVENTIONS.md section 5: an AI or a rule proposes, a person approves):

    proposed -> approved   the CISO signs, with a written rationale
             -> rejected   the CISO signs; the same test can be proposed again later

Rules, the same as for a risk treatment (A-08):
  - anyone with a console role may propose a test; only the role "ciso" may decide;
  - not on a request you proposed yourself (separation of duties);
  - a rationale of MIN_RATIONALE to MAX_TEXT characters;
  - one open request per control and asset: a proposed or approved one blocks a second;
  - every proposal and decision goes to the audit log FIRST; if that fails, nothing changes.
The proof status (step 2) is shown only for an approved request: before that, nobody was allowed to test.

Limit, stated plainly: the contract has no endpoint for Red to read an approved request (contracts are frozen, D-025),
so approval is a record, not a command. A Red operator runs the test in the lab, and the result comes back as a
normal verified or rejected finding, which step 2 then matches to the request.
"""
from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, replace

from grc.intake import utc_now
from grc.mapping.controls import Control
from grc.proof import ProofError, TestPlan, TestRequest, build_request
from grc.risk.treatment import MAX_TEXT, MIN_RATIONALE, SIGNER_ROLE, Auditor, NotAllowed, WrongState


@dataclass(frozen=True)
class Tracked:
    request: TestRequest              # request.status: proposed | approved | rejected
    proposed_by: str
    proposed_at: str
    decided_by: str | None = None
    decided_at: str | None = None
    rationale: str | None = None


class UnknownRequest(KeyError):
    """No test request with this id (404)."""


Step = Callable[["Tracked | None"], Tracked]


def propose(current: Tracked | None, control: Control, plan: TestPlan, asset_id: str, user: str, role: str,
            audit: Auditor) -> Tracked:
    request = build_request(control, plan, asset_id)      # ProofError when this control and asset cannot be tested
    if current is not None and current.request.status != "rejected":
        raise WrongState(f"{request.request_id} is already {current.request.status}")
    audit.record(actor=user, role=role, action="proof.test_propose", target=request.request_id,
                 reason=request.reason, details={"control_id": control.control_id, "asset_id": asset_id},
                 source="grc/proof")
    return Tracked(request, user, utc_now())


def decide(current: Tracked, approve: bool, rationale: str, user: str, role: str, audit: Auditor) -> Tracked:
    request_id = current.request.request_id
    if role != SIGNER_ROLE:
        raise NotAllowed(f"only the CISO may decide on a control test (your role: {role})")
    if current.request.status != "proposed":
        raise WrongState(f"{request_id} is {current.request.status}, not waiting for a decision")
    if user == current.proposed_by:
        raise NotAllowed("you proposed this test, so someone else must decide on it (separation of duties)")
    if len(rationale.strip()) < MIN_RATIONALE:
        raise ProofError(f"a rationale of at least {MIN_RATIONALE} characters is required")
    if len(rationale) > MAX_TEXT:
        raise ProofError(f"rationale is too long (at most {MAX_TEXT} characters)")
    status = "approved" if approve else "rejected"
    audit.record(actor=user, role=role, action=f"proof.test_{status}", target=request_id, reason=rationale.strip(),
                 details={"control_id": current.request.control_id, "asset_id": current.request.asset_id},
                 source="grc/proof")
    return replace(current, request=replace(current.request, status=status), decided_by=user,
                   decided_at=utc_now(), rationale=rationale.strip())


class MemoryProofStore:
    """Test requests and their decisions, in memory: lost on restart (GRC_DATABASE_URL set: pg_proof_store.py).
    change() holds the lock while the rule step checks and audits, so two
    requests for the same test run one after the other."""

    def __init__(self) -> None:
        self._records: dict[str, Tracked] = {}
        self._lock = threading.Lock()

    def create_tables(self) -> None:
        """Nothing to create in memory; here so both stores have the same methods."""

    def all(self) -> list[Tracked]:
        with self._lock:
            return sorted(self._records.values(), key=lambda t: t.request.request_id)

    def change(self, request_id: str, step: Step, create: bool = False) -> Tracked:
        with self._lock:
            current = self._records.get(request_id)
            if current is None and not create:
                raise UnknownRequest(request_id)
            self._records[request_id] = step(current)    # if step raises, the old record stays
            return self._records[request_id]
