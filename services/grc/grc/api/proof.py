"""Control test requests, CISO approval and proof status (A-12 step 3). GRC-internal: called by the GRC console page,
so they use /internal/v1/ and are not in CONTRACTS.md (D-029). The rules are in grc/proof_approval.py and grc/proof.py.

    GET  /internal/v1/proof                                   what can be tested, and every request with its proof
    POST /internal/v1/proof/requests                          {control_id, asset_id}       -> 201 proposed
    POST /internal/v1/proof/requests/{request_id}/decision    {decision, rationale}        -> 200 (CISO only, else 403)

Who is calling: the same console key and X-TRIAD-User / X-TRIAD-Role headers as the treatment endpoints.
The proof status is worked out on every read from the stored Red and Blue events (D-028), and only for an approved
request: before the CISO approves, nobody was allowed to test, so a matching finding proves nothing about this request.
"""
from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from grc.api.treatments import Console
from grc.mapping.controls import Control
from grc.proof import ProofError, TestPlan, build_request, proof_status
from grc.proof_approval import MemoryProofStore, Tracked, UnknownRequest, decide, propose
from grc.risk.treatment import Auditor, NotAllowed, WrongState


class ProposeBody(BaseModel):
    control_id: str
    asset_id: str


class DecideBody(BaseModel):
    decision: str  # "approve" or "reject"
    rationale: str


def proof_router(proofs: MemoryProofStore, events, controls: list[Control], plans: dict[str, TestPlan],
                 audit: Auditor) -> APIRouter:
    """`events` is the event store (store.events() gives the stored Red and Blue envelopes)."""
    router = APIRouter(prefix="/internal/v1/proof", tags=["proof"])
    by_id = {c.control_id: c for c in controls}

    def run(call):
        """Run a rule step and turn the rule errors into HTTP answers."""
        try:
            return call()
        except UnknownRequest as error:
            raise HTTPException(404, f"no test request {error.args[0]}") from error
        except ProofError as error:
            raise HTTPException(422, str(error)) from error
        except NotAllowed as error:
            raise HTTPException(403, str(error)) from error
        except WrongState as error:
            raise HTTPException(409, str(error)) from error

    def row(tracked: Tracked, envelopes: list[dict]) -> dict:
        approved = tracked.request.status == "approved"
        return {**asdict(tracked.request), "proposed_by": tracked.proposed_by, "proposed_at": tracked.proposed_at,
                "decided_by": tracked.decided_by, "decided_at": tracked.decided_at, "rationale": tracked.rationale,
                "proof": asdict(proof_status(tracked.request, envelopes)) if approved else None}

    @router.get("")
    def get_proof(_: Console) -> dict:
        envelopes = events.events()
        requests = [row(t, envelopes) for t in proofs.all()]
        state = {t.request.request_id: t.request.status for t in proofs.all()}
        testable = []
        for control_id, plan in plans.items():
            for asset_id in plan.assets:
                try:
                    request, why_not = build_request(by_id[control_id], plan, asset_id), None
                except ProofError as error:
                    request, why_not = None, str(error)
                request_id = f"PTP-{control_id}-{asset_id}"
                testable.append({"control_id": control_id, "control_name": by_id[control_id].name,
                                 "control_status": by_id[control_id].status, "asset_id": asset_id,
                                 "request_id": request_id, "can_propose": request is not None
                                 and state.get(request_id, "rejected") == "rejected",
                                 "why_not": why_not or (f"already {state[request_id]}" if request_id in state
                                                        and state[request_id] != "rejected" else None)})
        return {"requests": requests, "testable": testable}

    @router.post("/requests", status_code=201)
    def post_request(body: ProposeBody, who: Console) -> dict:
        control, plan = by_id.get(body.control_id), plans.get(body.control_id)
        if control is None or plan is None:
            raise HTTPException(404, f"no test plan for control {body.control_id}")
        request_id = f"PTP-{body.control_id}-{body.asset_id}"
        tracked = run(lambda: proofs.change(
            request_id, lambda t: propose(t, control, plan, body.asset_id, who.user, who.role, audit), create=True))
        return row(tracked, [])

    @router.post("/requests/{request_id}/decision")
    def post_decision(request_id: str, body: DecideBody, who: Console) -> dict:
        if body.decision not in ("approve", "reject"):
            raise HTTPException(422, "decision must be 'approve' or 'reject'")
        tracked = run(lambda: proofs.change(
            request_id, lambda t: decide(t, body.decision == "approve", body.rationale, who.user, who.role, audit)))
        return row(tracked, events.events())

    return router
