"""Conflict screen for the CISO console (A-04, SRS OQ-04). GRC-internal: console key plus user and role (D-029).

    GET  /internal/v1/conflicts                       candidate pairs, both citations, and the reviewer decisions
    POST /internal/v1/conflicts/{pair_id}/decision    {decision: conflict|no_conflict|unsure, reason}

Only the CISO workspace (ciso, admin) may decide. A decision needs both quotes to exist and a written reason.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from grc.api.treatments import Console
from grc.intake import utc_now
from grc.mapping.conflicts import DECISIONS, MAX_REASON, MIN_REASON, Decision, MemoryConflictStore, build_screen

log = logging.getLogger("grc.api.conflicts")
MAY_DECIDE = {"ciso", "admin"}


class DecisionBody(BaseModel):
    decision: str
    reason: str = Field(max_length=MAX_REASON)


def conflicts_router(regulations, candidates: list[dict], store: MemoryConflictStore) -> APIRouter:
    router = APIRouter(prefix="/internal/v1/conflicts", tags=["conflicts"])

    @router.get("")
    def screen(_: Console) -> dict:
        return build_screen(candidates, regulations, store)

    @router.post("/{pair_id}/decision", status_code=201)
    def decide(pair_id: str, body: DecisionBody, who: Console) -> dict:
        if who.role not in MAY_DECIDE:
            raise HTTPException(403, f"role {who.role} may read the conflict screen but not decide")
        if pair_id not in {p["id"] for p in candidates}:
            raise HTTPException(404, f"no candidate {pair_id}")
        if body.decision not in DECISIONS:
            raise HTTPException(422, f"decision must be one of {', '.join(DECISIONS)}")
        reason = body.reason.strip()
        if len(reason) < MIN_REASON:
            raise HTTPException(422, f"write a reason of at least {MIN_REASON} characters")
        item = next(i for i in build_screen(candidates, regulations, store)["pairs"] if i["pair_id"] == pair_id)
        if not item["ready"]:
            missing = [f"{s['regulation']} ({s['status']})" for s in item["sides"] if s["status"] != "ok"]
            raise HTTPException(409, "both quotes are needed before a decision: " + ", ".join(missing))
        uploads = {s["regulation"]: s["uploaded_at"] for s in item["sides"]}
        decision = Decision(pair_id, body.decision, reason, who.user, who.role, utc_now(), uploads)
        store.add(decision)
        log.info("conflict %s: %s by %s (%s)", pair_id, body.decision, who.user, who.role)
        return {"pair_id": pair_id, "decision": body.decision, "decided_by": who.user,
                "decided_at": decision.decided_at}

    return router
