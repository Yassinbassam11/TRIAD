"""Risk treatment and CISO sign-off endpoints (A-08, SRS M11-01, M11-03). GRC-internal: called by the GRC console
page, so they use /internal/v1/ and are not in CONTRACTS.md. The rules are in grc/risk/treatment.py.

    GET  /internal/v1/risks/treatments                      every risk with its treatment state
    POST /internal/v1/risks/{risk_id}/treatment             {treatment, plan}         -> 201 PENDING_CISO_APPROVAL
    POST /internal/v1/risks/{risk_id}/treatment/signoff     {decision, rationale}     -> 200 (CISO only, else 403)

Who is calling: the console sends GRC_API_KEY plus X-TRIAD-User and X-TRIAD-Role (the synthetic user picked in the
console, H-11). The lab has no real login, so GRC trusts these two headers only from the holder of GRC_API_KEY.
Limit, stated plainly: whoever holds that key could claim any role.
"""
from __future__ import annotations

import hmac
import os
import re
import threading
from dataclasses import asdict, dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel

from grc.risk.treatment import Auditor, NotAllowed, Treatment, TreatmentError, WrongState, propose, sign

ROLES = {"red_operator", "soc_analyst", "ciso", "admin"}  # console/roles.py (H-11)
USER = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


@dataclass(frozen=True)
class ConsoleUser:
    user: str
    role: str


def console_identity(x_triad_key: str | None = Header(default=None), x_triad_user: str | None = Header(default=None),
                     x_triad_role: str | None = Header(default=None)) -> ConsoleUser:
    grc_key = os.environ.get("GRC_API_KEY")
    if not grc_key:
        raise HTTPException(500, "GRC_API_KEY is not set: console endpoints are disabled")
    sent = (x_triad_key or "").encode()
    if not hmac.compare_digest(sent, grc_key.encode()):
        services = [os.environ.get(name) for name in ("RED_API_KEY", "BLUE_API_KEY")]
        if any(key and hmac.compare_digest(sent, key.encode()) for key in services):
            raise HTTPException(403, "only the GRC console may call this endpoint")
        raise HTTPException(401, "missing or wrong X-TRIAD-Key")
    if not x_triad_user or not USER.match(x_triad_user) or x_triad_role not in ROLES:
        raise HTTPException(401, "the console must send X-TRIAD-User and a known X-TRIAD-Role")
    return ConsoleUser(x_triad_user, x_triad_role)


Console = Annotated[ConsoleUser, Depends(console_identity)]  # the checked caller of every endpoint below


class ProposeBody(BaseModel):
    treatment: str
    plan: str


class SignBody(BaseModel):
    decision: str  # "approve" or "reject"
    rationale: str


def treatments_router(risk_ids: list[str], audit: Auditor) -> APIRouter:
    router = APIRouter(prefix="/internal/v1/risks", tags=["treatment"])
    records = {rid: Treatment(rid, "assessed") for rid in risk_ids}  # every scenario has been scored (A-05)
    lock = threading.Lock()  # read, check and write one risk at a time: two clicks cannot both sign

    def change(risk_id: str, step) -> dict:
        with lock:
            if risk_id not in records:
                raise HTTPException(404, f"no risk {risk_id}")
            try:
                records[risk_id] = step(records[risk_id])
            except TreatmentError as error:
                raise HTTPException(422, str(error)) from error
            except NotAllowed as error:
                raise HTTPException(403, str(error)) from error
            except WrongState as error:
                raise HTTPException(409, str(error)) from error
            return asdict(records[risk_id])

    @router.get("/treatments")
    def list_treatments(_: Console) -> list[dict]:
        with lock:
            return [asdict(t) for t in records.values()]

    @router.post("/{risk_id}/treatment", status_code=201)
    def post_treatment(risk_id: str, body: ProposeBody, who: Console) -> dict:
        return change(risk_id, lambda t: propose(t, body.treatment, body.plan, who.user, who.role, audit))

    @router.post("/{risk_id}/treatment/signoff")
    def post_signoff(risk_id: str, body: SignBody, who: Console) -> dict:
        if body.decision not in ("approve", "reject"):
            raise HTTPException(422, "decision must be 'approve' or 'reject'")
        return change(risk_id, lambda t: sign(t, body.decision == "approve", body.rationale, who.user, who.role,
                                              audit))

    return router
