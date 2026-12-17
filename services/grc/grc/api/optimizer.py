"""Budget optimizer for the CISO console (G-07, SRS M11-02). GRC-internal: same caller checks as the risk register.

POST /internal/v1/optimizer   {budget_egp, method?, before?, sweep?}
    The set of safeguards with the most risk reduction that fits the budget, a reason for every safeguard, and (if
    asked) the same run over a list of budgets. It only recommends: a treatment still needs a CISO sign-off (A-08).
    Safeguards come from the file in GRC_SAFEGUARDS_PATH (default data/horusmart/safeguards.yaml). If it is missing
    or wrong the answer is 503 with the reason; nothing is made up.
Code: grc/optimizer/. Outside the frozen contract, like the other /internal/v1/ endpoints (D-029).
"""
from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from grc.api.treatments import Console
from grc.optimizer.loader import SafeguardError, default_safeguards_path
from grc.optimizer.report import build_report
from grc.optimizer.solver import SolverError
from grc.risk.engine import MethodError
from grc.risk.live import LiveRisk


class OptimizerBody(BaseModel):
    budget_egp: Annotated[int, Field(strict=True, ge=0)]       # whole Egyptian pounds
    method: str | None = None                                  # default: GRC_RISK_METHOD, else the standard method
    before: Literal["estimate", "live"] = "estimate"           # risk before the safeguard: estimate or live residual
    sweep: bool = False


def optimizer_router(scenarios: dict, live: LiveRisk, safeguards_path: Path | None = None) -> APIRouter:
    router = APIRouter(prefix="/internal/v1/optimizer", tags=["optimizer"])

    @router.post("")
    def post_optimizer(_: Console, body: OptimizerBody) -> dict:
        residual = {risk_id: now.residual for risk_id, now in live.state.items()}
        try:
            return build_report(safeguards_path or default_safeguards_path(), scenarios, body.budget_egp, body.method,
                                body.before, residual, body.sweep)
        except (MethodError, SolverError) as error:
            raise HTTPException(422, str(error)) from error
        except SafeguardError as error:        # missing or wrong file: a data problem, not a bad request
            raise HTTPException(503, str(error)) from error

    return router
