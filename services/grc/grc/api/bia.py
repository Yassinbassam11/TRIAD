"""BIA view for the CISO console (A-10, from A-07 SRS M12-01/M12-02). GRC-internal: console key only.

GET /internal/v1/bia?budget=medium returns, per asset, its BIA numbers, the A-07 rule violations and the
recommended resumption site for that budget, plus the A-07 audit findings of each third-party SLA.
Nothing new is decided here: it only runs the A-07 checks on the register GRC already loaded.
"""
from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException

from grc.api.aar import require_console_key
from grc.bia.sites import BUDGET_MAX_COST, recommend_site
from grc.bia.sla_audit import audit_sla
from grc.bia.validator import BIA_FIELDS, BiaInputError, check_asset


def bia_router(register: dict, slas: list[dict]) -> APIRouter:
    router = APIRouter(prefix="/internal/v1", tags=["bia"], dependencies=[Depends(require_console_key)])

    @router.get("/bia")
    def get_bia(budget: str = "medium") -> dict:
        if budget not in BUDGET_MAX_COST:
            raise HTTPException(422, f"budget must be one of {', '.join(BUDGET_MAX_COST)}")
        assets = []
        for asset in register["assets"]:
            row = {"asset_id": asset["asset_id"], "criticality_tier": asset["criticality_tier"],
                   **{f: asset.get(f) for f in BIA_FIELDS}}
            try:
                row["violations"] = [asdict(v) for v in check_asset(asset)]
                row["site"] = asdict(recommend_site(asset, budget))
            except BiaInputError as error:  # the register is checked at start, so this is a bug signal
                row["violations"], row["site"] = [{"rule": "BAD_INPUT", "message": str(error)}], None
            assets.append(row)
        return {"budget": budget, "assets": assets,
                "slas": [{"sla_id": s["sla_id"], "provider": s.get("provider", ""),
                          "restore_minutes": s.get("restore_minutes"),
                          "findings": [asdict(f) for f in audit_sla(s)]} for s in slas]}

    return router
