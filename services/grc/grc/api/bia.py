"""BIA view for the CISO console (A-10, from A-07 SRS M12-01/M12-02). GRC-internal: console key only.

GET /internal/v1/bia?budget=medium returns, per asset, its BIA numbers, the A-07 rule violations and the
recommended resumption site for that budget, plus the A-07 audit findings of each third-party SLA.
Nothing new is decided here: it only runs the A-07 checks on the register GRC already loaded.

Optional `scenario=<name>` runs the same checks on a synthetic what-if copy of the register
(data/horusmart/scenarios/, grc/bia/scenarios.py). The real register is not changed and Red and Blue never see it:
the answer says which scenario it is, lists every change with its reason, and marks the changed numbers.
"""
from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException

from grc.api.aar import require_console_key
from grc.bia.scenarios import Scenario
from grc.bia.sites import BUDGET_MAX_COST, recommend_site
from grc.bia.sla_audit import audit_sla
from grc.bia.validator import BIA_FIELDS, BiaInputError, check_asset


def bia_router(register: dict, slas: list[dict], scenarios: dict[str, Scenario] | None = None) -> APIRouter:
    scenarios = scenarios or {}
    router = APIRouter(prefix="/internal/v1", tags=["bia"], dependencies=[Depends(require_console_key)])

    @router.get("/bia")
    def get_bia(budget: str = "medium", scenario: str | None = None) -> dict:
        if budget not in BUDGET_MAX_COST:
            raise HTTPException(422, f"budget must be one of {', '.join(BUDGET_MAX_COST)}")
        chosen = None
        if scenario is not None:
            chosen = scenarios.get(scenario)
            if chosen is None:
                raise HTTPException(404, f"no scenario {scenario!r}; available: {', '.join(scenarios) or 'none'}")
        changed: dict[str, list[str]] = {}
        for change in chosen.changes if chosen else []:
            changed.setdefault(change["asset_id"], []).append(change["field"])
        assets = []
        for asset in chosen.assets if chosen else register["assets"]:
            row = {"asset_id": asset["asset_id"], "criticality_tier": asset["criticality_tier"],
                   "changed": changed.get(asset["asset_id"], []), **{f: asset.get(f) for f in BIA_FIELDS}}
            try:
                row["violations"] = [asdict(v) for v in check_asset(asset)]
                row["site"] = asdict(recommend_site(asset, budget))
            except BiaInputError as error:  # the register is checked at start, so this is a bug signal
                row["violations"], row["site"] = [{"rule": "BAD_INPUT", "message": str(error)}], None
            assets.append(row)
        return {"budget": budget, "assets": assets, "available_scenarios": sorted(scenarios),
                "scenario": None if chosen is None else {"name": chosen.name, "description": chosen.description,
                                                         "changes": chosen.changes},
                "slas": [{"sla_id": s["sla_id"], "provider": s.get("provider", ""),
                          "restore_minutes": s.get("restore_minutes"),
                          "findings": [asdict(f) for f in audit_sla(s)]} for s in slas]}

    return router
