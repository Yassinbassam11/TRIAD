"""Risk register for the CISO console (A-10, from A-05 and A-08). GRC-internal: console key only.

GET /internal/v1/risks?method=iso27005_nist80030 returns every scenario in data/horusmart/risks.yaml, scored by the
chosen ISRM method, with its treatment state from the sign-off store. Nothing new is decided here.
"Live" today means the treatment state is current; scores change with Red findings and Blue incidents in A-06.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from grc.api.treatments import Console
from grc.risk.methods import METHODS
from grc.risk.treatment_store import MemoryTreatmentStore

DEFAULT_METHOD = "iso27005_nist80030"  # agreed with Ganna on #75


def risks_router(scenarios: dict, treatment_store: MemoryTreatmentStore) -> APIRouter:
    router = APIRouter(prefix="/internal/v1/risks", tags=["risks"])

    @router.get("")
    def get_risks(_: Console, method: str = DEFAULT_METHOD) -> dict:
        if method not in METHODS:
            raise HTTPException(422, f"method must be one of {', '.join(sorted(METHODS))}")
        chosen = METHODS[method]
        treatments = {t.risk_id: t for t in treatment_store.all()}
        risks, scale = [], ""
        for scenario in scenarios["scenarios"]:
            score = chosen.score(scenario, scenarios["impact_areas"])
            scale = score.scale  # the same for every scenario of one method
            treatment = treatments.get(scenario["risk_id"])
            risks.append({"risk_id": scenario["risk_id"], "asset_id": scenario["asset_id"],
                          "threat": scenario["threat"], "score": score.score, "level": score.level,
                          "steps": score.steps, "state": treatment.state if treatment else "assessed",
                          "treatment": treatment.treatment if treatment else None,
                          "approval": treatment.approval if treatment else None})
        return {"method": method, "scale": scale, "source": chosen.source, "risks": risks}

    return router
