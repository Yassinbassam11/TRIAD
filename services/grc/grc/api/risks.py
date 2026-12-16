"""Risk register for the CISO console (A-10, A-06). GRC-internal: console key plus user and role.

GET /internal/v1/risks?method=iso27005_nist80030
    every scenario in data/horusmart/risks.yaml, scored three times by the chosen A-05 method:
      - estimate: with the likelihood we estimated in risks.yaml;
      - inherent: with the live inherent likelihood (raised by verified Red findings, A-06);
      - residual: with the live residual likelihood (lowered by Blue containment, A-06).
    Impact is the same in all three. Plus the A-08 treatment state.
GET /internal/v1/risks/history?risk_id=...
    every live change, newest first, each naming the Red or Blue event that caused it (SRS M10-03, M10-04).
Nothing is decided here: the rules are in grc/risk/live.py.
"""
from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, HTTPException

from grc.api.treatments import Console
from grc.risk.live import LiveRisk
from grc.risk.methods import METHODS
from grc.risk.treatment_store import MemoryTreatmentStore

DEFAULT_METHOD = "iso27005_nist80030"  # agreed with Ganna on #75


def risks_router(scenarios: dict, treatment_store: MemoryTreatmentStore, live: LiveRisk) -> APIRouter:
    router = APIRouter(prefix="/internal/v1/risks", tags=["risks"])

    @router.get("")
    def get_risks(_: Console, method: str = DEFAULT_METHOD) -> dict:
        if method not in METHODS:
            raise HTTPException(422, f"method must be one of {', '.join(sorted(METHODS))}")
        chosen = METHODS[method]
        treatments = {t.risk_id: t for t in treatment_store.all()}
        risks, scale = [], ""
        for scenario in scenarios["scenarios"]:
            now = live.state[scenario["risk_id"]]
            score = chosen.score(scenario, scenarios["impact_areas"])
            inherent = chosen.score({**scenario, "likelihood": now.inherent}, scenarios["impact_areas"])
            residual = chosen.score({**scenario, "likelihood": now.residual}, scenarios["impact_areas"])
            scale = score.scale  # the same for every scenario of one method
            treatment = treatments.get(scenario["risk_id"])
            risks.append({"risk_id": scenario["risk_id"], "asset_id": scenario["asset_id"],
                          "threat": scenario["threat"], "score": score.score, "level": score.level,
                          "steps": score.steps,
                          "likelihood": {"estimate": now.estimate, "inherent": now.inherent,
                                         "residual": now.residual},
                          "inherent_score": inherent.score, "inherent_level": inherent.level,
                          "residual_score": residual.score, "residual_level": residual.level,
                          "state": treatment.state if treatment else "assessed",
                          "treatment": treatment.treatment if treatment else None,
                          "approval": treatment.approval if treatment else None})
        return {"method": method, "scale": scale, "source": chosen.source, "risks": risks}

    @router.get("/history")
    def get_history(_: Console, risk_id: str | None = None) -> list[dict]:
        if risk_id is not None and risk_id not in live.state:
            raise HTTPException(404, f"no risk {risk_id}")
        return [asdict(c) for c in reversed(live.history) if risk_id in (None, c.risk_id)]

    return router
