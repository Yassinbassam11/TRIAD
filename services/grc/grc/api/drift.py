"""Compliance drift for the CISO console (A-06, SRS M09-03). GRC-internal: console key plus user and role (D-029).

GET /internal/v1/drift
    Every implemented or partial control that lists an asset where Red verified an attack, with the findings behind
    it and the clauses whose evidence is now in doubt. Read-only: nothing is decided here. The rule is in
    grc/mapping/drift.py (rule A: flag every claiming control on the asset, we do not guess which one the attack
    beat). It is worked out on every read from the stored Red events. Only the newest stored version of each
    finding counts (Red may send a finding again with new details). GRC accepts only verified findings at intake
    (SRS M01-04), so a stored finding never stops being verified: drift is never cleared by Red. Closing it is the
    CISO's re-check of the control (not built).
"""
from __future__ import annotations

from fastapi import APIRouter

from grc.api.treatments import Console
from grc.mapping.controls import Control
from grc.mapping.drift import clauses_in_doubt, find_drift
from grc.proof import newest


def drift_router(events, controls: list[Control]) -> APIRouter:
    """`events` is the event store (store.events() gives the stored Red and Blue envelopes)."""
    router = APIRouter(prefix="/internal/v1/drift", tags=["drift"])
    by_id = {c.control_id: c for c in controls}

    @router.get("")
    def get_drift(_: Console) -> dict:
        findings = [e["payload"] for e in newest(events.events(), "finding", "finding_id")]
        flags = find_drift(findings, controls)
        return {"flags": [{"control_id": f.control_id, "control_name": by_id[f.control_id].name,
                           "asset_id": f.asset_id, "status": f.status, "finding_ids": f.finding_ids, "refs": f.refs,
                           "reason": f.reason}
                          for f in flags],
                "clauses_in_doubt": clauses_in_doubt(flags),
                "verified_findings": sum(1 for f in findings if f.get("exploit_status") == "verified")}

    return router
