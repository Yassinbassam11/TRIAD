"""Breach-notification clock, draft notice and CSIRT escalation for one incident (A-08, SRS M12-03).

GRC-internal: console key plus user and role (D-029).
GET /internal/v1/incidents/{incident_id}/breach
    Built on every read from the newest stored version of the incident, so the countdown is live (the console
    asks again). Nothing is stored and nothing is sent: a clock is advice, the DPO decides if it is a breach.
    Rules: grc/breach.py and grc/csirt.py, data in data/horusmart/breach_rules.yaml and csirt.yaml.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import asdict

from fastapi import APIRouter, HTTPException

from grc.api.treatments import Console
from grc.breach import build_clocks, build_notice
from grc.csirt import escalate
from grc.intake import utc_now

log = logging.getLogger("grc.api")


def breach_router(store, register: dict, rules: dict, matrix: dict, now: Callable[[], str] = utc_now) -> APIRouter:
    router = APIRouter(prefix="/internal/v1/incidents", tags=["breach"])
    assets = {a["asset_id"]: a for a in register["assets"]}

    @router.get("/{incident_id}/breach")
    def get_breach(incident_id: str, _: Console) -> dict:
        incident = store.latest_incident(incident_id)
        if incident is None:
            raise HTTPException(404, f"no incident {incident_id}")
        asset = assets.get(incident["target_asset"])
        if asset is None:  # same case as the AAR: Blue named an asset that is not in our register
            raise HTTPException(422, f"incident {incident_id}: asset {incident['target_asset']} is not in the register")
        moment = now()
        try:
            clocks = build_clocks(incident, asset, rules, moment)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        notice = build_notice(incident, asset, rules)
        escalation = escalate(incident, asset, matrix, rules)
        log.info("breach %s: clocks=%s", incident_id, ", ".join(f"{c.regulation}/{c.state}" for c in clocks) or "none")
        return {"incident_id": incident_id, "asset_id": asset["asset_id"], "now": moment,
                "clocks": [asdict(c) for c in clocks],
                "notice": asdict(notice) if notice else None,
                "escalation": asdict(escalation),
                "needs_human": "The DPO decides if this is a personal-data breach; nobody has sent a notice."}

    return router
