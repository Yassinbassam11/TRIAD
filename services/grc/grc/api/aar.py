"""After-action review endpoint (A-08, SRS M12-04). GRC-internal: only the GRC console calls it.

GET /internal/v1/incidents/{incident_id}/aar builds the AAR from the newest stored version of the incident
(opened or updated). It is built on each request, not stored: while Blue sends updates, the AAR follows them.
It is a draft until a human approves it (CONVENTIONS.md section 5).
"""
from __future__ import annotations

import hmac
import logging
import os
from dataclasses import asdict

from fastapi import APIRouter, Depends, Header, HTTPException

from grc.aar import AarError, AarNotReady, build_aar

log = logging.getLogger("grc.api")


def require_console_key(x_triad_key: str | None = Header(default=None)) -> None:
    """Only GRC_API_KEY (the console) passes. Red and Blue keys get 403: they may send data, not read GRC reports."""
    grc_key = os.environ.get("GRC_API_KEY")
    if not grc_key:
        raise HTTPException(500, "GRC_API_KEY is not set: GRC-internal endpoints are disabled")
    sent = (x_triad_key or "").encode()
    if hmac.compare_digest(sent, grc_key.encode()):
        return
    other = [os.environ.get(name) for name in ("RED_API_KEY", "BLUE_API_KEY")]
    if any(key and hmac.compare_digest(sent, key.encode()) for key in other):
        raise HTTPException(403, "only the GRC console may read GRC-internal reports")
    raise HTTPException(401, "missing or wrong X-TRIAD-Key")


def aar_router(store, register: dict, targets: dict, slas: list[dict]) -> APIRouter:
    router = APIRouter(prefix="/internal/v1/incidents", tags=["aar"], dependencies=[Depends(require_console_key)])

    @router.get("/{incident_id}/aar")
    def get_aar(incident_id: str) -> dict:
        incident = store.latest_incident(incident_id)
        if incident is None:
            raise HTTPException(404, f"no incident {incident_id}")
        try:
            aar = build_aar(incident, register, targets, slas)
        except AarError as error:  # e.g. Blue sent a target_asset that is not in our register
            raise HTTPException(422, str(error)) from error
        except AarNotReady as error:  # still open: nothing to review yet
            raise HTTPException(409, str(error)) from error
        log.info("AAR %s: %s", incident_id, ", ".join(f"{c.metric}/{c.basis}={c.verdict}" for c in aar.checks))
        return asdict(aar)

    return router
