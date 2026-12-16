"""Mock GRC service (G-02).

Pretends to be the GRC API from docs/integration/CONTRACTS.md section 2, so Red and Blue can run alone.

    uvicorn mock_grc:app --port 8013        (run inside tests/mocks)

- GET  /api/v1/assets/profile   serves contracts/examples/valid/asset_profiles.json
- POST /api/v1/findings         validates, then 202 accepted | 202 duplicate | 422 rejected (dead-lettered)
                                only exploit_status "verified" is accepted, like the real GRC (SRS M01-04)
- POST /api/v1/incidents        same rules for incidents
- GET  /_mock/received          what the mock stored (only for the mock, not part of the contract)
- POST /_mock/reset             forget everything (used by tests)

Data is kept in memory only. Restarting the mock clears it.
"""
from __future__ import annotations

import json
import logging
import uuid

from contract_check import ENVELOPE, FINDING, INCIDENT, SCHEMA_VERSION, load_example, utc_now, validate
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("mock_grc")

app = FastAPI(title="TRIAD mock GRC (G-02)")

seen_event_ids: set[str] = set()  # idempotency: one entry per accepted event_id
accepted: list[dict] = []
dead_letter: list[dict] = []


def _wrap_bare(payload: dict, event_type: str) -> dict:
    """CONTRACTS.md rule 2: a bare handout payload is wrapped server-side."""
    return {
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "schema_version": SCHEMA_VERSION,
        "exercise_run_id": payload.get("exercise_run_id"),
        "source_system": "external",
        "event_time": utc_now(),
        "provenance": "deterministic",
        "payload": payload,
    }


def _check(body: object, event_types: list[str], payload_schema: str) -> tuple[dict | None, list[str]]:
    """Return (envelope, errors). The body may be an envelope or a bare payload."""
    if isinstance(body, dict) and "payload" in body:
        errors = validate(body, ENVELOPE)
        if body.get("event_type") not in event_types:
            errors.append(f"event_type: must be one of {event_types} on this endpoint")
        if not errors:
            errors = [f"payload/{e}" for e in validate(body["payload"], payload_schema)]
        return body, errors
    errors = validate(body, payload_schema)
    if errors:
        return None, errors
    return _wrap_bare(body, event_types[0]), []  # first type = the 'new event' type (verified / opened)


def _check_finding(body: object) -> tuple[dict | None, list[str]]:
    """Findings: the schema check, then the GRC rule that only verified findings are accepted (SRS M01-04).
    The reason text is the same as in services/grc/grc/intake.py."""
    envelope, errors = _check(body, ["finding.verified", "finding.updated"], FINDING)
    if not errors and envelope["payload"]["exploit_status"] != "verified":
        errors = [f"payload/exploit_status: GRC accepts only 'verified' findings, got "
                  f"'{envelope['payload']['exploit_status']}' (SRS M01-04)"]
    return envelope, errors


async def _receive(request: Request, check) -> JSONResponse:
    raw = await request.body()
    try:
        body = json.loads(raw)
    except json.JSONDecodeError as exc:
        body, envelope, errors = raw.decode("utf-8", "replace"), None, [f"<root>: not valid JSON ({exc.msg})"]
    else:
        envelope, errors = check(body)

    if errors:
        dead_letter.append({"received_time": utc_now(), "path": request.url.path, "errors": errors, "body": body})
        log.warning("REJECTED %s -> dead-letter: %s", request.url.path, "; ".join(errors))
        return JSONResponse(status_code=422, content={"status": "rejected", "errors": errors})

    event_id = envelope["event_id"]
    if event_id in seen_event_ids:
        log.info("DUPLICATE %s event_id=%s (ignored, nothing stored twice)", request.url.path, event_id)
        return JSONResponse(status_code=202, content={"status": "duplicate", "event_id": event_id})

    seen_event_ids.add(event_id)
    envelope["received_time"] = utc_now()
    accepted.append(envelope)
    log.info(
        "ACCEPTED %s %s event_id=%s source=%s event_time=%s received_time=%s",
        request.url.path, envelope["event_type"], event_id, envelope["source_system"],
        envelope["event_time"], envelope["received_time"],
    )
    return JSONResponse(status_code=202, content={"status": "accepted", "event_id": event_id})


@app.get("/api/v1/assets/profile")
def get_asset_profile(asset_id: str | None = None) -> dict:
    data = load_example("valid", "asset_profiles")
    if asset_id:
        data["profiles"] = [p for p in data["profiles"] if p["asset_id"] == asset_id]
    log.info("SERVED asset profile asset_id=%s (%d profiles)", asset_id or "*", len(data["profiles"]))
    return data


@app.post("/api/v1/findings")
async def post_finding(request: Request) -> JSONResponse:
    return await _receive(request, _check_finding)


@app.post("/api/v1/incidents")
async def post_incident(request: Request) -> JSONResponse:
    return await _receive(
        request, lambda body: _check(body, ["incident.opened", "incident.updated"], INCIDENT)
    )


@app.get("/_mock/received")
def received() -> dict:
    return {"accepted": accepted, "dead_letter": dead_letter}


@app.post("/_mock/reset")
def reset() -> dict:
    seen_event_ids.clear()
    accepted.clear()
    dead_letter.clear()
    return {"status": "reset"}
