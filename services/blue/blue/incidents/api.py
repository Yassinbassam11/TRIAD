"""blue-incidents (O-06, D-031): takes Red's findings and runs the incident manager. Port 8000.

    POST /api/v1/findings                Red's verified findings (CONTRACTS.md section 2), key RED_API_KEY
    POST /internal/v1/virtual-patches    the evidence file of scripts/lab/virtual_patch.py (O-07), key BLUE_API_KEY
    DELETE /internal/v1/virtual-patches/{finding_id}    after "virtual_patch.py remove", key BLUE_API_KEY
    GET  /healthz

A finding is stored and linked, never used for detection: Blue must find the attack in its own logs.
"""

import asyncio
import hmac
import json
import logging
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb

from blue.incidents.contracts import errors_in, utc
from blue.incidents.manager import Database, Manager

log = logging.getLogger("blue.incidents.api")
FINDING_TYPES = ("finding.verified", "finding.updated")
SAVE_FINDING = """
INSERT INTO blue.red_findings (finding_id, event_id, exercise_run_id, target_asset, exploit_status, envelope)
VALUES (%(finding_id)s, %(event_id)s, %(run)s, %(asset)s, %(status)s, %(envelope)s)
ON CONFLICT (finding_id) DO UPDATE SET event_id = EXCLUDED.event_id, exercise_run_id = EXCLUDED.exercise_run_id,
    target_asset = EXCLUDED.target_asset, exploit_status = EXCLUDED.exploit_status, envelope = EXCLUDED.envelope
WHERE %(update)s
RETURNING finding_id
"""
SAVE_PATCH = """
INSERT INTO blue.virtual_patches (finding_id, poc_blocked, approved_by, finished_at, validation)
VALUES (%s, %s, %s, %s, %s)
ON CONFLICT (finding_id) DO UPDATE SET poc_blocked = EXCLUDED.poc_blocked, approved_by = EXCLUDED.approved_by,
    finished_at = EXCLUDED.finished_at, validation = EXCLUDED.validation, removed_at = NULL
"""


def check_finding(body: object) -> tuple[dict | None, list[str]]:
    """(envelope, errors). A bare finding from a peer team is wrapped (tolerant reader)."""
    if isinstance(body, dict) and "payload" not in body:
        body = {"event_id": str(uuid.uuid4()), "event_type": "finding.verified", "schema_version": "1.0.0",
                "source_system": "external", "event_time": utc(datetime.now(timezone.utc)),
                "provenance": "deterministic", "payload": body}
    errors = errors_in(body, "envelope.schema.json")
    if errors:
        return None, errors
    if body["event_type"] not in FINDING_TYPES:
        return None, [f"event_type: must be one of {list(FINDING_TYPES)} on this endpoint"]
    errors = [f"payload/{e}" for e in errors_in(body["payload"], "finding.schema.json")]
    if not errors and body.get("exercise_run_id", body["payload"]["exercise_run_id"]) != body["payload"][
            "exercise_run_id"]:
        errors = ["exercise_run_id: envelope and payload must be equal"]
    return body, errors


def create_app(database: Database, red_key: str, blue_key: str, manager: Manager | None = None,
               interval: float = 3) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI):
        async def loop():
            while True:
                try:
                    await asyncio.to_thread(manager.run_once)
                except Exception:  # noqa: BLE001 - keep the loop alive; the next pass starts from the database
                    log.exception("incident pass failed")
                await asyncio.sleep(interval)
        await asyncio.to_thread(database.create_tables)
        task = asyncio.create_task(loop()) if manager else None
        yield
        if task:
            task.cancel()

    app = FastAPI(title="TRIAD blue-incidents", lifespan=lifespan)

    def only(name: str, expected: str, other: str):
        def check(x_triad_key: str | None = Header(default=None)) -> None:
            given = (x_triad_key or "").encode()
            if expected and hmac.compare_digest(given, expected.encode()):
                return
            if other and hmac.compare_digest(given, other.encode()):
                raise HTTPException(403, f"only {name} may call this endpoint")
            raise HTTPException(401, "missing or wrong X-TRIAD-Key")
        return check

    @app.exception_handler(psycopg.OperationalError)
    def database_down(_: Request, error: psycopg.OperationalError) -> JSONResponse:
        log.error("database unavailable: %s", error)
        return JSONResponse(status_code=503, headers={"Retry-After": "5"},
                            content={"detail": "Blue database unavailable"})

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    def save_finding(raw: bytes) -> JSONResponse:
        try:
            body = json.loads(raw)
            envelope, errors = check_finding(body)
            if "\\u0000" in json.dumps(body):
                errors = ["contains the NUL character, which cannot be stored"]
        except ValueError:
            body, errors = raw.decode("utf-8", "replace"), ["not valid JSON"]
        with database.connect() as conn:
            if errors:
                kept = json.dumps(body)[:20000].replace("\\u0000", "")
                conn.execute("INSERT INTO blue.dead_letter (consumer, source, reason, body) VALUES ('blue-findings', "
                             "'red', %s, %s)", ("; ".join(errors)[:1000], Jsonb({"text": kept})))
                return JSONResponse(status_code=422, content={"status": "rejected", "detail": errors})
            finding, event_id = envelope["payload"], envelope["event_id"]
            seen = conn.execute("SELECT 1 FROM blue.red_findings WHERE event_id = %s", (event_id,)).fetchone()
            stored = None if seen else conn.execute(SAVE_FINDING, {
                "finding_id": finding["finding_id"], "event_id": event_id, "run": finding["exercise_run_id"],
                "asset": finding["target_asset"], "status": finding["exploit_status"], "envelope": Jsonb(envelope),
                "update": envelope["event_type"] == "finding.updated"}).fetchone()
        status = "accepted" if stored else "duplicate"
        log.info("finding %s %s", finding["finding_id"], status)
        return JSONResponse(status_code=202, content={"status": status, "event_id": event_id,
                                                      "finding_id": finding["finding_id"]})

    @app.post("/api/v1/findings", dependencies=[Depends(only("Red", red_key, blue_key))])
    async def findings(request: Request) -> JSONResponse:
        raw = await request.body()
        return await asyncio.to_thread(save_finding, raw)

    @app.post("/internal/v1/virtual-patches", dependencies=[Depends(only("Blue", blue_key, red_key))])
    def virtual_patch(evidence: dict) -> dict:
        """Post the evidence file as it is."""
        try:
            validation = evidence["virtual_patch_validation"]
            values = (validation["finding_id"], bool(validation["poc_blocked"]) and not evidence.get("rolled_back"),
                      str(evidence["approved_by"]), datetime.fromisoformat(evidence["finished_at"]), Jsonb(validation))
        except (KeyError, TypeError, ValueError) as error:
            raise HTTPException(422, f"not a virtual patch evidence file: {type(error).__name__} {error}") from error
        with database.connect() as conn:
            conn.execute(SAVE_PATCH, values)
        return {"finding_id": values[0], "poc_blocked": values[1]}

    @app.delete("/internal/v1/virtual-patches/{finding_id}", dependencies=[Depends(only("Blue", blue_key, red_key))])
    def virtual_patch_removed(finding_id: str) -> dict:
        """The patch is no longer on the proxy. Asked twice, the first time stays."""
        with database.connect() as conn:
            row = conn.execute("UPDATE blue.virtual_patches SET removed_at = coalesce(removed_at, now()) "
                               "WHERE finding_id = %s RETURNING removed_at", (finding_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "no virtual patch is known for this finding")
        return {"finding_id": finding_id, "removed_at": utc(row["removed_at"])}

    return app


def app_from_env() -> FastAPI:
    """uvicorn --factory blue.incidents.api:app_from_env"""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    env = os.environ
    red, blue = env.get("RED_API_KEY", ""), env.get("BLUE_API_KEY", "")
    if not red or not blue or red == blue:
        raise RuntimeError("RED_API_KEY and BLUE_API_KEY must be set and different: they tell callers apart")
    database = Database(env["BLUE_DATABASE_URL"])
    manager = Manager(database, env.get("BLUE_GATE_URL") or "http://blue-gate:8000",
                      env.get("GRC_BASE_URL") or "http://grc-api:8000", blue)
    return create_app(database, red, blue, manager, float(env.get("INCIDENT_INTERVAL", "3")))
