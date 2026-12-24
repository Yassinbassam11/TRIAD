"""blue-console-api: what the SOC Analyst page reads from Blue (O-08). Read-only.

    GET /internal/v1/alerts                     newest rows of blue.detections (O-03, table design in detect/README.md)
    GET /internal/v1/triage                     the triage briefs (O-04) of those same alerts
    GET /internal/v1/events?id=EVT-..&id=..     the normalized events an explanation cites as evidence
    GET /internal/v1/containment                newest steps of blue.soar_actions (H-07)
    GET /healthz

- The console has no access to the schema `blue` (D-004), so it asks here. The approval queue is NOT here: it belongs
  to the policy gate (O-05), which decides and calls blue-soar. This service cannot approve or contain anything:
  every database connection is read-only and it does not hold SOAR_API_KEY.
- Callers send BLUE_CONSOLE_KEY in X-TRIAD-Key. Without that setting it serves nobody.
- A table that its own task has not created yet is an empty list with a `note`, not an error.
"""

import hmac
import logging
import os
from typing import Annotated

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse

log = logging.getLogger("blue.console_api")

# to_jsonb(row): a column added later (for example a rule severity) reaches the page without a change here.
ALERTS = "SELECT to_jsonb(d) FROM blue.detections d ORDER BY d.detected_at DESC LIMIT %s"
EVENTS = "SELECT event FROM blue.events WHERE event_id = ANY(%s) ORDER BY timestamp_utc"
BRIEFS = """SELECT to_jsonb(t) FROM blue.triage t JOIN
    (SELECT detection_id FROM blue.detections ORDER BY detected_at DESC LIMIT %s) d USING (detection_id)"""
STEPS = "SELECT to_jsonb(s) FROM blue.soar_actions s ORDER BY s.id DESC LIMIT %s"


class PostgresReader:
    def __init__(self, url: str):
        self.url = url

    def rows(self, sql: str, params: tuple) -> list[dict] | None:
        """The rows, or None when the table does not exist yet."""
        options = "-c default_transaction_read_only=on -c timezone=UTC"
        try:
            with psycopg.connect(self.url, options=options, connect_timeout=5) as conn:
                return [row[0] for row in conn.execute(sql, params).fetchall()]
        except psycopg.errors.UndefinedTable:
            return None


def create_app(reader, api_key: str) -> FastAPI:
    app = FastAPI(title="TRIAD Blue console API")

    def caller(x_triad_key: str | None = Header(default=None)) -> None:
        if not api_key:
            raise HTTPException(503, "BLUE_CONSOLE_KEY is not set: blue-console-api serves nobody")
        if not x_triad_key or not hmac.compare_digest(x_triad_key.encode(), api_key.encode()):
            raise HTTPException(401, "missing or wrong X-TRIAD-Key")

    def answer(name: str, rows: list[dict] | None, missing: str) -> dict:
        return {name: rows or [], "note": missing if rows is None else ""}

    @app.exception_handler(psycopg.OperationalError)
    def database_down(_: Request, error: psycopg.OperationalError) -> JSONResponse:
        log.error("database unavailable: %s", error)
        return JSONResponse(status_code=503, content={"detail": "Blue database unavailable"})

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/internal/v1/alerts", dependencies=[Depends(caller)])
    def alerts(limit: int = Query(default=200, ge=1, le=1000)) -> dict:
        return answer("alerts", reader.rows(ALERTS, (limit,)),
                      "blue.detections does not exist yet: the detection rules (O-03) create it")

    @app.get("/internal/v1/triage", dependencies=[Depends(caller)])
    def triage(limit: int = Query(default=200, ge=1, le=1000)) -> dict:
        return answer("briefs", reader.rows(BRIEFS, (limit,)),
                      "blue.triage does not exist yet: the triage worker (O-04) creates it")

    @app.get("/internal/v1/events", dependencies=[Depends(caller)])
    def events(ids: Annotated[list[str], Query(alias="id", min_length=1, max_length=100)]) -> dict:
        return answer("events", reader.rows(EVENTS, (ids,)),
                      "blue.events does not exist yet: the normalizer (H-06) creates it")

    @app.get("/internal/v1/containment", dependencies=[Depends(caller)])
    def containment(limit: int = Query(default=500, ge=1, le=2000)) -> dict:
        return answer("steps", reader.rows(STEPS, (limit,)),
                      "blue.soar_actions does not exist yet: blue-soar (H-07) creates it")

    return app


def app_from_env() -> FastAPI:
    """uvicorn --factory blue.console_api:app_from_env"""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    key = os.environ.get("BLUE_CONSOLE_KEY", "")
    if not key:
        log.warning("BLUE_CONSOLE_KEY is empty: every request gets 503 until it is set")
    return create_app(PostgresReader(os.environ["BLUE_DATABASE_URL"]), key)
