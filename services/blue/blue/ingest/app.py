"""POST /ingest/raw for Fluent Bit (H-05). Runs on port 8090 of blue-api.

    uvicorn --factory blue.ingest.app:app_from_env --host 0.0.0.0 --port 8090

Every request needs the header X-Ingest-Token with the value of INGEST_TOKEN from .env. The lab agents and the
syslog aggregator send it; anything else on the network is refused.
"""

import hmac
import logging
import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Request

from blue.ingest.records import IngestError, parse_batch

log = logging.getLogger("blue.ingest")


def require_token(x_ingest_token: str | None = Header(default=None)) -> None:
    expected = os.environ.get("INGEST_TOKEN", "")
    if not expected:
        raise HTTPException(503, "INGEST_TOKEN is not set on the server")
    if not x_ingest_token or not hmac.compare_digest(x_ingest_token, expected):
        raise HTTPException(401, "missing or wrong X-Ingest-Token")


def create_app(store) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI):
        store.create_table()
        yield

    app = FastAPI(title="TRIAD Blue ingest", lifespan=lifespan)

    @app.post("/ingest/raw", status_code=202, dependencies=[Depends(require_token)])
    async def ingest_raw(request: Request, x_fluent_tag: str | None = Header(default=None)) -> dict:
        try:
            rows = parse_batch(x_fluent_tag, await request.body())
        except IngestError as error:
            log.warning("rejected batch from %s: %s", request.client.host if request.client else "?", error)
            raise HTTPException(422, str(error)) from error
        store.save(rows)
        return {"accepted": len(rows), "tag": rows[0].tag}

    @app.get("/ingest/stats", dependencies=[Depends(require_token)])
    def stats(minutes: int = 10) -> dict:
        """Events per source in the last N minutes: the H-05 'lands within seconds' check."""
        return {"minutes": minutes, "sources": store.counts(max(1, min(minutes, 1440)))}

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    return app


def app_from_env() -> FastAPI:
    """Used by uvicorn --factory; needs BLUE_DATABASE_URL."""
    from blue.ingest.store import PostgresStore  # imported here so unit tests do not need a database

    return create_app(PostgresStore())
