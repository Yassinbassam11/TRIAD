"""Regulation upload (A-03, SRS M08-02). GRC-internal: called by the GRC console page, not by Red or Blue, so it
is not part of CONTRACTS.md. The /internal/ prefix makes that visible and keeps it outside the contract guard
(tests/test_api_openapi.py checks every /api/v1/ path). Documented in services/grc/README.md.

    POST /internal/v1/regulations          multipart: file=<PDF or DOCX>, code=<e.g. GDPR>   -> 202 processing
    GET  /internal/v1/regulations/{code}   -> status, obligations (with page citations), rejected quotes, skipped text

Reading and splitting run at once, so a bad file is refused immediately. Obligation extraction calls the LLM once
per clause part (minutes for a long law), so it runs in the background after the 202 reply.
Only the GRC key (GRC_API_KEY, sent by the console) may call these endpoints: Red and Blue keys get 403.
"""
from __future__ import annotations

import hmac
import logging
import os
import threading
from collections.abc import Callable

from fastapi import APIRouter, BackgroundTasks, Form, HTTPException, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.routing import APIRoute

from grc.ingest.clauses import Clause, split_clauses
from grc.ingest.obligations import REGULATION_CODE, LLMLike, extract
from grc.ingest.readers import ReadError, read_document
from grc.ingest.registry import MemoryRegulationStore, RegulationBusy

log = logging.getLogger("grc.api.regulations")

MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # GDPR is 1 MB, NIST SP 800-53 is 6 MB


def require_grc_key(x_triad_key: str | None) -> None:
    grc_key = os.environ.get("GRC_API_KEY")
    if not grc_key:
        raise HTTPException(500, "GRC_API_KEY is not set: regulation upload is disabled")
    sent = (x_triad_key or "").encode()
    if hmac.compare_digest(sent, grc_key.encode()):
        return
    other = [os.environ.get(name) for name in ("RED_API_KEY", "BLUE_API_KEY")]
    if any(key and hmac.compare_digest(sent, key.encode()) for key in other):
        raise HTTPException(403, "only the GRC console may upload or read regulations")
    raise HTTPException(401, "missing or wrong X-TRIAD-Key")


MAX_BODY_BYTES = MAX_UPLOAD_BYTES + 64 * 1024  # the file plus the multipart wrapping and the code field


class GuardedRoute(APIRoute):
    """Checks the key, and the declared size of an upload, BEFORE the body is read. A dependency is too late for
    that: FastAPI reads a whole multipart body before it runs any dependency."""

    def get_route_handler(self) -> Callable:
        handler = super().get_route_handler()

        async def guarded(request: Request) -> Response:
            require_grc_key(request.headers.get("x-triad-key"))
            if request.method == "POST":
                length = request.headers.get("content-length", "")
                if not length.isdigit():
                    raise HTTPException(411, "send the upload with a Content-Length header")
                if int(length) > MAX_BODY_BYTES:
                    raise HTTPException(413, f"file is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB")
            return await handler(request)

        return guarded


PARSE_LOCK = threading.Lock()  # PyMuPDF is not thread-safe: one file is parsed at a time


def parse(data: bytes) -> tuple[int, list[Clause]]:
    """(page count, clauses). Slow for a long law, so the API runs it in a worker thread."""
    with PARSE_LOCK:
        pages = read_document(data)
        return len(pages), split_clauses(pages)


def default_llm() -> LLMLike:
    """The real client (local Ollama by default). Imported here so tests run without openai."""
    from triad_common.llm import LLMClient

    return LLMClient.from_env()


def regulations_router(store: MemoryRegulationStore, llm_factory: Callable[[], LLMLike] = default_llm) -> APIRouter:
    router = APIRouter(prefix="/internal/v1/regulations", tags=["regulations"], route_class=GuardedRoute)

    def run_extraction(code: str, clauses: list[Clause]) -> None:
        """Background job. Any error ends as status 'failed' with the reason, never a stuck 'processing'."""
        try:
            store.finish(code, extract(clauses, code, llm_factory()))
            log.info("regulation %s: extraction done", code)
        except Exception as error:  # noqa: BLE001 - every failure must be recorded for the analyst
            store.fail(code, f"{type(error).__name__}: {error}")
            log.exception("regulation %s: extraction failed", code)

    @router.post("", status_code=202)
    async def upload(background: BackgroundTasks, file: UploadFile, code: str = Form(...)) -> dict:
        if not REGULATION_CODE.match(code):
            raise HTTPException(422, f"code must be 2-12 capital letters or digits, got {code!r}")
        data = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"file is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB")
        try:
            page_count, clauses = await run_in_threadpool(parse, data)
        except ReadError as error:
            raise HTTPException(422, str(error)) from error
        try:
            store.start(code, file.filename or "upload.pdf", page_count, len(clauses))
        except RegulationBusy as error:
            raise HTTPException(409, str(error)) from error
        background.add_task(run_extraction, code, clauses)
        log.info("regulation %s uploaded: %s, %d pages, %d clauses", code, file.filename, page_count, len(clauses))
        return {"code": code, "status": "processing", "pages": page_count, "clause_count": len(clauses)}

    @router.get("/{code}")
    def status(code: str) -> dict:
        record = store.get(code)
        if record is None:
            raise HTTPException(404, f"no regulation uploaded with code {code}")
        return record.summary()

    return router
