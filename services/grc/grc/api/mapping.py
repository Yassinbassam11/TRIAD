"""Control mapping of an uploaded regulation (A-04 step 4, SRS M09-01/M09-02). GRC-internal: console key plus user
and role (D-029).

    POST /internal/v1/regulations/{code}/mapping   start a run on the regulation's checked obligations  -> 202
    GET  /internal/v1/regulations/{code}/mapping   status, and when done the report as data plus Markdown

The model proposes links (grc/mapping/propose.py), deterministic code checks every quote and rule
(grc/mapping/links.py), and the gap finder gives each obligation a verdict (grc/mapping/gaps.py). The result is a
draft: no link is approved by anyone yet. The run is one model call per obligation, so it goes on in the
background; a failure ends as status "failed" with the reason, never a stuck "processing".
"""
from __future__ import annotations

import logging
from collections.abc import Callable

from fastapi import APIRouter, BackgroundTasks, HTTPException

from grc.api.treatments import Console
from grc.ingest.obligations import REGULATION_CODE
from grc.mapping.controls import Control
from grc.mapping.gaps import find_gaps
from grc.mapping.propose import LLMLike, propose_links
from grc.mapping.registry import MappingBusy, MemoryMappingStore
from grc.mapping.view import build_view

log = logging.getLogger("grc.api.mapping")
MAY_START = {"ciso", "admin"}  # a run uses the model for minutes: the CISO workspace starts it, others only read


def mapping_router(regulations, runs: MemoryMappingStore, controls: list[Control], register: dict,
                   llm_factory: Callable[[], LLMLike]) -> APIRouter:
    router = APIRouter(prefix="/internal/v1/regulations", tags=["mapping"])

    def run_mapping(code: str, obligations: list) -> None:
        """Background job. Every error is recorded for the analyst."""
        try:
            mapping = propose_links(obligations, controls, llm_factory())
            gaps = find_gaps(mapping, obligations, controls, register)
            runs.finish(code, build_view(code, obligations, mapping, gaps, controls))
            log.info("mapping %s: done, %d link(s)", code, len(mapping.links))
        except Exception as error:  # noqa: BLE001 - must end as 'failed', not stay 'processing'
            runs.fail(code, f"{type(error).__name__}: {error}")
            log.exception("mapping %s failed", code)

    def checked_code(code: str) -> str:
        if not REGULATION_CODE.match(code):
            raise HTTPException(422, f"code must be 2-12 capital letters or digits, got {code!r}")
        return code

    @router.post("/{code}/mapping", status_code=202)
    def start(code: str, who: Console, background: BackgroundTasks) -> dict:
        if who.role not in MAY_START:
            raise HTTPException(403, f"role {who.role} may read a mapping run but not start one")
        record = regulations.get(checked_code(code))
        if record is None:
            raise HTTPException(404, f"no regulation uploaded with code {code}")
        if record.status != "done":
            raise HTTPException(409, f"{code} is {record.status}: map it after the obligations are extracted")
        obligations = list(record.extraction.obligations)
        if not obligations:
            raise HTTPException(409, f"{code} has no obligations to map")
        try:
            run = runs.start(code, who.user, record.uploaded_at)
        except MappingBusy as error:
            raise HTTPException(409, str(error)) from error
        background.add_task(run_mapping, code, obligations)
        log.info("mapping %s started by %s (%s): %d obligations", code, who.user, who.role, len(obligations))
        return {"code": code, "status": run.status, "obligations": len(obligations), "started_by": run.started_by}

    @router.get("/{code}/mapping")
    def get(code: str, _: Console) -> dict:
        run = runs.get(checked_code(code))
        if run is None:
            raise HTTPException(404, f"no mapping run for {code}")
        record = regulations.get(code)
        body = {"code": code, "status": run.status, "reason": run.reason, "started_by": run.started_by,
                "started_at": run.started_at, "finished_at": run.finished_at,
                # the regulation was uploaded again after this run: the result belongs to the old text
                "stale": record is None or record.uploaded_at != run.regulation_uploaded_at}
        return body | (run.view or {})

    return router
