"""Control mapping of an uploaded regulation (A-04 step 4, SRS M09-01/M09-02). GRC-internal: console key plus user
and role (D-029).

    POST /internal/v1/regulations/{code}/mapping   start a run on the regulation's checked obligations  -> 202
    GET  /internal/v1/regulations/{code}/mapping   status, and when done the report as data plus Markdown
    POST /internal/v1/regulations/{code}/mapping/decisions   the CISO approves or rejects one link  -> 201

The model proposes links (grc/mapping/propose.py), deterministic code checks every quote and rule
(grc/mapping/links.py), and the gap finder gives each obligation a verdict (grc/mapping/gaps.py). The result is a
draft: the CISO then decides on each link (grc/mapping/review.py), and the verdicts are worked out again without the
rejected ones. The run is one model call per obligation, so it goes on in the
background; a failure ends as status "failed" with the reason, never a stuck "processing".
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import asdict

from fastapi import APIRouter, BackgroundTasks, HTTPException
from pydantic import BaseModel

from grc.api.treatments import Console
from grc.ingest.obligations import REGULATION_CODE
from grc.mapping.controls import Control
from grc.mapping.gaps import find_gaps
from grc.mapping.propose import LLMLike, propose_links
from grc.mapping.registry import MappingBusy, MemoryMappingStore, WrongRun
from grc.mapping.review import NotTheReviewer, ReviewError, UnknownLink, decide_link
from grc.mapping.view import build_view
from grc.risk.treatment import Auditor

log = logging.getLogger("grc.api.mapping")
MAY_START = {"ciso", "admin"}  # a run uses the model for minutes: the CISO workspace starts it, others only read


class DecisionBody(BaseModel):
    run_finished_at: str  # the run the reviewer was looking at: a decision never lands on a newer run
    obligation_id: str
    control_id: str
    decision: str         # "approve" or "reject"
    reason: str = ""      # required to reject


def mapping_router(regulations, runs: MemoryMappingStore, controls: list[Control], register: dict,
                   llm_factory: Callable[[], LLMLike], audit: Auditor) -> APIRouter:
    router = APIRouter(prefix="/internal/v1/regulations", tags=["mapping"])

    def view_of(code: str, obligations: list, mapping, decisions: list) -> dict:
        gaps = find_gaps(mapping, obligations, controls, register)
        return build_view(code, obligations, mapping, gaps, controls, decisions)

    def run_mapping(code: str, obligations: list) -> None:
        """Background job. Every error is recorded for the analyst."""
        try:
            mapping = propose_links(obligations, controls, llm_factory())
            runs.finish(code, view_of(code, obligations, mapping, []), mapping)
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

    @router.post("/{code}/mapping/decisions", status_code=201)
    def decide(code: str, body: DecisionBody, who: Console) -> dict:
        run, record = runs.get(checked_code(code)), regulations.get(code)
        if run is None:
            raise HTTPException(404, f"no mapping run for {code}")
        if record is None or record.uploaded_at != run.regulation_uploaded_at:
            raise HTTPException(409, f"{code} was uploaded again after this run: map it again before you decide")
        try:
            decision = runs.review(
                code, body.run_finished_at,
                lambda mapping: decide_link(code, mapping, body.obligation_id, body.control_id, body.decision,
                                            body.reason, who.user, who.role, audit),
                lambda mapping, decisions: view_of(code, list(record.extraction.obligations), mapping, decisions))
        except NotTheReviewer as error:
            raise HTTPException(403, str(error)) from error
        except UnknownLink as error:
            raise HTTPException(404, error.args[0]) from error
        except ReviewError as error:
            raise HTTPException(422, str(error)) from error
        except WrongRun as error:
            raise HTTPException(409, str(error)) from error
        log.info("mapping %s: %s -> %s %s by %s", code, body.obligation_id, body.control_id, decision.status, who.user)
        return asdict(decision)

    return router
