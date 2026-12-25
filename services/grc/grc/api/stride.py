"""STRIDE threat proposals for one asset (A-05, SRS M10-02). GRC-internal: console key plus user and role (D-029).

    GET  /internal/v1/assets/{asset_id}/stride                        the last run and every proposal
    POST /internal/v1/assets/{asset_id}/stride                        ask the model (CISO or admin)          -> 202
    POST /internal/v1/assets/{asset_id}/stride/{proposal_id}/review   the CISO accepts or rejects one threat -> 201

The model proposes (grc/risk/stride.py), a person decides. An accepted threat is a record only: it changes no risk
score. The model call can take a minute, so it runs in the background and ends as "done" or "failed".

Kept in memory: a restart loses the proposals and decisions. The audit log keeps who decided what.
"""
from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass, field

from fastapi import APIRouter, BackgroundTasks, HTTPException
from pydantic import BaseModel

from grc.api.treatments import Console
from grc.intake import utc_now
from grc.risk.stride import LLMLike, StrideProposal, propose, review
from grc.risk.treatment import Auditor

log = logging.getLogger("grc.api.stride")
MAY_START = {"ciso", "admin"}
REVIEWER_ROLE = "ciso"
MIN_REASON, MAX_REASON = 10, 2000


class ReviewBody(BaseModel):
    accept: bool
    note: str = ""   # required to reject


@dataclass
class AssetRun:
    status: str = "none"              # none | processing | done | failed
    reason: str | None = None
    started_by: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    proposals: dict[str, StrideProposal] = field(default_factory=dict)  # proposal_id -> proposal
    numbered: int = 0                 # ids are never used twice, so an old click cannot land on a new threat


def same_threat(a: StrideProposal) -> tuple[str, str]:
    return a.stride_category, a.threat.lower()


class StrideStore:
    def __init__(self) -> None:
        self._runs: dict[str, AssetRun] = {}
        self.lock = threading.Lock()

    def run(self, asset_id: str) -> AssetRun:
        return self._runs.setdefault(asset_id, AssetRun())

    def start(self, asset_id: str, user: str) -> bool:
        """False if a run for this asset is still going."""
        with self.lock:
            run = self.run(asset_id)
            if run.status == "processing":
                return False
            run.status, run.reason, run.finished_at = "processing", None, None
            run.started_by, run.started_at = user, utc_now()
            return True

    def finish(self, asset_id: str, proposals: list[StrideProposal]) -> None:
        """Decisions stay. Threats nobody decided on are replaced; a decided threat is not proposed again."""
        with self.lock:
            run = self.run(asset_id)
            kept = {pid: p for pid, p in run.proposals.items() if p.status != "proposed"}
            decided = {same_threat(p) for p in kept.values()}
            for proposal in proposals:
                if same_threat(proposal) not in decided:
                    run.numbered += 1
                    kept[f"STR-{asset_id}-{run.numbered:03d}"] = proposal
            run.proposals, run.status, run.finished_at = kept, "done", utc_now()

    def fail(self, asset_id: str, reason: str) -> None:
        with self.lock:
            run = self.run(asset_id)
            run.status, run.reason, run.finished_at = "failed", reason, utc_now()


def stride_router(register: dict, llm_factory: Callable[[], LLMLike], audit: Auditor,
                  store: StrideStore | None = None) -> APIRouter:
    router = APIRouter(prefix="/internal/v1/assets", tags=["stride"])
    store = store or StrideStore()
    assets = {a["asset_id"]: a for a in register["assets"]}

    def known(asset_id: str) -> dict:
        if asset_id not in assets:
            raise HTTPException(404, f"no asset {asset_id} in the register")
        return assets[asset_id]

    def run_model(asset: dict) -> None:
        """Background job. Every error is recorded for the analyst."""
        try:
            store.finish(asset["asset_id"], propose(asset, register, llm_factory()))
        except Exception as error:  # noqa: BLE001 - must end as 'failed', not stay 'processing'
            store.fail(asset["asset_id"], f"{type(error).__name__}: {error}")
            log.exception("STRIDE for %s failed", asset["asset_id"])

    @router.get("/{asset_id}/stride")
    def get(asset_id: str, _: Console) -> dict:
        known(asset_id)
        with store.lock:
            run = store.run(asset_id)
            return {"asset_id": asset_id, "status": run.status, "reason": run.reason, "started_by": run.started_by,
                    "started_at": run.started_at, "finished_at": run.finished_at,
                    "proposals": [{"proposal_id": pid} | asdict(p) for pid, p in run.proposals.items()]}

    @router.post("/{asset_id}/stride", status_code=202)
    def start(asset_id: str, who: Console, background: BackgroundTasks) -> dict:
        if who.role not in MAY_START:
            raise HTTPException(403, f"role {who.role} may read the threats but not ask for new ones")
        asset = known(asset_id)
        if not store.start(asset_id, who.user):
            raise HTTPException(409, f"the model is already working on {asset_id}")
        background.add_task(run_model, asset)
        return {"asset_id": asset_id, "status": "processing"}

    @router.post("/{asset_id}/stride/{proposal_id}/review", status_code=201)
    def decide(asset_id: str, proposal_id: str, body: ReviewBody, who: Console) -> dict:
        if who.role != REVIEWER_ROLE:
            raise HTTPException(403, f"only the CISO may decide on a threat (your role: {who.role})")
        known(asset_id)
        note = body.note.strip()
        if not body.accept and len(note) < MIN_REASON:
            raise HTTPException(422, f"a rejection needs a reason of at least {MIN_REASON} characters")
        if len(note) > MAX_REASON:
            raise HTTPException(422, f"the reason is too long (at most {MAX_REASON} characters)")
        with store.lock:
            run = store.run(asset_id)
            proposal = run.proposals.get(proposal_id)
            if proposal is None:
                raise HTTPException(404, f"no threat {proposal_id} for {asset_id}")
            if proposal.status != "proposed":
                raise HTTPException(409, f"{proposal_id} is already {proposal.status}")
            decided = review(proposal, who.user, body.accept, note)
            # the audit entry is written first: if that fails, nothing changes
            audit.record(actor=who.user, role=who.role, action=f"stride.threat_{decided.status}", target=proposal_id,
                         reason=note or "accepted without a comment",
                         details={"asset_id": asset_id, "stride_category": proposal.stride_category,
                                  "proposed_by": proposal.proposed_by}, source="grc/stride")
            run.proposals[proposal_id] = decided
        return {"proposal_id": proposal_id} | asdict(decided)

    return router
