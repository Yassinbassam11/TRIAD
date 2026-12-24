"""blue-gate: the policy gate as a service (O-05 part 2, D-031). Port 8000, only on the platform network.

    POST /internal/v1/proposals               Blue's own services ask: may we do this? (O-03, O-06)
    GET  /api/v1/approvals?status=pending     the queue of the SOC Analyst page (O-08)
    POST /api/v1/approvals/{decision_id}      a human approves or rejects (CONTRACTS.md section 2)
    GET  /healthz

- policy.decide() decides; this file only stores the decision and carries it out through blue-soar.
- Two callers, two keys in X-TRIAD-Key: BLUE_API_KEY may propose, BLUE_CONSOLE_KEY may list and answer. So the code
  that raises an alert can never approve its own action.
- Order for every action: store -> audit log -> blue-soar. Without the audit entry nothing is sent.
- If blue-soar did not take the request, no device was touched: the decision goes (back) to the queue, also when it
  was automatic. If the outcome is unknown, it is stored as `unknown` and never sent again by itself.
"""

import hmac
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import AliasChoices, BaseModel, Field

from blue.gate.policy import APPROVAL, AUTO, DENY, Decision, GateConfig, Proposal, decide
from blue.gate.soar_client import NotSent, OutcomeUnknown, SoarClient

log = logging.getLogger("blue.gate.api")
APPROVER_ROLE = "soc_analyst"
STATUS = {AUTO: "auto", APPROVAL: "pending", DENY: "denied"}
QUEUE_FIELDS = ("decision_id", "incident_id", "proposed_action", "target", "asset_id", "asset_tier", "confidence",
                "reason", "stale_context", "explanation")


class ProposalRequest(BaseModel):
    kind: Literal["block_ip", "isolate_host", "disable_account"]
    target: str = Field(min_length=1, max_length=64)
    asset_id: str | None = Field(default=None, max_length=64)
    asset_tier: int | None = Field(default=None, ge=1, le=4)
    stale_context: bool = True                    # a caller that does not know must not get an automatic action
    rule_confidence: float = Field(ge=0, le=1)
    ml_score: float | None = Field(default=None, ge=0, le=1)
    explanation: dict | None = None
    incident_id: str | None = Field(default=None, max_length=64)


class ApprovalRequest(BaseModel):
    # CONTRACTS.md calls this field `approver`, openapi.json `approved_by`: both are accepted until they agree.
    # The pattern is the audit log's rule for actor names.
    approver: str = Field(validation_alias=AliasChoices("approver", "approved_by"),
                          pattern=r"^[a-z0-9][a-z0-9._/-]{0,63}$")
    decision: Literal["approved", "rejected"]
    comment: str = Field(default="", max_length=1000)


@dataclass(frozen=True)
class Keys:
    blue: str = ""
    console: str = ""


def utc(moment: datetime | None) -> str | None:
    """UTC with milliseconds and Z (CONVENTIONS.md)."""
    if moment is None:
        return None
    return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def decision_from(row: dict) -> Decision:
    """The stored decision as the object the policy made, so to_action() applies the same rules after an approval."""
    proposal = Proposal(kind=row["proposed_action"], target=row["target"], asset_id=row["asset_id"],
                        asset_tier=row["asset_tier"], stale_context=row["stale_context"],
                        rule_confidence=row["confidence"], ml_score=None, explanation=row["explanation"],
                        incident_id=row["incident_id"])
    return Decision(APPROVAL, row["reason"], row["confidence"], proposal, decision_id=row["decision_id"])


def containment(row: dict) -> dict:
    return {"action_id": row["action_id"], "containment_status": row["containment_status"],
            "containment_detail": row["containment_detail"]}


def create_app(store, soar: SoarClient, assets, config: GateConfig, keys: Keys,
               audit: Callable[..., object]) -> FastAPI:
    """store: see store.PostgresDecisions. assets: soar.api.ProtectedAssets. audit: AuditLog.record."""
    app = FastAPI(title="TRIAD blue-gate")

    def only(expected: str, setting: str) -> Callable[..., None]:
        def check(x_triad_key: str | None = Header(default=None)) -> None:
            if not expected:
                raise HTTPException(503, f"{setting} is not set: blue-gate serves nobody here")
            if not x_triad_key or not hmac.compare_digest(x_triad_key.encode(), expected.encode()):
                raise HTTPException(401, "missing or wrong X-TRIAD-Key")
        return check

    blue_only = Depends(only(keys.blue, "BLUE_API_KEY"))
    console_only = Depends(only(keys.console, "BLUE_CONSOLE_KEY"))

    @app.exception_handler(psycopg.OperationalError)
    def database_down(_: Request, error: psycopg.OperationalError) -> JSONResponse:
        log.error("database unavailable: %s", error)
        return JSONResponse(status_code=503, content={"detail": "Blue database unavailable"})

    def write_audit(**entry) -> None:
        try:
            audit(source="blue/gate", **entry)
        except Exception as error:  # noqa: BLE001 - whatever the reason: not audited means not sent
            log.error("audit log refused the entry: %s", error)
            raise NotSent("the audit log could not be written") from error

    def audit_not_sent(decision_id: str, incident_id: str | None, why: Exception) -> None:
        """The log is append-only, so an approval that led to nothing gets a second line saying so."""
        try:
            write_audit(actor="policy-gate", role="service", action="gate.not_sent",
                        target=incident_id or decision_id, reason=str(why)[:500], details={"decision_id": decision_id})
        except NotSent:
            pass    # the audit log itself is down; write_audit has logged it

    def carry_out(row: dict, decision: Decision, approved_by: str | None = None) -> dict:
        """Send the action and store the result. Raises NotSent when no device was touched."""
        try:
            result = soar.run(decision.to_action(approved_by))
        except OutcomeUnknown as error:
            result = {"action_id": None, "status": "unknown",
                      "detail": f"{error}; it may have been applied: check blue.soar_actions"}
        log.info("%s sent: %s %s", row["decision_id"], result["status"], result["detail"])
        try:
            store.finish(row["decision_id"], result["action_id"], result["status"], result["detail"])
        except psycopg.Error:   # the device may already be changed: the caller must hear that, not "database down"
            log.exception("%s: result not stored: %s", row["decision_id"], result)
        return {**row, "action_id": result["action_id"], "containment_status": result["status"],
                "containment_detail": result["detail"]}

    def waiting(row: dict) -> dict:
        """The one queue entry for this action: a second alert on the same incident does not add a second card."""
        return store.same_pending(row["proposed_action"], row["target"], row["incident_id"]) or store.add(row)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/internal/v1/proposals", dependencies=[blue_only])
    def propose(request: ProposalRequest) -> dict:
        protected, state = assets.get()
        values = request.model_dump()
        values["stale_context"] = request.stale_context or state != "fresh"   # no fresh GRC list -> never automatic
        decision = decide(Proposal(**values), config, protected or set())
        new = {"decision_id": decision.decision_id, "status": STATUS[decision.decision],
               "incident_id": request.incident_id, "proposed_action": request.kind, "target": request.target,
               "asset_id": request.asset_id, "asset_tier": request.asset_tier, "confidence": decision.confidence,
               "reason": decision.reason, "stale_context": values["stale_context"],
               "explanation": request.explanation,
               "containment_status": "requested" if decision.decision == AUTO else None}
        if decision.decision == APPROVAL:
            row = waiting(new)
        else:
            row = store.add(new)
        if decision.decision == AUTO:
            try:
                write_audit(actor="policy-gate", role="service", action="gate.auto",
                            target=request.incident_id or decision.decision_id, reason=decision.reason,
                            details={"decision_id": decision.decision_id, "kind": request.kind,
                                     "target": request.target})
                row = carry_out(row, decision)
            except NotSent as error:
                log.warning("%s was automatic but not sent: %s", decision.decision_id, error)
                audit_not_sent(decision.decision_id, request.incident_id, error)
                row = store.to_pending(decision.decision_id, f"automatic action was not sent ({error}): needs a human")
        outcome = {"auto": AUTO, "denied": DENY}.get(row["status"], APPROVAL)
        final = Decision(outcome, row["reason"], row["confidence"], Proposal(**values),
                         decision_id=row["decision_id"])
        return {"decision_id": row["decision_id"], "decision": outcome, "reason": row["reason"],
                "confidence": row["confidence"], "gate": final.gate_field(), "approval": final.approval_field(),
                **containment(row)}

    @app.get("/api/v1/approvals", dependencies=[console_only])
    def approvals(status: Literal["pending", "approved", "rejected", "auto", "denied"] = "pending",
                  limit: int = Query(default=200, ge=1, le=1000)) -> list[dict]:
        """Oldest first."""
        return [{**{name: row[name] for name in QUEUE_FIELDS}, "created_at": utc(row["created_at"]),
                 "decided_by": row["decided_by"], "decided_at": utc(row["decided_at"]), **containment(row)}
                for row in store.listed(status, limit)]

    @app.post("/api/v1/approvals/{decision_id}", dependencies=[console_only])
    def answer(decision_id: str, request: ApprovalRequest, x_triad_user: str | None = Header(default=None),
               x_triad_role: str | None = Header(default=None)) -> dict:
        if x_triad_role != APPROVER_ROLE:
            raise HTTPException(403, f"only the role {APPROVER_ROLE} may answer")
        if x_triad_user != request.approver:
            raise HTTPException(403, "the approver is not the signed-in user")
        row = store.claim(decision_id, request.decision, request.approver, request.comment)
        if row is None:
            known = store.get(decision_id)
            if known is None:
                raise HTTPException(404, f"no decision {decision_id}")
            raise HTTPException(403, f"decision is not pending (it is {known['status']})")
        original_reason = row["reason"]
        try:
            write_audit(actor=request.approver, role=APPROVER_ROLE, action=f"gate.{request.decision}",
                        target=row["incident_id"] or decision_id, reason=request.comment,
                        details={"decision_id": decision_id, "kind": row["proposed_action"], "target": row["target"]})
            if request.decision == "approved":
                row = carry_out(row, decision_from(row), request.approver)
        except NotSent as error:
            store.to_pending(decision_id, original_reason)
            audit_not_sent(decision_id, row["incident_id"], error)
            raise HTTPException(503, f"nothing was done, the decision is still pending: {error}") from error
        return {"decision_id": decision_id, "decision": request.decision, "approved_by": request.approver,
                "approved_at": utc(row["decided_at"]), **containment(row)}

    return app


def app_from_env() -> FastAPI:
    """uvicorn --factory blue.gate.api:app_from_env. Needs BLUE_DATABASE_URL, BLUE_API_KEY, BLUE_CONSOLE_KEY,
    SOAR_API_KEY; GRC_BASE_URL for the protected assets."""
    from blue.gate.store import PostgresDecisions
    from blue.normalize.enrich import fetch_profiles
    from blue.soar.api import ProtectedAssets
    from triad_common.audit_log import AuditLog

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    env = os.environ
    keys = Keys(env.get("BLUE_API_KEY", ""), env.get("BLUE_CONSOLE_KEY", ""))
    if keys.blue and keys.blue == keys.console:
        raise RuntimeError("BLUE_API_KEY and BLUE_CONSOLE_KEY are equal: Blue could approve its own proposals")
    adapters = {"block_ip": env.get("GATE_BLOCK_ADAPTER") or "opnsense", "disable_account": "ad",
                "isolate_host": "linux"}
    soar = SoarClient(env.get("BLUE_SOAR_URL") or "http://blue-soar:8091", env.get("SOAR_API_KEY", ""), adapters)
    grc = env.get("GRC_BASE_URL", "http://grc-api:8000")
    url = env["BLUE_DATABASE_URL"]
    return create_app(PostgresDecisions(url), soar, ProtectedAssets(lambda: fetch_profiles(grc, keys.blue)),
                      GateConfig.from_env(), keys, AuditLog(url).record)
