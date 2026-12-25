"""GRC API (A-02). Contract: contracts/openapi.json and docs/integration/CONTRACTS.md section 2.

    uvicorn --factory grc.api.app:app_from_env --port 8000      (run inside services/grc)

app_from_env needs GRC_DATABASE_URL (Postgres, role grc_svc), or GRC_STORE=memory to run without a database.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from grc.aar import load_slas, load_targets
from grc.api.aar import aar_router, require_console_key
from grc.api.bia import bia_router
from grc.api.breach import breach_router
from grc.api.conflicts import conflicts_router
from grc.api.drift import drift_router
from grc.api.mapping import mapping_router
from grc.api.optimizer import optimizer_router
from grc.api.proof import proof_router
from grc.api.regulations import default_llm, regulations_router
from grc.api.risks import risks_router
from grc.api.stride import stride_router
from grc.api.treatments import treatments_router
from grc.assets import load_register, profile_response
from grc.bia.scenarios import load_scenarios as load_bia_scenarios
from grc.breach import load_rules
from grc.csirt import load_matrix
from grc.ingest.registry import MemoryRegulationStore
from grc.intake import check_finding, check_incident, utc_now
from grc.mapping.conflicts import MemoryConflictStore, load_candidates
from grc.mapping.controls import load_controls
from grc.mapping.registry import MemoryMappingStore
from grc.proof import load_plans
from grc.proof_approval import MemoryProofStore
from grc.risk.live import LiveRisk
from grc.risk.scenarios import load_scenarios
from grc.risk.treatment import MemoryAuditor
from grc.risk.treatment_store import MemoryTreatmentStore
from grc.sarif import SarifError, sarif_to_findings
from grc.store import MemoryStore, StoreUnavailable
from grc.trace import build_trace

log = logging.getLogger("grc.api")

# Each caller has its own key (.env), so the log shows who sent each event (CONTRACTS.md section 2).
CALLER_KEYS = {"red": "RED_API_KEY", "blue": "BLUE_API_KEY"}


def identify_caller(request: Request, x_triad_key: str | None = Header(default=None)) -> str:
    """Which service sent this request: 'red' or 'blue', from its own key. 401 if no key matches.
    Keys are read on every request, so a changed .env needs no code change."""
    keys = {caller: os.environ[name] for caller, name in CALLER_KEYS.items() if os.environ.get(name)}
    if not keys:
        # A setup error, not a passing outage: 500 so no sender retries it. app_from_env() already refuses to
        # start without keys, so this only happens when create_app() is used directly.
        raise HTTPException(500, "GRC has no API keys configured (set RED_API_KEY and BLUE_API_KEY)")
    for caller, key in keys.items():
        # constant time (no timing hints); compared as bytes, so a non-ASCII key gives 401, not a 500
        if x_triad_key and hmac.compare_digest(x_triad_key.encode(), key.encode()):
            return caller
    log.warning("refused %s %s: missing or wrong X-TRIAD-Key", request.method, request.url.path)
    raise HTTPException(401, "missing or wrong X-TRIAD-Key")


def only(caller: str):
    """Dependency: the endpoint accepts one caller. Findings come from Red, incidents from Blue
    (CONTRACTS.md section 2), so a leaked Blue key cannot add findings and a Red key cannot add incidents."""

    def check(request: Request, who: str = Depends(identify_caller)) -> str:
        if who != caller:
            log.warning("refused %s %s: caller=%s may not use it", request.method, request.url.path, who)
            raise HTTPException(403, f"this key belongs to {who}; only {caller} may call this endpoint")
        log.info("caller=%s %s %s", who, request.method, request.url.path)
        return who

    return check


def has_nul(value: object) -> bool:
    """True if any text inside contains the NUL character. Postgres cannot store it in jsonb."""
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(has_nul(k) or has_nul(v) for k, v in value.items())
    if isinstance(value, list):
        return any(has_nul(v) for v in value)
    return False


def read_json(raw: bytes) -> tuple[object, list[str]]:
    """Parse a request body. On a problem, return (something safe to dead-letter, errors) instead of raising:
    a broken body must become 422 + dead-letter, never a 500 that loses the request."""
    try:
        body = json.loads(raw)
    except json.JSONDecodeError as error:
        return raw.decode("utf-8", "replace").replace("\x00", "\\u0000"), [f"<root>: not valid JSON ({error.msg})"]
    except ValueError:  # UnicodeDecodeError: the bytes are not UTF-8
        return raw.decode("utf-8", "replace").replace("\x00", "\\u0000"), ["<root>: body is not valid UTF-8"]
    if has_nul(body):
        return json.dumps(body), ["<root>: contains the NUL character (\\u0000), which cannot be stored"]
    return body, []


def check_keys() -> None:
    """Refuse to start with a key setup that cannot work (Omar's review of PR 71):
    no key at all would answer every POST with an error; equal keys would make every caller look like Red."""
    keys = {name: os.environ.get(name, "") for name in CALLER_KEYS.values()}
    if not any(keys.values()):
        raise RuntimeError("set RED_API_KEY and BLUE_API_KEY: without them GRC cannot accept findings or incidents")
    if keys["RED_API_KEY"] and keys["RED_API_KEY"] == keys["BLUE_API_KEY"]:
        raise RuntimeError("RED_API_KEY and BLUE_API_KEY must differ: GRC tells callers apart by their key")
    console_key = os.environ.get("GRC_API_KEY", "")
    if console_key and console_key in keys.values():
        raise RuntimeError("GRC_API_KEY must differ from RED_API_KEY and BLUE_API_KEY: it opens the GRC-internal "
                           "endpoints")
    for name, value in keys.items():
        if not value:
            log.warning("%s is empty: that service's POSTs will get 401", name)


def app_from_env() -> FastAPI:
    """Pick the store from the environment. No silent fallback: without a database the operator must say so."""
    # Without this, GRC's INFO lines (accepted, duplicate, caller=...) never reach the container log.
    logging.basicConfig(level=os.environ.get("GRC_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    check_keys()
    url = os.environ.get("GRC_DATABASE_URL")
    if url:
        from grc.ingest.pg_registry import PostgresRegulationStore
        from grc.mapping.pg_registry import PostgresMappingStore
        from grc.pg_proof_store import PostgresProofStore
        from grc.pg_store import PostgresStore  # imported here so tests without psycopg still run
        from grc.risk.pg_treatment_store import PostgresTreatmentStore
        from triad_common.audit_log import AuditLog

        risk_ids = [s["risk_id"] for s in load_scenarios()["scenarios"]]
        return create_app(store=PostgresStore(url), auditor=AuditLog(url),  # common.audit_log, hash chain
                          treatment_store=PostgresTreatmentStore(url, risk_ids), proof_store=PostgresProofStore(url),
                          regulation_store=PostgresRegulationStore(url), mapping_store=PostgresMappingStore(url))
    if os.environ.get("GRC_STORE") == "memory":
        log.warning("GRC_STORE=memory: findings, incidents and audit entries are lost when the service stops")
        return create_app(store=MemoryStore())
    raise RuntimeError("set GRC_DATABASE_URL, or GRC_STORE=memory to run without a database")


def create_app(register_path: Path | None = None, store=None, auditor=None, treatment_store=None,
               llm_factory=default_llm, regulation_store=None, proof_store=None,
               mapping_store=None, conflict_store=None) -> FastAPI:
    register = load_register(register_path)  # checked once at start: a bad register stops the service
    store = store or MemoryStore()
    regulation_store = regulation_store or MemoryRegulationStore()
    log.info("loaded %d assets (profile_version %s)", len(register["assets"]), register["profile_version"])

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        store.create_tables()  # CREATE ... IF NOT EXISTS: safe on every start
        regulation_store.create_tables()  # also marks uploads cut off by a restart as failed
        treatment_store.create_tables()  # adds a row for any new risk
        proof_store.create_tables()
        app.state.mapping_store.create_tables()  # also marks mapping runs cut off by a restart as failed
        log.info("live risk: replayed stored events, %d changes", live.replay(store.events()))  # A-06
        yield

    app = FastAPI(title="TRIAD GRC API", version="1.0.0", lifespan=lifespan)
    app.state.store = store
    app.state.regulation_store = regulation_store
    app.include_router(regulations_router(regulation_store, llm_factory))  # A-03 regulation upload
    # A-08 after-action review. Targets and SLAs are read once at start: a bad targets file stops the service.
    slas = load_slas()
    app.include_router(aar_router(store, register, load_targets(), slas))
    app.include_router(breach_router(store, register, load_rules(), load_matrix()))  # A-08 M12-03: clock, notice, CSIRT
    # A-10 CISO console: BIA, sites, SLA audit; A-07 what-if scenarios (a bad scenario file stops the service)
    app.include_router(bia_router(register, slas, load_bia_scenarios(register)))
    app.state.auditor = auditor or MemoryAuditor()
    scenarios = load_scenarios(register=register)
    live = app.state.live = LiveRisk(scenarios)  # A-06: inherent / residual risk from Red and Blue events
    if treatment_store is None:
        treatment_store = MemoryTreatmentStore([s["risk_id"] for s in scenarios["scenarios"]])
    app.state.treatment_store = treatment_store
    app.include_router(treatments_router(treatment_store, app.state.auditor))  # A-08 treatment + CISO sign-off
    controls = load_controls(register=register)   # A-12: a bad control or test plan file stops the service
    # A-04: map the checked obligations to controls (the model proposes, rules check; a draft for a human)
    app.state.mapping_store = mapping_store or MemoryMappingStore()
    app.include_router(mapping_router(regulation_store, app.state.mapping_store, controls, register, llm_factory,
                                      app.state.auditor))
    # A-04 / OQ-04: candidate conflicts between two regulations, shown with both quotes for a human to decide
    app.include_router(conflicts_router(regulation_store, load_candidates(), conflict_store or MemoryConflictStore()))
    proof_store = app.state.proof_store = proof_store or MemoryProofStore()
    app.include_router(proof_router(proof_store, store, controls, load_plans(controls), app.state.auditor))
    app.include_router(drift_router(store, controls))  # A-06 / M09-03: controls whose claim a verified attack broke
    app.include_router(risks_router(scenarios, treatment_store, live))  # A-10 / A-06 risk register for the console
    app.include_router(stride_router(register, llm_factory, app.state.auditor))  # A-05 STRIDE: CISO decides
    app.include_router(optimizer_router(scenarios, live))  # G-07 budget optimizer (safeguards file: see its docstring)

    @app.exception_handler(StoreUnavailable)
    async def store_unavailable(request: Request, error: StoreUnavailable) -> JSONResponse:
        """Database down: 503 + Retry-After, so the sender keeps the event and tries again (nothing is lost)."""
        log.error("503 %s %s: %s", request.method, request.url.path, error)
        return JSONResponse(status_code=503, headers={"Retry-After": "5"},
                            content={"status": "unavailable", "detail": [str(error)]})

    @app.get("/healthz")
    def healthz() -> dict:
        """For the Docker HEALTHCHECK. Checks the store too, so a lost database shows as unhealthy (503)."""
        store.ping()
        return {"status": "ok", "assets": len(register["assets"]), "store": type(store).__name__}

    @app.get("/api/v1/trace/{exercise_run_id}", dependencies=[Depends(require_console_key)])  # D-029, #104
    def get_trace(exercise_run_id: str) -> dict:
        """BONUS-3D: asset -> finding -> detection -> incident -> containment -> risk update -> decision.
        Console only: it holds Red's findings and Blue's detections, so Red and Blue get 403 (contract, #104)."""
        graph = build_trace(exercise_run_id, store.events(), register, scenarios, live.history, treatment_store.all())
        if graph is None:
            raise HTTPException(404, f"no finding or incident for {exercise_run_id}")
        return graph

    @app.get("/api/v1/assets/profile")
    def get_asset_profile(asset_id: str | None = None) -> dict:
        """API-01: asset criticality profiles for Red and Blue (SRS M01-02). Still open without a key: the console
        (services/console/console/data.py) reads it without one. Lock it with Depends(identify_caller) once the
        console sends a key."""
        body = profile_response(register, asset_id)
        log.info("served asset profile asset_id=%s (%d profiles)", asset_id or "*", len(body["profiles"]))
        return body

    def reject(path: str, errors: list[str], body: object) -> JSONResponse:
        """422 + dead-letter. 'detail' is the field the contract's Error schema requires."""
        store.save_dead_letter(path, errors, body)
        log.warning("REJECTED %s -> dead-letter: %s", path, "; ".join(errors))
        return JSONResponse(status_code=422, content={"status": "rejected", "detail": errors, "errors": errors})

    def save(envelope: dict) -> bool:
        envelope["received_time"] = utc_now()
        is_new = store.save_event(envelope)
        for change in live.on_event(envelope) if is_new else []:  # a duplicate never changes risk twice
            log.info("RISK %s %s %d -> %d: %s", change.risk_id, change.field, change.before, change.after,
                     change.reason)
        payload = envelope["payload"]
        log.info("%s %s %s event_id=%s from %s", "ACCEPTED" if is_new else "DUPLICATE", envelope["event_type"],
                 payload.get("finding_id") or payload.get("incident_id"), envelope["event_id"],
                 envelope["source_system"])
        return is_new

    @app.post("/api/v1/incidents", dependencies=[Depends(only("blue"))])
    async def post_incident(request: Request) -> JSONResponse:
        """API-04: incidents from Blue (SRS M01-05). 202 accepted | 202 duplicate | 422 rejected."""
        path = request.url.path
        body, errors = read_json(await request.body())
        if errors:
            return reject(path, errors, body)
        envelope, errors = check_incident(body)
        if errors:
            return reject(path, errors, body)
        status = "accepted" if save(envelope) else "duplicate"
        return JSONResponse(status_code=202, content={"status": status, "event_id": envelope["event_id"],
                                                      "incident_id": envelope["payload"]["incident_id"]})

    @app.post("/api/v1/findings", dependencies=[Depends(only("red"))])
    async def post_finding(request: Request) -> JSONResponse:
        """API-03: verified findings from Red (SRS M01-04): JSON finding, envelope or SARIF 2.1.0 log.
        202 accepted | 202 duplicate | 422 rejected (dead-lettered)."""
        path = request.url.path
        body, errors = read_json(await request.body())
        if errors:
            return reject(path, errors, body)

        if request.headers.get("content-type", "").startswith("application/sarif+json"):
            return post_sarif(path, body)

        envelope, errors = check_finding(body)
        if errors:
            return reject(path, errors, body)
        status = "accepted" if save(envelope) else "duplicate"
        return JSONResponse(status_code=202, content={"status": status, "event_id": envelope["event_id"],
                                                      "finding_id": envelope["payload"]["finding_id"]})

    def post_sarif(path: str, log_doc: object) -> JSONResponse:
        """One finding per SARIF result. All or nothing: one bad result rejects the whole log."""
        try:
            findings = sarif_to_findings(log_doc)
        except SarifError as error:
            return reject(path, [str(error)], log_doc)
        checked = [check_finding(f) for f in findings]
        errors = [f"results/{i}/{e}" for i, (_, errs) in enumerate(checked) for e in errs]
        if errors:
            return reject(path, errors, log_doc)
        new = [env["payload"]["finding_id"] for env, _ in checked if save(env)]
        return JSONResponse(status_code=202, content={
            "status": "accepted" if new else "duplicate",
            "accepted": len(new), "duplicates": len(checked) - len(new),
            "finding_ids": [env["payload"]["finding_id"] for env, _ in checked],
        })

    return app
