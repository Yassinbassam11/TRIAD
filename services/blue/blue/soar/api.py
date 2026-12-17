"""blue-soar: the SOAR containment service (H-07, D-031). Omar's approval gate (O-05) calls it over HTTP.

    POST /soar/v1/actions                      run one action: guard -> dry-run | execute -> verify -> rollback
    POST /soar/v1/actions/{action_id}/rollback undo an action that is contained
    GET  /soar/v1/actions/{action_id}          every logged step of one action
    GET  /healthz                              configured adapters and whether execution is on

Same rules as the CLI (`python -m blue.soar`), the same runner and the same log (blue.soar_actions):
- The gate decides WHETHER to act (tiers, confidence, analyst approval). This service decides only whether the
  action is SAFE (base.check: lab networks, never-block list, never-disable accounts) and then does it.
- Two locks before a device is changed: the request says `execute: true`, AND this service runs with
  SOAR_ALLOW_EXECUTE=true. Otherwise it is a dry run that changes nothing. The default is off.
- GRC assets marked `protected` (API-01) are added to the never-block list. If GRC's list was never loaded, an
  execute request is denied; when GRC is down later, the last list is used and the reply says it is stale.
- Only callers with X-SOAR-Key = SOAR_API_KEY are served. The service publishes no port on the host.
- Blocks with a time to live are undone by the expiry loop every SOAR_EXPIRE_SECONDS (default 60).
- A denial is an answer (200, status "denied"), not an error: the gate shows the reason to the analyst.

Request and reply examples: docs/blue/SOAR_API.md.
"""

import asyncio
import hmac
import logging
import os
import re
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from blue.soar.base import BLOCK_TTL_MINUTES, KINDS, Action, Adapter, protected_from_profiles
from blue.soar.runner import Outcome, run, undo

log = logging.getLogger(__name__)
ACTION_ID = r"^ACT-[0-9a-f]{12}$"


class ActionRequest(BaseModel):
    kind: str = Field(description="block_ip | isolate_host | disable_account")
    target: str = Field(min_length=1, max_length=64, description="IP address, or account name for disable_account")
    adapter: str = Field(min_length=1, max_length=32, description="opnsense | fortigate | ad | linux")
    requested_by: str = Field(min_length=1, max_length=64, description="'policy-gate' or the approving analyst")
    reason: str = Field(min_length=1, max_length=500, description="rule ID, incident, approval note")
    incident_id: str | None = Field(default=None, max_length=64)
    ttl_minutes: int | None = Field(
        default=None, ge=0, le=1440,
        description=f"minutes until undone; block_ip default {BLOCK_TTL_MINUTES}, 0 = never")
    execute: bool = Field(default=False, description="false = dry run (plan only)")


class RollbackRequest(BaseModel):
    requested_by: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=500)


@dataclass(frozen=True)
class Settings:
    api_key: str = ""
    allow_execute: bool = False
    expire_seconds: int = 60

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(api_key=os.environ.get("SOAR_API_KEY", ""),
                   allow_execute=os.environ.get("SOAR_ALLOW_EXECUTE", "").strip().lower() == "true",
                   expire_seconds=int(os.environ.get("SOAR_EXPIRE_SECONDS") or 60))


class ProtectedAssets:
    """GRC's protected assets, cached. Never loaded -> None (fail closed for execute)."""

    def __init__(self, fetch: Callable[[], dict]):
        self.fetch, self.names, self.loaded_at, self.fresh = fetch, None, None, False

    def get(self) -> tuple[set[str] | None, str]:
        try:
            self.names = protected_from_profiles(self.fetch().get("profiles") or [])
            self.loaded_at, self.fresh = datetime.now(timezone.utc), True
        except Exception as error:  # noqa: BLE001 - any GRC failure means "use the last list"
            self.fresh = False
            log.warning("GRC asset profiles unavailable (%s): %s", type(error).__name__, error)
        if self.names is None:
            return None, "none"
        return self.names, "fresh" if self.fresh else f"stale since {self.loaded_at:%Y-%m-%dT%H:%M:%SZ}"


def default_ttl(kind: str, ttl: int | None) -> int | None:
    if ttl is not None:
        return ttl or None                     # 0 = never expires
    return BLOCK_TTL_MINUTES if kind == "block_ip" else None


def is_contained(steps: list[dict]) -> bool:
    """Contained and not yet rolled back (by a person, expiry or a failed verify)."""
    return any(s["status"] == "contained" for s in steps) and not any(s["step"] == "rollback" for s in steps)


def reply(outcome: Outcome, *, dry_run: bool, protected: str, note: str = "") -> dict:
    detail = f"{outcome.detail}; {note}" if note else outcome.detail
    return {"action_id": outcome.action_id, "status": outcome.status, "detail": detail, "dry_run": dry_run,
            "protected_list": protected}


def create_app(adapters: dict[str, Adapter], action_log, assets: ProtectedAssets, settings: Settings,
               expire: Callable[[], None] | None = None) -> FastAPI:
    """action_log: write(...) and steps(action_id), like runner.PostgresActionLog. expire: one expiry pass."""

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        task = None
        if expire and settings.expire_seconds > 0:
            async def loop():
                while True:
                    try:
                        await asyncio.to_thread(expire)
                    except Exception:  # noqa: BLE001 - keep the loop alive; the error is logged
                        log.exception("expiry pass failed")
                    await asyncio.sleep(settings.expire_seconds)
            task = asyncio.create_task(loop())
        yield
        if task:
            task.cancel()

    app = FastAPI(title="TRIAD blue-soar", lifespan=lifespan)

    def caller(x_soar_key: str | None = Header(default=None)) -> None:
        if not settings.api_key:
            raise HTTPException(503, "SOAR_API_KEY is not set: blue-soar serves nobody")
        if not x_soar_key or not hmac.compare_digest(x_soar_key.encode(), settings.api_key.encode()):
            raise HTTPException(401, "missing or wrong X-SOAR-Key")

    def adapter_for(name: str) -> Adapter:
        if name not in adapters:
            raise HTTPException(422, f"adapter {name!r} is not configured (configured: {sorted(adapters) or 'none'})")
        return adapters[name]

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "adapters": sorted(adapters), "execute_enabled": settings.allow_execute}

    @app.post("/soar/v1/actions", dependencies=[Depends(caller)])
    def act(request: ActionRequest) -> dict:
        if request.kind not in KINDS:
            raise HTTPException(422, f"kind must be one of {sorted(KINDS)}")
        adapter = adapter_for(request.adapter)
        action = Action(request.kind, request.target.strip(), reason=request.reason,
                        requested_by=request.requested_by, incident_id=request.incident_id,
                        ttl_minutes=default_ttl(request.kind, request.ttl_minutes))
        dry_run, note = True, ""
        if request.execute and not settings.allow_execute:
            note = "execution is switched off on this service (SOAR_ALLOW_EXECUTE), so this was a dry run"
        elif request.execute:
            dry_run = False
        protected, state = assets.get()
        if protected is None and not dry_run:
            detail = "GRC asset list was never loaded, so protected assets are unknown: refusing to change a device"
            action_log.write(action, adapter.name, "guard", "denied", detail)
            log.warning("%s denied: %s", action.action_id, detail)
            return {"action_id": action.action_id, "status": "denied", "detail": detail, "dry_run": False,
                    "protected_list": state}
        outcome = run(action, adapter, action_log, dry_run=dry_run, extra_protected=protected or set())
        return reply(outcome, dry_run=dry_run, protected=state, note=note)

    @app.post("/soar/v1/actions/{action_id}/rollback", dependencies=[Depends(caller)])
    def rollback(action_id: str, request: RollbackRequest) -> dict:
        steps = steps_of(action_id)
        if not is_contained(steps):
            raise HTTPException(409, f"{action_id} is not contained (never was, or already rolled back)")
        first = steps[0]
        action = Action(first["kind"], first["target"], reason=request.reason, requested_by=request.requested_by,
                        incident_id=first["incident_id"], action_id=action_id)
        return reply(undo(action, adapter_for(first["adapter"]), action_log), dry_run=False, protected="not used")

    @app.get("/soar/v1/actions/{action_id}", dependencies=[Depends(caller)])
    def status(action_id: str) -> dict:
        steps = steps_of(action_id)
        return {"action_id": action_id, "contained": is_contained(steps), "steps": steps}

    def steps_of(action_id: str) -> list[dict]:
        if not re.fullmatch(ACTION_ID, action_id):
            raise HTTPException(422, "action_id must look like ACT-<12 hex digits>")
        steps = action_log.steps(action_id)
        if not steps:
            raise HTTPException(404, f"no action {action_id}")
        return steps

    return app


def app_from_env() -> FastAPI:
    """uvicorn --factory blue.soar.api:app_from_env. Needs BLUE_DATABASE_URL; GRC_BASE_URL for protected assets."""
    from blue.normalize.enrich import fetch_profiles
    from blue.soar.__main__ import configured_adapters
    from blue.soar.expire import due_actions, expire
    from blue.soar.runner import PostgresActionLog

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = Settings.from_env()
    if not settings.api_key:
        log.warning("SOAR_API_KEY is empty: every request gets 503 until it is set")
    action_log, adapters = PostgresActionLog(), configured_adapters()
    grc, key = os.environ.get("GRC_BASE_URL", "http://grc-api:8000"), os.environ.get("BLUE_API_KEY", "")
    log.info("blue-soar: adapters=%s execute_enabled=%s", sorted(adapters), settings.allow_execute)
    return create_app(adapters, action_log, ProtectedAssets(lambda: fetch_profiles(grc, key)), settings,
                      expire=lambda: expire(due_actions(action_log.url), adapters, action_log))
