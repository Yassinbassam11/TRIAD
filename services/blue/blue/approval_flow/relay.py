"""blue-approval-relay (H-13, D-030): carries approval requests from the gate to n8n and the answers back.

    gate queue (O-05) -> relay -> n8n webhook -> form for the analyst -> relay -> POST /api/v1/approvals/{id}

- n8n only shows the form and waits. This code decides what an answer means: no answer in time is `rejected`.
- n8n never gets the gate's key. It has its own key, valid only here, and only for a decision that is waiting now.
- The approver is the account of the form's sign-in (APPROVAL_FORM_USER), never a name that n8n sends.
- n8n has no way out of its own network, so the browser opens the forms through this service (`/form-waiting/...`).
- If n8n or this service is down, the decision stays pending in the gate, so nothing is done.
"""

import hmac
import html
import logging
import os
import re
import threading
from typing import Literal

import httpx
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

log = logging.getLogger("blue.approval_flow")
ROLE = "soc_analyst"
TIMEOUT_ACTOR = "approval-timeout"      # the audit log must not say that a person rejected it
POLL_SECONDS = 3
FORM_PATH = re.compile(r"[0-9]+(/n8n-execution-status)?")      # nothing else of n8n can be reached from outside
FORM_MAX_BYTES = 20_000
TO_N8N = ("authorization", "content-type", "x-auth-token")
FROM_N8N = ("content-type", "www-authenticate")
# Our rules instead of n8n's: the page may talk to this service only, loads nothing from the internet (n8n's fonts
# come from Google) and cannot be put in a frame of another site.
FORM_CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class Answer(BaseModel):
    decision_id: str = Field(min_length=1, max_length=64)
    answer: Literal["approve", "reject", "timeout"]
    comment: str = Field(default="", max_length=500)


def request_body(row: dict, minutes: float) -> dict:
    """What the analyst sees. Escaped, because n8n shows it as HTML and parts of it come from attacker logs."""
    explanation = row.get("explanation") or {}
    shown = {"action": row["proposed_action"], "target": row["target"], "asset": row.get("asset_id") or "unknown",
             "tier": row.get("asset_tier") or "unknown", "confidence": row.get("confidence"),
             "reason": row.get("reason"), "rule": explanation.get("rule_id") or "-",
             "summary": explanation.get("summary") or "-", "incident": row.get("incident_id") or "-"}
    return {"decision_id": row["decision_id"], "timeout_minutes": minutes,
            **{name: html.escape(str(value))[:500] for name, value in shown.items()}}


class Relay:
    def __init__(self, gate_url: str, gate_key: str, n8n_url: str, n8n_key: str, approver: str, minutes: float,
                 transport: httpx.BaseTransport | None = None):
        self.gate_url, self.gate_key = gate_url.rstrip("/") + "/api/v1/approvals", gate_key
        self.n8n_url, self.n8n_key = n8n_url, n8n_key
        self.approver, self.minutes = approver, minutes
        self.http = httpx.Client(timeout=60, transport=transport)    # an approval waits for the device
        self.waiting: dict[str, str] = {}       # decision_id -> form URL

    def poll(self) -> None:
        """Send every new pending decision to n8n; forget the ones that were answered on the SOC page."""
        response = self.http.get(self.gate_url, params={"status": "pending"}, headers={"X-TRIAD-Key": self.gate_key})
        response.raise_for_status()
        pending = {row["decision_id"]: row for row in response.json()}
        self.waiting = {key: url for key, url in self.waiting.items() if key in pending}
        for decision_id, row in pending.items():
            if decision_id not in self.waiting:
                sent = self.http.post(self.n8n_url, json=request_body(row, self.minutes),
                                      headers={"X-N8N-Key": self.n8n_key})
                sent.raise_for_status()
                self.waiting[decision_id] = sent.json()["form_url"]
                log.info("%s waits for an answer: %s", decision_id, self.waiting[decision_id])

    def form(self, method: str, path: str, query: str, headers: dict, body: bytes) -> httpx.Response:
        url = httpx.URL(self.n8n_url).copy_with(path=f"/form-waiting/{path}", query=query.encode())
        return self.http.request(method, url, content=body, headers=headers)

    def answer(self, answer: Answer) -> dict:
        if answer.decision_id not in self.waiting:
            raise HTTPException(409, f"{answer.decision_id} is not waiting for an answer from n8n")
        if answer.answer == "timeout":
            approver, comment = TIMEOUT_ACTOR, f"no answer in {self.minutes:g} minutes: denied by default"
        else:
            approver, comment = self.approver, f"n8n form: {answer.comment}".strip()
        body = {"approver": approver, "comment": comment,
                "decision": "approved" if answer.answer == "approve" else "rejected"}
        headers = {"X-TRIAD-Key": self.gate_key, "X-TRIAD-User": approver, "X-TRIAD-Role": ROLE}
        try:
            response = self.http.post(f"{self.gate_url}/{answer.decision_id}", json=body, headers=headers)
            result = response.json()
        except (httpx.HTTPError, ValueError) as error:
            raise HTTPException(502, f"no usable answer from the gate ({type(error).__name__})") from error
        if response.is_error:
            raise HTTPException(response.status_code, f"the gate refused it: {result.get('detail')}")
        self.waiting.pop(answer.decision_id, None)
        log.info("%s %s by %s: %s", answer.decision_id, body["decision"], approver, result.get("containment_status"))
        return {"decision_id": answer.decision_id, "decision": body["decision"], "approver": approver,
                "containment_status": result.get("containment_status")}


def create_app(relay: Relay) -> FastAPI:
    app = FastAPI(title="TRIAD blue-approval-relay")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/", response_class=HTMLResponse)
    def waiting() -> str:
        """The links to the open forms. The form itself asks for the analyst's password."""
        links = [f'<li><a href="{html.escape(url)}">{html.escape(key)}</a></li>'
                 for key, url in relay.waiting.items()]
        return f"<title>Approvals</title><h1>Waiting approvals</h1><ul>{''.join(links) or '<li>none</li>'}</ul>"

    @app.api_route("/form-waiting/{path:path}", methods=["GET", "POST"])
    async def form(path: str, request: Request) -> Response:
        """Passes one form page to n8n and back. n8n checks the link's signature and the analyst's password."""
        body = await request.body()
        if not FORM_PATH.fullmatch(path) or len(body) > FORM_MAX_BYTES:
            raise HTTPException(404, "no such form")
        headers = {name: request.headers[name] for name in TO_N8N if name in request.headers}
        try:
            answer = await run_in_threadpool(relay.form, request.method, path, request.url.query, headers, body)
        except httpx.HTTPError as error:
            raise HTTPException(502, f"n8n does not answer ({type(error).__name__})") from error
        kept = {name: answer.headers[name] for name in FROM_N8N if name in answer.headers}
        return Response(answer.content, answer.status_code, {**kept, "content-security-policy": FORM_CSP})

    @app.post("/internal/v1/answers")
    def answers(answer: Answer, x_n8n_key: str = Header(default="")) -> dict:
        if not hmac.compare_digest(x_n8n_key.encode(), relay.n8n_key.encode()):
            raise HTTPException(401, "missing or wrong X-N8N-Key")
        return relay.answer(answer)

    return app


def poll_forever(relay: Relay, stop: threading.Event) -> None:
    while not stop.wait(POLL_SECONDS):
        try:
            relay.poll()
        except (httpx.HTTPError, ValueError, KeyError) as error:     # the decision stays pending: try again later
            log.warning("poll failed: %s: %s", type(error).__name__, error)


def app_from_env() -> FastAPI:
    """uvicorn --factory blue.approval_flow.relay:app_from_env"""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    env = os.environ
    names = ("BLUE_CONSOLE_KEY", "N8N_RELAY_KEY", "APPROVAL_FORM_USER")
    if missing := [name for name in names if not env.get(name)]:
        raise RuntimeError(f"not set in .env: {', '.join(missing)}")
    if env["N8N_RELAY_KEY"] == env["BLUE_CONSOLE_KEY"]:
        raise RuntimeError("N8N_RELAY_KEY and BLUE_CONSOLE_KEY are equal: n8n would hold the gate's key")
    relay = Relay(env.get("BLUE_GATE_URL") or "http://blue-gate:8000", env["BLUE_CONSOLE_KEY"],
                  env.get("N8N_FLOW_URL") or "http://n8n:5678/webhook/triad-approval", env["N8N_RELAY_KEY"],
                  env["APPROVAL_FORM_USER"], float(env.get("APPROVAL_TIMEOUT_MINUTES") or 10))
    threading.Thread(target=poll_forever, args=(relay, threading.Event()), daemon=True).start()
    return create_app(relay)
