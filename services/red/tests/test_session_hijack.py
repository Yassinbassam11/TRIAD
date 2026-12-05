"""Y-06: session hijacking is a finding only when a second, independent client that never
logs in gains the victim's OWN access merely by replaying the victim's captured session
token -- not when the endpoint would have shown that data to anyone anyway."""

import json
import logging

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web.session import run_hijack
from red.scope import ScopeViolation

pytestmark = pytest.mark.unit

EMAIL = "victim@horusmart.lab"


class FakeApp:
    """Token-based auth, like real Juice Shop: `/login` issues a bearer token tied to the
    account, and `/me` honors that exact token from the Authorization header. `grant=False`
    simulates a login that reports success but never actually activates the token server-side.
    `open_page=True` simulates an endpoint that leaks the one registered account's data to
    anyone, token or not -- so replaying the token proves nothing new."""

    def __init__(self, *, login_ok: bool = True, grant: bool = True, open_page: bool = False):
        self.login_ok = login_ok
        self.grant = grant
        self.open_page = open_page
        self.tokens: dict[str, str] = {}
        self.last_login_email: str | None = None
        self.seen_tokens: list[str] = []  # every Authorization header value /me ever saw

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            if not self.login_ok:
                return httpx.Response(401)
            body = json.loads(request.content)
            email = body["email"]
            self.last_login_email = email
            token = f"jwt-{email}"
            if self.grant:
                self.tokens[token] = email
            return httpx.Response(200, json={"token": token})
        if request.url.path == "/me":
            auth = request.headers.get("authorization", "")
            bearer = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else None
            self.seen_tokens.append(bearer or "")
            email = self.tokens.get(bearer) if bearer else None
            if self.open_page:
                email = email or self.last_login_email
            return httpx.Response(200, json={"email": email} if email else {})
        return httpx.Response(404)


def _login(http, base_url, email):
    result = http.request("POST", base_url + "/login", json={"email": email})
    if result.status != 200:
        return None
    return json.loads(result.text)["token"]


def _run(guard, app, **options):
    def new_http():
        return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(app))

    options = {"protected_path": "/me", "login": _login, "email": EMAIL, **options}
    return run_hijack(new_http, **options)


def test_token_replayed_from_a_second_client_is_kept(guard):
    app = FakeApp()
    finding = _run(guard, app)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-294"
    assert finding.candidate.domain == "web_session"
    # /me is called three times: the victim's own check, then the second client's baseline
    # (no token) and its replay (the captured token).
    assert len(app.seen_tokens) == 3
    assert app.seen_tokens[1] == ""  # the second client's baseline carried no token at all


def test_the_captured_token_itself_never_appears_in_the_proof(guard):
    # The proof must be reproducible without re-publishing the live credential it is about.
    finding = _run(guard, FakeApp())
    token = f"jwt-{EMAIL}"
    assert token not in finding.proof.observed
    assert all(token not in str(entry) for entry in finding.proof.requests)


def test_login_failure_is_inconclusive_not_a_finding(guard, caplog):
    with caplog.at_level(logging.INFO):
        finding = _run(guard, FakeApp(login_ok=False))
    assert finding is None
    assert "verdict=inconclusive" in caplog.text


def test_a_token_that_never_actually_activates_is_inconclusive(guard, caplog):
    # Login reports success but the server never wires the token up -- nothing was captured.
    with caplog.at_level(logging.INFO):
        finding = _run(guard, FakeApp(grant=False))
    assert finding is None
    assert "verdict=inconclusive" in caplog.text


def test_an_endpoint_already_open_to_anyone_is_not_a_finding(guard):
    # The baseline (no token at all) already sees the victim's data: replaying the token proves nothing.
    assert _run(guard, FakeApp(open_page=True)) is None


def test_out_of_scope_target_is_blocked(guard):
    app = FakeApp()
    with pytest.raises(ScopeViolation):
        _run(guard, app, base_url="http://example.com")
