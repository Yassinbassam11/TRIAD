"""Y-06: session fixation is a finding only when the pre-login value gains access at login."""

import logging

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web.session import run
from red.scope import ScopeViolation

pytestmark = pytest.mark.unit

EMAIL = "victim@horusmart.lab"


def _sid(cookie_header: str) -> str:
    """The `sid` value from a Cookie header, which may carry other cookies too."""
    for part in cookie_header.split(";"):
        name, _, value = part.strip().partition("=")
        if name == "sid":
            return value
    return ""


class FakeApp:
    """Server-side sessions. `rotate` is the fix; the other flags break one step each."""

    def __init__(self, *, rotate=False, cookie=True, login_ok=True, grant=True, open_page=False):
        self.rotate, self.cookie, self.login_ok = rotate, cookie, login_ok
        self.grant, self.open_page = grant, open_page
        self.logged_in = set()
        self.login_cookie = None

    def __call__(self, request):
        sent = request.headers.get("cookie", "")
        if request.url.path == "/login":
            self.login_cookie = sent
            if not self.login_ok:
                return httpx.Response(401)
            session = "new-session" if self.rotate else _sid(sent)
            if self.grant:
                self.logged_in.add(session)
            return httpx.Response(200, headers={"Set-Cookie": f"sid={session}; Path=/"})
        if request.url.path == "/me":
            known = self.open_page or _sid(sent) in self.logged_in
            return httpx.Response(200, json={"email": EMAIL} if known else {})
        headers = [("Set-Cookie", "language=en; Path=/")]
        if self.cookie:
            headers.append(("Set-Cookie", "sid=old-session; Path=/; HttpOnly"))
        return httpx.Response(200, headers=headers)


def _login(http, base_url, email):
    return http.request("POST", base_url + "/login", json={"email": email}).status == 200


def _run(guard, app, **options):
    def new_http():
        return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(app))

    options = {"cookie_name": "sid", "protected_path": "/me", "login": _login, "email": EMAIL, **options}
    return run(new_http, **options)


def test_unrotated_session_that_gains_access_is_kept(guard):
    app = FakeApp()
    finding = _run(guard, app)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-384"
    assert "sid=old-session" in app.login_cookie  # the victim logged in holding the old value
    assert "old-session" not in finding.proof.observed + str(finding.proof.requests)


@pytest.mark.parametrize("app", [
    FakeApp(rotate=True),
    FakeApp(grant=False),       # cookie unchanged but it never gives access
    FakeApp(open_page=True),    # access already there before login proves nothing
    FakeApp(cookie=False),
    FakeApp(login_ok=False),
], ids=["rotated", "no-access", "access-before-login", "no-cookie", "login-failed"])
def test_unproven_fixation_is_dropped(guard, app):
    assert _run(guard, app) is None


def test_unchanged_non_session_cookie_is_dropped(guard):
    assert _run(guard, FakeApp(), cookie_name="language") is None


def test_missing_cookie_is_logged_as_inconclusive(guard, caplog):
    with caplog.at_level(logging.INFO):
        _run(guard, FakeApp(cookie=False))
    assert "verdict=inconclusive" in caplog.text


def test_out_of_scope_target_is_blocked(guard):
    app = FakeApp()
    with pytest.raises(ScopeViolation):
        _run(guard, app, base_url="http://example.com")
    assert app.login_cookie is None
