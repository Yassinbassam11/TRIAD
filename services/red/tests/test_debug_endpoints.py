"""Y-15: generalized debug/privileged-endpoint search on crAPI (SRS M02-05)."""

import base64
import json

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web.token_checks import (
    DEBUG_ENDPOINT_CANDIDATES,
    LOGIN_PATH,
    SIGNUP_PATH,
    check_debug_endpoints,
)

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8081"


def _b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode("ascii")


def _token(email: str) -> str:
    return f"{_b64url({'alg': 'HS256'})}.{_b64url({'email': email, 'role': 'ROLE_USER'})}.sig"


class FakeApp:
    """An ordinary account; one candidate path leaks records, the others are locked down."""

    def __init__(self, *, leaky_path: str | None = None):
        self.leaky_path = leaky_path
        self.users: dict[str, str] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == SIGNUP_PATH:
            body = json.loads(request.content)
            self.users[body["email"]] = body["password"]
            return httpx.Response(200, json={"status": 200})
        if path == LOGIN_PATH:
            body = json.loads(request.content)
            if body["email"] not in self.users:
                return httpx.Response(401)
            return httpx.Response(200, json={"token": _token(body["email"])})
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            return httpx.Response(401)
        if path == self.leaky_path:
            return httpx.Response(200, json={"reports": [{"id": 1}, {"id": 2}]})
        return httpx.Response(403)


def tool(guard, app):
    return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(app))


def test_candidate_paths_are_literal_get_paths_copied_from_the_real_spec():
    assert all("{" not in path for path in DEBUG_ENDPOINT_CANDIDATES)
    assert "/workshop/api/mechanic/mechanic_report" in DEBUG_ENDPOINT_CANDIDATES


def test_a_leaky_candidate_path_is_verified(guard):
    app = FakeApp(leaky_path="/workshop/api/mechanic/mechanic_report")
    with tool(guard, app) as http:
        findings = check_debug_endpoints(http, base_url=BASE)
    assert len(findings) == 1
    assert findings[0].candidate.target.endswith("/workshop/api/mechanic/mechanic_report")
    assert findings[0].candidate.cwe_id == "CWE-285"


def test_no_leaky_path_returns_no_findings(guard):
    app = FakeApp(leaky_path=None)
    with tool(guard, app) as http:
        assert check_debug_endpoints(http, base_url=BASE) == []


def test_a_login_failure_returns_no_findings_not_an_exception(guard):
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    with tool(guard, handle) as http:
        assert check_debug_endpoints(http, base_url=BASE) == []
