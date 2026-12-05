"""Y-07: weak JWT, token-in-URL and exposed management endpoint checks on crAPI -- each is a
finding only when the oracle's own cross-check (a refused baseline, the real account's own
claim, or a non-empty record list) actually lines up, not merely on an HTTP 2xx."""

import base64
import json
import logging

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web.token_checks import (
    DASHBOARD_PATH,
    LOGIN_PATH,
    MANAGEMENT_USERS_PATH,
    SIGNUP_PATH,
    check_exposed_management_endpoint,
    check_token_in_url,
    check_weak_jwt,
    run,
)
from red.scope import ScopeViolation

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8081"
EMAIL = "shopper@horusmart.lab"


def _b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode("ascii")


def _decode_segment(segment: str) -> dict:
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


def _make_token(email: str, role: str = "ROLE_USER") -> str:
    header = _b64url({"alg": "HS256", "typ": "JWT"})
    payload = _b64url({"email": email, "role": role, "sub": email})
    return f"{header}.{payload}.sig"


class FakeCrapi:
    """Three independent knobs, each defaulting to the vulnerable behaviour so a single
    default instance reproduces all three bugs at once."""

    def __init__(
        self, *, alg_none_vulnerable: bool = True, token_in_url_vulnerable: bool = True,
        bfla_vulnerable: bool = True, login_ok: bool = True, signup_role: str = "ROLE_USER",
    ):
        self.alg_none_vulnerable = alg_none_vulnerable
        self.token_in_url_vulnerable = token_in_url_vulnerable
        self.bfla_vulnerable = bfla_vulnerable
        self.login_ok = login_ok
        self.signup_role = signup_role
        self.users: dict[str, dict] = {}
        self.issued_tokens: dict[str, str] = {}

    def _bearer_from(self, request: httpx.Request) -> str | None:
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            return auth.removeprefix("Bearer ")
        if self.token_in_url_vulnerable:
            return request.url.params.get("token")
        return None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == SIGNUP_PATH:
            body = json.loads(request.content)
            self.users.setdefault(body["email"], {"password": body["password"], "role": self.signup_role})
            return httpx.Response(200, json={"message": "User created", "status": 200})
        if path == LOGIN_PATH:
            if not self.login_ok:
                return httpx.Response(401)
            body = json.loads(request.content)
            user = self.users.get(body["email"])
            if user is None or user["password"] != body["password"]:
                return httpx.Response(401)
            token = _make_token(body["email"], user["role"])
            self.issued_tokens[token] = body["email"]
            return httpx.Response(200, json={"token": token, "type": "Bearer", "role": user["role"]})
        if path == DASHBOARD_PATH:
            return self._dashboard(request)
        if path == MANAGEMENT_USERS_PATH:
            return self._management_users(request)
        return httpx.Response(404)

    def _dashboard(self, request: httpx.Request) -> httpx.Response:
        token = self._bearer_from(request)
        if not token:
            return httpx.Response(401)
        try:
            header = _decode_segment(token.split(".")[0])
            claims = _decode_segment(token.split(".")[1])
        except (ValueError, IndexError):
            return httpx.Response(401)
        if header.get("alg") == "none":
            if not self.alg_none_vulnerable:
                return httpx.Response(401)
        elif token not in self.issued_tokens:
            return httpx.Response(401)
        email = claims.get("email")
        if email not in self.users:
            return httpx.Response(401)
        return httpx.Response(200, json={
            "id": 1, "name": "lab-user", "email": email, "number": "0", "role": self.users[email]["role"],
            "available_credit": 0, "video_id": 0, "video_name": None, "video_url": None, "picture_url": None,
        })

    def _management_users(self, request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        token = auth.removeprefix("Bearer ") if auth.startswith("Bearer ") else None
        if not token or token not in self.issued_tokens:
            return httpx.Response(401)
        role = self.users[self.issued_tokens[token]]["role"]
        if role != "ROLE_ADMIN" and not self.bfla_vulnerable:
            return httpx.Response(403)
        users = [
            {"user": {"email": "a@horusmart.lab", "number": "1"}, "available_credit": 0},
            {"user": {"email": "b@horusmart.lab", "number": "2"}, "available_credit": 0},
        ]
        return httpx.Response(200, json={"users": users})


def tool(guard, app):
    return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(app))


# ---- weak JWT (alg=none) ----------------------------------------------------------------

def test_alg_none_forgery_is_verified(guard):
    with tool(guard, FakeCrapi()) as http:
        finding = check_weak_jwt(http, base_url=BASE, email=EMAIL)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-347"
    assert finding.candidate.domain == "business_logic"


def test_alg_none_rejected_is_not_a_finding(guard):
    with tool(guard, FakeCrapi(alg_none_vulnerable=False)) as http:
        assert check_weak_jwt(http, base_url=BASE, email=EMAIL) is None


def test_weak_jwt_login_failure_is_inconclusive(guard, caplog):
    with caplog.at_level(logging.INFO), tool(guard, FakeCrapi(login_ok=False)) as http:
        finding = check_weak_jwt(http, base_url=BASE, email=EMAIL)
    assert finding is None
    assert "verdict=inconclusive" in caplog.text


# ---- token in URL -------------------------------------------------------------------------

def test_token_in_query_string_is_verified(guard):
    with tool(guard, FakeCrapi()) as http:
        finding = check_token_in_url(http, base_url=BASE, email=EMAIL)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-598"


def test_token_in_query_string_rejected_is_not_a_finding(guard):
    with tool(guard, FakeCrapi(token_in_url_vulnerable=False)) as http:
        assert check_token_in_url(http, base_url=BASE, email=EMAIL) is None


# ---- exposed management endpoint (BFLA) ---------------------------------------------------

def test_ordinary_account_reading_the_management_endpoint_is_verified(guard):
    with tool(guard, FakeCrapi()) as http:
        finding = check_exposed_management_endpoint(http, base_url=BASE, email=EMAIL)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-285"
    assert "role='ROLE_USER'" in finding.proof.requests[0]["note"]


def test_role_restricted_management_endpoint_is_not_a_finding(guard):
    with tool(guard, FakeCrapi(bfla_vulnerable=False)) as http:
        assert check_exposed_management_endpoint(http, base_url=BASE, email=EMAIL) is None


def test_an_account_that_is_actually_admin_cannot_prove_bfla(guard, caplog):
    # Nothing is wrong here: an admin account reading an admin endpoint is expected, so the
    # check must not claim this as a finding even though the endpoint happily returns data.
    with caplog.at_level(logging.INFO), tool(guard, FakeCrapi(signup_role="ROLE_ADMIN")) as http:
        finding = check_exposed_management_endpoint(http, base_url=BASE, email=EMAIL)
    assert finding is None
    assert "verdict=inconclusive" in caplog.text


# ---- run() combines all three --------------------------------------------------------------

def test_run_returns_all_three_findings_when_everything_is_vulnerable(guard):
    with tool(guard, FakeCrapi()) as http:
        findings = run(http, base_url=BASE)
    assert {f.candidate.cwe_id for f in findings} == {"CWE-347", "CWE-598", "CWE-285"}


def test_run_returns_nothing_when_everything_is_fixed(guard):
    app = FakeCrapi(alg_none_vulnerable=False, token_in_url_vulnerable=False, bfla_vulnerable=False)
    with tool(guard, app) as http:
        assert run(http, base_url=BASE) == []


def test_out_of_scope_target_is_blocked(guard):
    with pytest.raises(ScopeViolation), tool(guard, FakeCrapi()) as http:
        check_weak_jwt(http, base_url="http://example.com", email=EMAIL)
