"""Y-06: the SSRF engine logs in, then keeps a finding only when the listener confirms the fetch."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web.ssrf_oob import IMAGE_URL_PATH, run

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8080"


def _lab(handler):
    """A Juice Shop stand-in: register and login always succeed; `handler` does the rest."""

    def handle(request):
        path = request.url.path
        if path.rstrip("/") == "/api/Users":
            return httpx.Response(201, json={"data": {"id": 1}})
        if path == "/rest/user/login":
            return httpx.Response(200, json={"authentication": {"token": "jwt-123"}})
        return handler(request)

    return httpx.MockTransport(handle)


def test_run_logs_in_and_verifies_when_the_callback_fires(guard):
    seen = {}

    def rest(request):
        if request.url.path == IMAGE_URL_PATH:
            seen["body"] = request.content.decode()
            seen["auth"] = request.headers.get("authorization")
            return httpx.Response(200)
        if request.url.path == "/hits":
            token = request.url.params.get("token")
            return httpx.Response(200, json=[{"path": f"/ssrf/{token}", "query": ""}])
        return httpx.Response(404)

    with HttpTool(RUN_ID, guard=guard, inner=_lab(rest)) as http:
        finding = run(http, base_url=BASE)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-918"
    assert seen["auth"] == "Bearer jwt-123"          # the login step is actually used
    assert "172.30.0.50" in seen["body"]             # target gets the lab-internal address


def test_run_is_rejected_without_a_callback(guard):
    def rest(request):
        if request.url.path == "/hits":
            return httpx.Response(200, json=[])
        return httpx.Response(200)

    with HttpTool(RUN_ID, guard=guard, inner=_lab(rest)) as http:
        assert run(http, base_url=BASE) is None


# --- `path`/`field_name`/`auth_headers` parameters (2026-12-24, unseen-target follow-up):
# same idea as sqli_blind.py's `login`/`success_check`. Fake transport only, no real network.

def test_run_uses_a_custom_path_field_name_and_auth_headers(guard):
    seen = {}

    def rest(request):
        if request.url.path == "/vulnerabilities/fi/":
            seen["body"] = request.content.decode()
            seen["cookie"] = request.headers.get("cookie")
            return httpx.Response(200)
        if request.url.path == "/hits":
            token = request.url.params.get("token")
            return httpx.Response(200, json=[{"path": f"/ssrf/{token}", "query": ""}])
        return httpx.Response(404)

    def cookie_only(bearer):
        return {"Cookie": f"PHPSESSID={bearer}"} if bearer else {}

    with HttpTool(RUN_ID, guard=guard, inner=_lab(rest)) as http:
        finding = run(
            http, base_url=BASE, path="/vulnerabilities/fi/", field_name="page", auth_headers=cookie_only,
        )
    assert finding is not None
    assert "page=" in seen["body"]
    assert seen["cookie"] == "PHPSESSID=jwt-123"  # the custom auth_headers was used, not the default


def test_run_without_path_arguments_still_uses_juice_shops_own_endpoint(guard):
    """Byte-for-byte unchanged default: with no `path`/`field_name`/`auth_headers` arguments,
    `run()` still posts to Juice Shop's own profile-image endpoint the same way it always did."""
    seen = {}

    def rest(request):
        if request.url.path == IMAGE_URL_PATH:
            seen["body"] = request.content.decode()
            seen["auth"] = request.headers.get("authorization")
            return httpx.Response(200)
        if request.url.path == "/hits":
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    with HttpTool(RUN_ID, guard=guard, inner=_lab(rest)) as http:
        run(http, base_url=BASE)

    assert "imageUrl=" in seen["body"]
    assert seen["auth"] == "Bearer jwt-123"
