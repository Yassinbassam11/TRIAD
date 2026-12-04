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
