"""Y-06: Juice Shop auth helper parses the JWT and fails safely on a bad response."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web import juice_auth

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8080"


def tool(guard, handler):
    return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handler))


def test_login_returns_the_token(guard):
    def handle(request):
        assert request.url.path == juice_auth.LOGIN_PATH
        return httpx.Response(200, json={"authentication": {"token": "jwt-123", "bid": 1}})

    with tool(guard, handle) as http:
        assert juice_auth.login(http, BASE, "a@horusmart.lab", "pw") == "jwt-123"


@pytest.mark.parametrize("response", [
    httpx.Response(401, json={"error": "bad"}),
    httpx.Response(200, text="<html>"),
    httpx.Response(200, json={"authentication": {}}),
])
def test_login_returns_none_on_a_bad_response(guard, response):
    with tool(guard, lambda request: response) as http:
        assert juice_auth.login(http, BASE, "a@horusmart.lab", "pw") is None


def test_register_reports_success(guard):
    def handle(request):
        assert request.url.path.rstrip("/") == "/api/Users"
        return httpx.Response(201, json={"data": {"id": 1}})

    with tool(guard, handle) as http:
        assert juice_auth.register(http, BASE, "a@horusmart.lab", "pw") is True


def test_register_and_login_chains(guard):
    def handle(request):
        if request.url.path.rstrip("/") == "/api/Users":
            return httpx.Response(201, json={})
        return httpx.Response(200, json={"authentication": {"token": "jwt-xyz"}})

    with tool(guard, handle) as http:
        assert juice_auth.register_and_login(http, BASE, email="a@horusmart.lab") == "jwt-xyz"
