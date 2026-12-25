"""DVWA auth helper: parses its CSRF token and reads its real success/failure signal (the
`Location` header, not any word in the body -- see the 2026-12-24 unseen-target evidence)."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web import dvwa_auth

pytestmark = pytest.mark.unit

BASE = "http://172.30.0.60"
TOKEN = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"  # noqa: S105 - a CSRF token shape, not a password
TOKEN_HTML = f"<input type='hidden' name='user_token' value='{TOKEN}' />"


def tool(guard, handler):
    return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handler))


def test_login_succeeds_on_a_real_redirect_past_login(guard):
    def handle(request):
        if request.method == "GET":
            return httpx.Response(200, text=TOKEN_HTML)
        assert request.url.path == dvwa_auth.LOGIN_PATH
        return httpx.Response(302, headers={"location": "index.php"})

    with tool(guard, handle) as http:
        assert dvwa_auth.login(http, BASE) is True


def test_login_fails_when_dvwa_sends_it_back_to_login(guard):
    def handle(request):
        if request.method == "GET":
            return httpx.Response(200, text=TOKEN_HTML)
        return httpx.Response(302, headers={"location": "login.php"})

    with tool(guard, handle) as http:
        assert dvwa_auth.login(http, BASE, password="wrong") is False  # noqa: S106 - test fixture, not a real password


def test_login_fails_safely_with_no_token_on_the_page(guard):
    with tool(guard, lambda request: httpx.Response(200, text="<html>no token here</html>")) as http:
        assert dvwa_auth.login(http, BASE) is False


def test_set_security_low_posts_the_token_and_the_level(guard):
    posted = {}

    def handle(request):
        if request.method == "GET":
            return httpx.Response(200, text=TOKEN_HTML)
        posted.update(dict(x.split("=") for x in request.content.decode().split("&")))
        return httpx.Response(200, text="Security level set to low")

    with tool(guard, handle) as http:
        assert dvwa_auth.set_security_low(http, BASE) is True
    assert posted["security"] == "low"
    assert posted["user_token"] == TOKEN


def test_login_and_set_security_low_chains_both_steps(guard):
    calls = []

    def handle(request):
        calls.append(request.url.path)
        if request.method == "GET":
            return httpx.Response(200, text=TOKEN_HTML)
        if request.url.path == dvwa_auth.LOGIN_PATH:
            return httpx.Response(302, headers={"location": "index.php"})
        return httpx.Response(200, text="Security level set to low")

    with tool(guard, handle) as http:
        assert dvwa_auth.login_and_set_security_low(http, BASE) is True
    assert dvwa_auth.LOGIN_PATH in calls
    assert dvwa_auth.SECURITY_PATH in calls


def test_login_and_set_security_low_stops_if_login_fails(guard):
    def handle(request):
        if request.method == "GET":
            return httpx.Response(200, text=TOKEN_HTML)
        return httpx.Response(302, headers={"location": "login.php"})  # always fails

    with tool(guard, handle) as http:
        assert dvwa_auth.login_and_set_security_low(http, BASE) is False
