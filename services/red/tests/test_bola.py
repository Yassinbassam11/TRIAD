"""Y-07: BOLA on the Juice Shop basket endpoint -- register two accounts, the attacker reads
the victim's basket by ID, and the finding is kept only when the victim's own owner marker
comes back, not merely a 200."""

import json

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web.bola import run
from red.domains.web.juice_auth import LAB_PASSWORD
from red.scope import ScopeViolation

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8080"
ATTACKER = "attacker@horusmart.lab"
VICTIM = "victim@horusmart.lab"


class FakeJuiceShop:
    """Sequential account IDs double as basket IDs. `enforce_ownership=False` (the default)
    reproduces Juice Shop's bug: `/rest/basket/:id` returns whoever owns that ID, regardless
    of who is asking."""

    def __init__(self, *, enforce_ownership: bool = False, login_ok: bool = True):
        self.enforce_ownership = enforce_ownership
        self.login_ok = login_ok
        self.users: dict[str, dict] = {}
        self.tokens: dict[str, str] = {}
        self._next_id = 1

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.rstrip("/") == "/api/Users":
            body = json.loads(request.content)
            email = body["email"]
            self.users.setdefault(email, {"id": self._next_id, "password": body["password"]})
            if self.users[email]["id"] == self._next_id:
                self._next_id += 1
            return httpx.Response(201, json={"data": {"id": self.users[email]["id"]}})
        if path == "/rest/user/login":
            if not self.login_ok:
                return httpx.Response(401)
            body = json.loads(request.content)
            user = self.users.get(body["email"])
            if user is None or user["password"] != body["password"]:
                return httpx.Response(401)
            token = f"jwt-{user['id']}"
            self.tokens[token] = body["email"]
            return httpx.Response(200, json={"authentication": {"token": token, "bid": user["id"]}})
        if path.startswith("/rest/basket/"):
            token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            requester = self.tokens.get(token)
            if requester is None:
                return httpx.Response(401)
            basket_id = int(path.rsplit("/", 1)[-1])
            if self.enforce_ownership and self.users[requester]["id"] != basket_id:
                return httpx.Response(403)
            return httpx.Response(200, json={"status": "success", "data": {"id": basket_id, "UserId": basket_id}})
        return httpx.Response(404)


def tool(guard, app):
    return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(app))


def test_cross_account_basket_read_is_verified(guard):
    app = FakeJuiceShop()
    with tool(guard, app) as http:
        finding = run(http, base_url=BASE, attacker_email=ATTACKER, victim_email=VICTIM)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-639"
    assert finding.candidate.domain == "business_logic"
    victim_bid = app.users[VICTIM]["id"]
    assert str(victim_bid) in finding.proof.requests[-1]["path"]


def test_enforced_ownership_is_not_a_finding(guard):
    with tool(guard, FakeJuiceShop(enforce_ownership=True)) as http:
        assert run(http, base_url=BASE, attacker_email=ATTACKER, victim_email=VICTIM) is None


def test_login_failure_is_inconclusive_not_a_finding(guard, caplog):
    import logging

    with caplog.at_level(logging.INFO), tool(guard, FakeJuiceShop(login_ok=False)) as http:
        finding = run(http, base_url=BASE, attacker_email=ATTACKER, victim_email=VICTIM)
    assert finding is None
    assert "verdict=inconclusive" in caplog.text


def test_default_accounts_are_unique_across_runs(guard):
    app = FakeJuiceShop()
    with tool(guard, app) as http:
        finding = run(http, base_url=BASE)
    assert finding is not None
    assert len(app.users) == 2  # a distinct attacker and victim were registered


def test_out_of_scope_target_is_blocked(guard):
    with pytest.raises(ScopeViolation), tool(guard, FakeJuiceShop()) as http:
        run(http, base_url="http://example.com", attacker_email=ATTACKER, victim_email=VICTIM)


def test_lab_password_is_used_by_default():
    # Sanity check that the module reuses juice_auth's constant rather than its own.
    from red.domains.web import bola

    assert bola.LAB_PASSWORD == LAB_PASSWORD
