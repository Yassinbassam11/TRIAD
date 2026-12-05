"""Y-07: checkout-without-address/payment on Juice Shop -- a finding only when the basket
genuinely held an item, checkout confirms an order, and the basket is actually cleared
afterward, not merely on a 200 from the checkout call."""

import json
import logging
import secrets

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web.juice_auth import LAB_PASSWORD
from red.domains.web.workflow_bypass import run
from red.scope import ScopeViolation

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8080"
EMAIL = "shopper@horusmart.lab"


class FakeJuiceShop:
    """`enforce_workflow=False` (the default) reproduces the bug: checkout succeeds and
    clears the basket with no prior address/payment step ever called. `enforce_workflow=True`
    rejects checkout outright, like a correctly enforced workflow would."""

    def __init__(self, *, enforce_workflow: bool = False, login_ok: bool = True, has_products: bool = True):
        self.enforce_workflow = enforce_workflow
        self.login_ok = login_ok
        self.has_products = has_products
        self.users: dict[str, dict] = {}
        self.tokens: dict[str, str] = {}
        self.baskets: dict[int, list] = {}
        self._next_id = 1

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.rstrip("/") == "/api/Users":
            body = json.loads(request.content)
            uid = self.users.setdefault(body["email"], {"id": self._next_id, "password": body["password"]})["id"]
            self.baskets.setdefault(uid, [])
            self._next_id += 1
            return httpx.Response(201, json={"data": {"id": uid}})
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
        if path == "/rest/products/search":
            products = [{"id": 1, "name": "Apple Juice", "price": 1.99}] if self.has_products else []
            return httpx.Response(200, json={"data": products})
        if path == "/api/BasketItems":
            body = json.loads(request.content)
            bid = body["BasketId"]
            self.baskets.setdefault(bid, []).append({"ProductId": body["ProductId"], "quantity": body["quantity"]})
            return httpx.Response(201, json={"data": {"id": len(self.baskets[bid]), **body}})
        if path.startswith("/rest/basket/") and path.endswith("/checkout"):
            bid = int(path.split("/")[-2])
            if self.enforce_workflow:
                return httpx.Response(400, json={"error": "address and payment are required"})
            self.baskets[bid] = []  # the order is finalized server-side; the basket empties out
            return httpx.Response(200, json={"orderConfirmation": f"order-{bid}-{secrets.token_hex(3)}"})
        if path.startswith("/rest/basket/"):
            bid = int(path.rsplit("/", 1)[-1])
            data = {"id": bid, "Products": self.baskets.get(bid, [])}
            return httpx.Response(200, json={"status": "success", "data": data})
        return httpx.Response(404)


def tool(guard, app):
    return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(app))


def test_checkout_without_address_or_payment_is_verified(guard):
    with tool(guard, FakeJuiceShop()) as http:
        finding = run(http, base_url=BASE, email=EMAIL)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-841"
    assert finding.candidate.domain == "business_logic"
    assert "checkout" in finding.proof.requests[1]["path"]


def test_enforced_workflow_is_not_a_finding(guard):
    with tool(guard, FakeJuiceShop(enforce_workflow=True)) as http:
        assert run(http, base_url=BASE, email=EMAIL) is None


def test_login_failure_is_inconclusive_not_a_finding(guard, caplog):
    with caplog.at_level(logging.INFO), tool(guard, FakeJuiceShop(login_ok=False)) as http:
        finding = run(http, base_url=BASE, email=EMAIL)
    assert finding is None
    assert "verdict=inconclusive" in caplog.text


def test_missing_product_is_inconclusive_not_a_finding(guard, caplog):
    with caplog.at_level(logging.INFO), tool(guard, FakeJuiceShop(has_products=False)) as http:
        finding = run(http, base_url=BASE, email=EMAIL)
    assert finding is None
    assert "verdict=inconclusive" in caplog.text


def test_lab_password_is_used_by_default():
    from red.domains.web import workflow_bypass

    assert workflow_bypass.LAB_PASSWORD == LAB_PASSWORD


def test_out_of_scope_target_is_blocked(guard):
    with pytest.raises(ScopeViolation), tool(guard, FakeJuiceShop()) as http:
        run(http, base_url="http://example.com", email=EMAIL)
