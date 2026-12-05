"""Y-07: basket quantity tampering on Juice Shop -- a negative quantity is a finding only
when the server both accepts it and stores it unchanged, not merely on a 2xx response."""

import json
import logging

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web.juice_auth import LAB_PASSWORD
from red.domains.web.param_tampering import TAMPERED_QUANTITY, VALID_QUANTITY, run
from red.scope import ScopeViolation

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8080"
EMAIL = "shopper@horusmart.lab"
PRODUCT_ID = 1
PRICE = 1.99


class FakeJuiceShop:
    """`enforce_quantity=False` (the default) reproduces the bug: `/api/BasketItems` stores
    whatever quantity it is sent. `enforce_quantity=True` rejects anything below 1, like a
    correctly validated server would."""

    def __init__(self, *, enforce_quantity: bool = False, login_ok: bool = True, has_products: bool = True):
        self.enforce_quantity = enforce_quantity
        self.login_ok = login_ok
        self.has_products = has_products
        self.users: dict[str, dict] = {}
        self.tokens: dict[str, str] = {}
        self._next_id = 1

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.rstrip("/") == "/api/Users":
            body = json.loads(request.content)
            self.users.setdefault(body["email"], {"id": self._next_id, "password": body["password"]})
            self._next_id += 1
            return httpx.Response(201, json={"data": {"id": self.users[body["email"]]["id"]}})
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
            products = [{"id": PRODUCT_ID, "name": "Apple Juice", "price": PRICE}] if self.has_products else []
            return httpx.Response(200, json={"data": products})
        if path == "/api/BasketItems":
            if request.headers.get("authorization", "") not in {f"Bearer {t}" for t in self.tokens}:
                return httpx.Response(401)
            body = json.loads(request.content)
            quantity = body["quantity"]
            if self.enforce_quantity and quantity < 1:
                return httpx.Response(400, json={"error": "quantity must be at least 1"})
            return httpx.Response(201, json={"data": {
                "id": 1, "ProductId": body["ProductId"], "BasketId": body["BasketId"], "quantity": quantity,
            }})
        return httpx.Response(404)


def tool(guard, app):
    return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(app))


def test_unvalidated_negative_quantity_is_verified(guard):
    with tool(guard, FakeJuiceShop()) as http:
        finding = run(http, base_url=BASE, email=EMAIL)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-840"
    assert finding.candidate.domain == "business_logic"
    assert str(TAMPERED_QUANTITY) in finding.proof.requests[-1]["note"]


def test_server_side_validation_is_not_a_finding(guard):
    with tool(guard, FakeJuiceShop(enforce_quantity=True)) as http:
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


def test_default_tampered_quantity_breaks_the_valid_minimum():
    assert TAMPERED_QUANTITY < VALID_QUANTITY


def test_lab_password_is_used_by_default():
    from red.domains.web import param_tampering

    assert param_tampering.LAB_PASSWORD == LAB_PASSWORD


def test_out_of_scope_target_is_blocked(guard):
    with pytest.raises(ScopeViolation), tool(guard, FakeJuiceShop()) as http:
        run(http, base_url="http://example.com", email=EMAIL)
