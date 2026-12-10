"""Y-11: crAPI vehicle-location BOLA -- register two accounts, each adds a vehicle, the
attacker reads the victim's vehicle location by vehicleId, kept only when the victim's own
owner marker (carId) comes back, not merely a 200."""

import json
import logging

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web.token_checks import LOGIN_PATH, SIGNUP_PATH
from red.domains.web.vehicle_bola import ADD_VEHICLE_PATH, VEHICLES_PATH, run
from red.scope import ScopeViolation

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8081"
ATTACKER = "attacker@horusmart.lab"
VICTIM = "victim@horusmart.lab"


class FakeCrapi:
    """Sequential vehicle ids double as carId markers. `enforce_ownership=False` (the
    default) reproduces crAPI's documented BOLA: the location endpoint returns whichever
    vehicle the id names, regardless of who is asking."""

    def __init__(self, *, enforce_ownership: bool = False, login_ok: bool = True, add_vehicle_ok: bool = True):
        self.enforce_ownership = enforce_ownership
        self.login_ok = login_ok
        self.add_vehicle_ok = add_vehicle_ok
        self.users: dict[str, str] = {}  # email -> password
        self.tokens: dict[str, str] = {}  # token -> email
        self.vehicles: dict[str, str] = {}  # vehicle_id -> owner email
        self._next_id = 1

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == SIGNUP_PATH:
            body = json.loads(request.content)
            self.users[body["email"]] = body["password"]
            return httpx.Response(200, json={"status": 200})
        if path == LOGIN_PATH:
            if not self.login_ok:
                return httpx.Response(401)
            body = json.loads(request.content)
            if self.users.get(body["email"]) != body["password"]:
                return httpx.Response(401)
            token = f"tok-{body['email']}"
            self.tokens[token] = body["email"]
            return httpx.Response(200, json={"token": token})
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        requester = self.tokens.get(token)
        if requester is None:
            return httpx.Response(401)
        if path == ADD_VEHICLE_PATH:
            if not self.add_vehicle_ok:
                return httpx.Response(403)
            vehicle_id = f"uuid-{self._next_id}"
            self._next_id += 1
            self.vehicles[vehicle_id] = requester
            return httpx.Response(200, json={"status": 200})
        if path == VEHICLES_PATH:
            owned = [vid for vid, owner in self.vehicles.items() if owner == requester]
            return httpx.Response(200, json=[{"uuid": vid} for vid in owned])
        if path.startswith("/identity/api/v2/vehicle/") and path.endswith("/location"):
            vehicle_id = path.split("/")[-2]
            owner = self.vehicles.get(vehicle_id)
            if owner is None:
                return httpx.Response(404)
            if self.enforce_ownership and owner != requester:
                return httpx.Response(403)
            return httpx.Response(200, json={
                "carId": vehicle_id, "fullName": owner,
                "vehicleLocation": {"id": 1, "latitude": "1.0", "longitude": "1.0"},
            })
        return httpx.Response(404)


def tool(guard, app):
    return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(app))


def test_cross_account_location_read_is_verified(guard):
    app = FakeCrapi()
    with tool(guard, app) as http:
        finding = run(http, base_url=BASE, attacker_email=ATTACKER, victim_email=VICTIM)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-639"
    assert finding.candidate.domain == "business_logic"


def test_enforced_ownership_is_not_a_finding(guard):
    with tool(guard, FakeCrapi(enforce_ownership=True)) as http:
        assert run(http, base_url=BASE, attacker_email=ATTACKER, victim_email=VICTIM) is None


def test_login_failure_is_inconclusive_not_a_finding(guard, caplog):
    with caplog.at_level(logging.INFO), tool(guard, FakeCrapi(login_ok=False)) as http:
        finding = run(http, base_url=BASE, attacker_email=ATTACKER, victim_email=VICTIM)
    assert finding is None
    assert "verdict=inconclusive" in caplog.text


def test_add_vehicle_failure_is_inconclusive(guard):
    with tool(guard, FakeCrapi(add_vehicle_ok=False)) as http:
        assert run(http, base_url=BASE, attacker_email=ATTACKER, victim_email=VICTIM) is None


def test_out_of_scope_target_is_blocked(guard):
    with pytest.raises(ScopeViolation), tool(guard, FakeCrapi()) as http:
        run(http, base_url="http://example.com", attacker_email=ATTACKER, victim_email=VICTIM)
