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
from red.domains.web.vehicle_bola import ADD_VEHICLE_PATH, MAILHOG_SEARCH_PATH, VEHICLES_PATH, run
from red.scope import ScopeViolation

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8081"
MAILHOG_SEARCH = "/mailhog" + MAILHOG_SEARCH_PATH
ATTACKER = "attacker@horusmart.lab"
VICTIM = "victim@horusmart.lab"


def _vin_for(n: int) -> str:
    """A 17-char VIN-shaped value (letters allowed), one per signup."""
    return f"LABVIN{n:011d}"


def _vehicle_mail(vin: str, pincode: str) -> str:
    """crAPI's "Welcome to crAPI" mail body, HTML and all, with the VIN split by a
    quoted-printable soft break so the parser's unwrap is exercised. The `#0000ff` font
    colour is a decoy: a naive "first digits after Pincode:" parser would read it, not the pin.
    """
    vin_wrapped = vin[:8] + "=\r\n" + vin[8:]
    return (
        "<p><font face='calibri' style='font-size:15px;color:#000;'>"
        "Your vehicle information is <b>VIN: </font>"
        f"<font face='calibri' font color='#0000ff'>{vin_wrapped}</font></b> and "
        f"<b>Pincode: <font face='calibri' font color='#0000ff'>{pincode}</font></b></p>"
    )


class FakeCrapi:
    """Sequential vehicle ids double as carId markers. `enforce_ownership=False` (the
    default) reproduces crAPI's documented BOLA: the location endpoint returns whichever
    vehicle the id names, regardless of who is asking.

    On signup each account is given its own VIN/pincode, mailed to it the way the real crAPI
    does; `add_vehicle` accepts only that account's own emailed pair, so a test only passes if
    the code reads the values back from the mail instead of sending a hard-coded example.
    `mail_vin`/`mail_pincode` override what the mail says, to model a mail the parser cannot use.
    """

    def __init__(
        self, *, enforce_ownership: bool = False, login_ok: bool = True, add_vehicle_ok: bool = True,
        send_mail: bool = True, mail_vin: str | None = None, mail_pincode: str | None = None,
    ):
        self.enforce_ownership = enforce_ownership
        self.login_ok = login_ok
        self.add_vehicle_ok = add_vehicle_ok
        self.send_mail = send_mail
        self.mail_vin = mail_vin
        self.mail_pincode = mail_pincode
        self.users: dict[str, str] = {}  # email -> password
        self.tokens: dict[str, str] = {}  # token -> email
        self.vehicles: dict[str, str] = {}  # vehicle_id -> owner email
        self.seeds: dict[str, tuple[str, str]] = {}  # email -> (vin, pincode) it must claim with
        self.mail: dict[str, str] = {}  # mailbox -> raw mail body
        self._next_id = 1

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == SIGNUP_PATH:
            body = json.loads(request.content)
            email = body["email"]
            self.users[email] = body["password"]
            vin, pincode = _vin_for(self._next_id), f"{(self._next_id * 7 + 13) % 10000:04d}"
            self._next_id += 1
            self.seeds[email] = (vin, pincode)
            if self.send_mail:
                self.mail[email.split("@", 1)[0]] = _vehicle_mail(
                    self.mail_vin or vin, self.mail_pincode or pincode
                )
            return httpx.Response(200, json={"status": 200})
        if path == MAILHOG_SEARCH:
            mailbox = request.url.params.get("query", "")
            raw = self.mail.get(mailbox)
            items = [{"Raw": {"Data": raw}}] if raw is not None else []
            return httpx.Response(200, json={"total": len(items), "count": len(items), "items": items})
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
            body = json.loads(request.content)
            if (body.get("vin"), body.get("pincode")) != self.seeds.get(requester):
                return httpx.Response(403, json={"message": "invalid vin or pincode"})  # the real 403 cause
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


def test_no_signup_mail_is_inconclusive_not_a_finding(guard, caplog):
    with caplog.at_level(logging.INFO), tool(guard, FakeCrapi(send_mail=False)) as http:
        finding = run(http, base_url=BASE, attacker_email=ATTACKER, victim_email=VICTIM)
    assert finding is None
    assert "verdict=inconclusive" in caplog.text


def test_emailed_values_that_the_instance_rejects_are_inconclusive(guard):
    """The mail is parseable but carries a VIN/pincode this instance will not accept (403)."""
    app = FakeCrapi(mail_vin="WRONGVIN123456789", mail_pincode="0001")
    with tool(guard, app) as http:
        assert run(http, base_url=BASE, attacker_email=ATTACKER, victim_email=VICTIM) is None


def test_seed_is_read_from_the_mail_ignoring_the_colour_decoy(guard):
    """`_seed_from_email` returns the real VIN/pincode, not the `#0000ff` font-colour digits,
    and rejoins a VIN split across a quoted-printable soft break."""
    from red.domains.web.vehicle_bola import _seed_from_email

    app = FakeCrapi()
    with tool(guard, app) as http:
        http.request("POST", BASE + SIGNUP_PATH, json={"email": ATTACKER, "password": "p"})
        seed = _seed_from_email(http, BASE + "/mailhog", ATTACKER)
    assert seed == app.seeds[ATTACKER]
    assert seed[1] != "0000"  # the decoy colour, not the pincode


def test_out_of_scope_target_is_blocked(guard):
    with pytest.raises(ScopeViolation), tool(guard, FakeCrapi()) as http:
        run(http, base_url="http://example.com", attacker_email=ATTACKER, victim_email=VICTIM)


def test_mailhog_lookup_stays_inside_the_scope_guard(guard):
    """An out-of-scope MailHog base must be refused before any request leaves."""
    with pytest.raises(ScopeViolation), tool(guard, FakeCrapi()) as http:
        run(http, base_url=BASE, mailhog_base="http://evil.example.com/mailhog",
            attacker_email=ATTACKER, victim_email=VICTIM)
