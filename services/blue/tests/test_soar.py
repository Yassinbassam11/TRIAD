"""H-07: guard, never-block list, dry-run, execute/verify/rollback, against fake OPNsense and FortiGate APIs."""

import json
from pathlib import Path

import httpx
import pytest
from blue.soar.base import BLOCK_TTL_MINUTES, Action, Denied, check, protected_from_profiles
from blue.soar.firewall import FortigateAdapter, OpnsenseAdapter
from blue.soar.runner import run, undo

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
PROFILES = json.loads((ROOT / "contracts/examples/valid/asset_profiles.json").read_text(encoding="utf-8"))["profiles"]
ATTACKER = "10.10.30.50"


class FakeOpnsense:
    """Keeps alias contents like OPNsense; `ignore_add` simulates a device that answers but does nothing."""

    def __init__(self, ignore_add=False, fail=False):
        self.aliases: dict[str, set[str]] = {"TRIAD_BLOCK": set(), "TRIAD_ISOLATE": set()}
        self.requests: list[str] = []
        self.ignore_add, self.fail = ignore_add, fail

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(f"{request.method} {request.url.path}")
        if self.fail:
            return httpx.Response(500, json={"status": "error"})
        verb, alias = request.url.path.split("/")[-2:]
        if verb == "list":
            return httpx.Response(200, json={"rows": [{"ip": ip} for ip in sorted(self.aliases[alias])]})
        address = json.loads(request.content)["address"]
        if verb == "add" and not self.ignore_add:
            self.aliases[alias].add(address)
        if verb == "delete":
            self.aliases[alias].discard(address)
        return httpx.Response(200, json={"status": "done"})


class FakeFortigate:
    def __init__(self):
        self.banned: dict[str, int] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer test-token"
        if request.method == "GET":
            return httpx.Response(200, json={"results": [{"ip_address": ip} for ip in self.banned]})
        body = json.loads(request.content)
        for ip in body["ip_addresses"]:
            if request.url.path.endswith("add_users"):
                self.banned[ip] = body["expiry"]
            else:
                self.banned.pop(ip, None)
        return httpx.Response(200, json={"status": "success"})


class MemoryLog:
    def __init__(self):
        self.rows: list[tuple[str, str, str]] = []

    def write(self, action, adapter, step, status, detail):
        self.rows.append((step, status, adapter))


def opnsense(fake):
    return OpnsenseAdapter("https://10.10.99.1", "key", "secret", transport=httpx.MockTransport(fake))


def block(target=ATTACKER, kind="block_ip"):
    return Action(kind=kind, target=target, reason="rule BRUTE-01 on incident INC-1", requested_by="policy-gate",
                  ttl_minutes=BLOCK_TTL_MINUTES if kind == "block_ip" else None)


# ---- guard (no device involved)
@pytest.mark.parametrize("target, why", [
    ("10.10.20.10", "never-block"),      # DC01
    ("10.10.20.1", "never-block"),       # gateway
    ("10.10.10.20", "never-block"),      # ModSecurity proxy in front of the web targets (SRS M07-03)
    ("10.10.99.2", "outside"),           # FortiGate management (lab-mgmt)
    ("10.10.99.10", "outside"),          # collector / platform (lab-mgmt)
    ("8.8.8.8", "outside"),
    ("not-an-ip", "not an IP"),
])
def test_guard_refuses_protected_and_outside_targets(target, why):
    with pytest.raises(Denied, match=why):
        check(block(target), opnsense(FakeOpnsense()))


@pytest.mark.parametrize("account", ["Administrator", "HORUSMART\\da_admin", "krbtgt", "a;Remove-Item", "x" * 21])
def test_guard_refuses_protected_or_odd_accounts(account):
    class AccountAdapter(OpnsenseAdapter):
        kinds = frozenset({"disable_account"})
    with pytest.raises(Denied):
        check(block(account, "disable_account"), AccountAdapter("https://10.10.99.1", "k", "s"))


def test_guard_needs_reason_and_matching_adapter():
    with pytest.raises(Denied, match="reason"):
        check(Action("block_ip", ATTACKER, reason=" ", requested_by="gate"), opnsense(FakeOpnsense()))
    with pytest.raises(Denied, match="cannot do isolate_host"):
        check(block(kind="isolate_host"), FortigateAdapter("https://10.10.99.2", "t"))


def test_grc_protected_assets_are_added_to_never_block():
    extra = protected_from_profiles(PROFILES)
    assert {"dc01", "10.10.20.10"} <= extra and "10.10.20.30" not in extra
    with pytest.raises(Denied):
        check(block("10.10.20.30"), opnsense(FakeOpnsense()), extra | {"10.10.20.30"})


def test_device_outside_the_lab_is_refused():
    with pytest.raises(ValueError, match="not a lab device"):
        OpnsenseAdapter("https://192.168.1.1", "k", "s")


# ---- runner
def test_dry_run_is_the_default_and_sends_nothing():
    fake, log = FakeOpnsense(), MemoryLog()
    outcome = run(block(), opnsense(fake), log)
    assert outcome.status == "dry_run" and fake.requests == []
    assert log.rows == [("plan", "dry_run", "opnsense")]


def test_denied_action_is_logged_and_sends_nothing():
    fake, log = FakeOpnsense(), MemoryLog()
    assert run(block("10.10.20.10"), opnsense(fake), log, dry_run=False).status == "denied"
    assert fake.requests == [] and log.rows == [("guard", "denied", "opnsense")]


def test_opnsense_block_then_rollback():
    fake, log = FakeOpnsense(), MemoryLog()
    adapter, action = opnsense(fake), block()
    assert run(action, adapter, log, dry_run=False).status == "contained"
    assert fake.aliases["TRIAD_BLOCK"] == {ATTACKER}
    assert undo(action, adapter, log).status == "rolled_back"
    assert fake.aliases["TRIAD_BLOCK"] == set()
    assert [s for s, _, _ in log.rows] == ["execute", "verify", "rollback"]


def test_opnsense_isolate_uses_its_own_alias():
    fake = FakeOpnsense()
    assert run(block("10.10.20.30", "isolate_host"), opnsense(fake), MemoryLog(), dry_run=False).status == "contained"
    assert fake.aliases == {"TRIAD_BLOCK": set(), "TRIAD_ISOLATE": {"10.10.20.30"}}


def test_unverified_change_is_rolled_back():
    log = MemoryLog()
    assert run(block(), opnsense(FakeOpnsense(ignore_add=True)), log, dry_run=False).status == "failed_containment"
    assert [(s, st) for s, st, _ in log.rows] == [
        ("execute", "running"), ("verify", "not_verified"), ("rollback", "failed_containment")]


def test_device_error_ends_as_failed_containment():
    log = MemoryLog()
    assert run(block(), opnsense(FakeOpnsense(fail=True)), log, dry_run=False).status == "failed_containment"
    assert ("execute", "error", "opnsense") in log.rows


def test_fortigate_quarantine_expires_and_rolls_back():
    fake = FakeFortigate()
    adapter = FortigateAdapter("https://10.10.99.2", "test-token", transport=httpx.MockTransport(fake))
    action = block()
    assert run(action, adapter, MemoryLog(), dry_run=False).status == "contained"
    assert fake.banned == {ATTACKER: 1800}                                   # 30 min (ARCHITECTURE 7.2)
    assert undo(action, adapter, MemoryLog()).status == "rolled_back" and fake.banned == {}
