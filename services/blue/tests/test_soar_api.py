"""blue-soar service (H-07, D-031): the HTTP layer Omar's gate calls, against a fake OPNsense. No database."""

import pytest
from blue.soar.api import ProtectedAssets, Settings, create_app, default_ttl, is_contained
from blue.soar.base import BLOCK_TTL_MINUTES
from fastapi.testclient import TestClient
from test_soar import ATTACKER, FakeOpnsense, opnsense  # same fake device as the runner tests

pytestmark = pytest.mark.unit
KEY = {"X-SOAR-Key": "test-soar-key"}
DC01 = "10.10.20.10"
PROTECTED_HOST = "10.10.30.77"   # a lab-attack address that GRC marks protected in these tests


class StepsLog:
    """Like PostgresActionLog: write() every step, steps() reads them back in order."""

    def __init__(self):
        self.rows: list[dict] = []

    def write(self, action, adapter, step, status, detail):
        self.rows.append({"action_id": action.action_id, "step": step, "status": status, "kind": action.kind,
                          "target": action.target, "adapter": adapter, "requested_by": action.requested_by,
                          "reason": action.reason, "incident_id": action.incident_id, "detail": detail,
                          "expires_at": None, "logged_at": None})

    def steps(self, action_id):
        return [{k: v for k, v in r.items() if k != "action_id"} for r in self.rows if r["action_id"] == action_id]


def grc(protected=(PROTECTED_HOST,), down=False):
    def fetch():
        if down:
            raise ConnectionError("grc-api unreachable")
        return {"profiles": [{"hostname": "x", "ip_or_url": ip, "protected": True} for ip in protected]}
    return fetch


def client(allow_execute=True, fetch=None, api_key="test-soar-key", expire=None):
    fake, log = FakeOpnsense(), StepsLog()
    app = create_app({"opnsense": opnsense(fake)}, log, ProtectedAssets(fetch or grc()),
                     Settings(api_key=api_key, allow_execute=allow_execute, expire_seconds=1), expire=expire)
    return TestClient(app), fake, log


def body(**changes):
    return {"kind": "block_ip", "target": ATTACKER, "adapter": "opnsense", "requested_by": "policy-gate",
            "reason": "R-BRUTE-01 on INC-20261217-001", "incident_id": "INC-20261217-001", **changes}


def test_only_the_gate_with_the_key_is_served():
    c, fake, _ = client()
    assert c.post("/soar/v1/actions", json=body()).status_code == 401
    assert c.post("/soar/v1/actions", json=body(), headers={"X-SOAR-Key": "wrong"}).status_code == 401
    unset, _, _ = client(api_key="")
    assert unset.post("/soar/v1/actions", json=body(), headers=KEY).status_code == 503
    assert fake.requests == []


def test_dry_run_is_the_default_and_sends_nothing():
    c, fake, log = client()
    answer = c.post("/soar/v1/actions", json=body(), headers=KEY).json()
    assert (answer["status"], answer["dry_run"]) == ("dry_run", True)
    assert fake.requests == [] and [r["step"] for r in log.rows] == ["plan"]


def test_execute_needs_the_second_lock_on_the_service():
    c, fake, _ = client(allow_execute=False)
    answer = c.post("/soar/v1/actions", json=body(execute=True), headers=KEY).json()
    assert (answer["status"], answer["dry_run"]) == ("dry_run", True)
    assert "SOAR_ALLOW_EXECUTE" in answer["detail"] and fake.requests == []


def test_execute_contains_then_rollback_restores():
    c, fake, _ = client()
    answer = c.post("/soar/v1/actions", json=body(execute=True), headers=KEY).json()
    assert (answer["status"], answer["dry_run"], answer["protected_list"]) == ("contained", False, "fresh")
    assert ATTACKER in fake.aliases["TRIAD_BLOCK"]
    action_id = answer["action_id"]
    state = c.get(f"/soar/v1/actions/{action_id}", headers=KEY).json()
    assert state["contained"] is True and [s["step"] for s in state["steps"]] == ["execute", "verify"]
    undone = c.post(f"/soar/v1/actions/{action_id}/rollback", json={"requested_by": "analyst.sara",
                                                                     "reason": "false positive"}, headers=KEY)
    assert undone.json()["status"] == "rolled_back" and ATTACKER not in fake.aliases["TRIAD_BLOCK"]
    again = c.post(f"/soar/v1/actions/{action_id}/rollback", json={"requested_by": "a", "reason": "b"}, headers=KEY)
    assert again.status_code == 409


@pytest.mark.parametrize("target", [DC01, PROTECTED_HOST, "10.10.99.10", "8.8.8.8"])
def test_guard_denies_before_anything_is_sent(target):
    c, fake, _ = client()
    answer = c.post("/soar/v1/actions", json=body(target=target, execute=True), headers=KEY).json()
    assert answer["status"] == "denied" and fake.requests == []


def test_grc_list_never_loaded_means_no_device_change():
    c, fake, log = client(fetch=grc(down=True))
    answer = c.post("/soar/v1/actions", json=body(execute=True), headers=KEY).json()
    assert (answer["status"], answer["protected_list"]) == ("denied", "none") and fake.requests == []
    assert [(r["step"], r["status"]) for r in log.rows] == [("guard", "denied")]       # logged like any denial
    plan = c.post("/soar/v1/actions", json=body(), headers=KEY).json()
    assert plan["status"] == "dry_run"                                              # planning is still allowed


def test_grc_down_later_uses_the_last_list_and_says_so():
    state = {"down": False}

    def fetch():
        if state["down"]:
            raise ConnectionError("grc-api unreachable")
        return grc()()
    c, fake, _ = client(fetch=fetch)
    assert c.post("/soar/v1/actions", json=body(), headers=KEY).json()["protected_list"] == "fresh"
    state["down"] = True
    denied = c.post("/soar/v1/actions", json=body(target=PROTECTED_HOST, execute=True), headers=KEY).json()
    assert denied["status"] == "denied" and denied["protected_list"].startswith("stale since")


@pytest.mark.parametrize("change, code", [
    ({"adapter": "paloalto"}, 422), ({"kind": "shutdown_host"}, 422), ({"reason": ""}, 422),
    ({"ttl_minutes": 5000}, 422),
])
def test_bad_requests_are_refused(change, code):
    c, fake, _ = client()
    assert c.post("/soar/v1/actions", json=body(**change), headers=KEY).status_code == code
    assert fake.requests == []


def test_unknown_or_malformed_action_ids():
    c, _, _ = client()
    assert c.get("/soar/v1/actions/ACT-000000000000", headers=KEY).status_code == 404
    assert c.get("/soar/v1/actions/../../etc", headers=KEY).status_code in (404, 422)
    assert c.get("/soar/v1/actions/ACT-zz", headers=KEY).status_code == 422


def test_time_to_live_defaults():
    assert default_ttl("block_ip", None) == BLOCK_TTL_MINUTES
    assert default_ttl("isolate_host", None) is None and default_ttl("block_ip", 0) is None
    assert default_ttl("block_ip", 5) == 5


def test_is_contained_needs_contained_and_no_rollback():
    assert is_contained([{"step": "verify", "status": "contained"}])
    assert not is_contained([{"step": "verify", "status": "contained"}, {"step": "rollback", "status": "rolled_back"}])
    assert not is_contained([{"step": "plan", "status": "dry_run"}])


def test_expiry_runs_in_the_service():
    runs = []
    c, _, _ = client(expire=lambda: runs.append(1))
    with c:                                     # starts the lifespan, so the expiry loop runs once at start
        assert c.get("/healthz").json() == {"status": "ok", "adapters": ["opnsense"], "execute_enabled": True}
    assert runs
