"""H-13: the relay between the gate and n8n, and the rules for the n8n flow (D-030). Fake gate and fake n8n."""

import json
import re
from pathlib import Path

import httpx
import pytest
import yaml
from blue.approval_flow.relay import Relay, app_from_env, create_app
from fastapi.testclient import TestClient

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
FLOW = json.loads((ROOT / "lab/n8n/approval.json").read_text(encoding="utf-8"))
ROW = {"decision_id": "DEC-1", "incident_id": "INC-1", "proposed_action": "block_ip", "target": "10.10.30.50",
       "asset_id": "AST-DC01", "asset_tier": 1, "confidence": 0.85, "reason": "asset tier 1 needs a human",
       "explanation": {"summary": "<b>user</b>", "rule_id": "WIN-SPRAY-001"}}
KEY = {"X-N8N-Key": "n8n-key"}


class World:
    """The gate and n8n behind one fake network."""

    def __init__(self):
        self.pending, self.to_gate, self.to_n8n, self.forms = [dict(ROW)], [], [], []
        self.gate_status, self.n8n_down = 200, False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "gate":
            assert request.headers["X-TRIAD-Key"] == "gate-key"
            if request.method == "GET":
                return httpx.Response(200, json=self.pending)
            self.to_gate.append((request.url.path, json.loads(request.content), dict(request.headers)))
            return httpx.Response(self.gate_status, json={"containment_status": "dry_run", "detail": "not pending"})
        assert "x-triad-key" not in request.headers     # the gate's key never goes to n8n
        if self.n8n_down:
            raise httpx.ConnectError("down")
        if request.url.path.startswith("/form-waiting/"):
            self.forms.append(request)
            return httpx.Response(401, text="who?", headers={"www-authenticate": "Basic", "x-powered-by": "n8n",
                                                              "content-security-policy": "sandbox"})
        assert request.headers["X-N8N-Key"] == "n8n-key"
        self.to_n8n.append(json.loads(request.content))
        return httpx.Response(200, json={"form_url": f"http://127.0.0.1:8095/form-waiting/{len(self.to_n8n)}?s=a&b=c"})


@pytest.fixture
def world():
    return World()


@pytest.fixture
def relay(world):
    return Relay("http://gate:8000", "gate-key", "http://n8n:5678/webhook/triad-approval", "n8n-key", "s.analyst", 10,
                 httpx.MockTransport(world))


@pytest.fixture
def client(relay):
    return TestClient(create_app(relay))


def answer(client, value, decision_id="DEC-1", headers=KEY, **more):
    return client.post("/internal/v1/answers", json={"decision_id": decision_id, "answer": value, **more},
                       headers=headers)


def test_a_pending_decision_is_sent_once_and_escaped(world, relay, client):
    relay.poll()
    relay.poll()
    assert len(world.to_n8n) == 1
    assert world.to_n8n[0]["summary"] == "&lt;b&gt;user&lt;/b&gt;"      # n8n shows it as HTML
    assert world.to_n8n[0]["timeout_minutes"] == 10
    assert "form-waiting/1?s=a&amp;b=c" in client.get("/").text


@pytest.mark.parametrize(("value", "decision", "approver"), [
    ("approve", "approved", "s.analyst"), ("reject", "rejected", "s.analyst"),
    ("timeout", "rejected", "approval-timeout")])
def test_answers_reach_the_gate(world, relay, client, value, decision, approver):
    relay.poll()
    response = answer(client, value, comment="seen")
    assert response.status_code == 200 and response.json()["decision"] == decision
    path, body, headers = world.to_gate[0]
    assert path == "/api/v1/approvals/DEC-1"
    assert (body["decision"], body["approver"]) == (decision, approver)
    assert (headers["x-triad-user"], headers["x-triad-role"]) == (approver, "soc_analyst")
    if value == "timeout":
        assert "no answer in 10 minutes" in body["comment"]
    assert answer(client, "approve").status_code == 409     # one answer only


def test_an_answer_needs_the_key_and_a_waiting_decision(world, relay, client):
    assert answer(client, "approve").status_code == 409     # never sent to n8n
    relay.poll()
    assert answer(client, "approve", headers={}).status_code == 401
    assert answer(client, "approve", headers={"X-N8N-Key": "x"}).status_code == 401
    assert answer(client, "maybe").status_code == 422
    assert answer(client, "approve", decision_id="DEC-2").status_code == 409
    world.pending = []                                      # answered on the SOC page
    relay.poll()
    assert answer(client, "approve").status_code == 409
    assert world.to_gate == []


def test_a_refusal_of_the_gate_is_passed_on_and_can_be_repeated(world, relay, client):
    relay.poll()
    world.gate_status = 503
    assert answer(client, "approve").status_code == 503
    world.gate_status = 200
    assert answer(client, "approve").status_code == 200


def test_n8n_down_leaves_the_decision_pending(world, relay, client):
    world.n8n_down = True
    with pytest.raises(httpx.ConnectError):
        relay.poll()
    assert relay.waiting == {} and world.to_gate == []
    assert client.get("/form-waiting/1").status_code == 502
    world.n8n_down = False
    relay.poll()
    assert list(relay.waiting) == ["DEC-1"]


def test_only_form_pages_of_n8n_can_be_opened(world, client):
    response = client.get("/form-waiting/12?signature=abc", headers={"Authorization": "Basic x", "Cookie": "a=b"})
    assert response.status_code == 401 and response.headers["www-authenticate"] == "Basic"
    assert "connect-src 'self'" in response.headers["content-security-policy"]
    assert "x-powered-by" not in response.headers
    assert str(world.forms[0].url) == "http://n8n:5678/form-waiting/12?signature=abc"
    assert world.forms[0].headers["authorization"] == "Basic x" and "cookie" not in world.forms[0].headers
    for path in ("abc", "1/other", "%2e%2e/webhook/triad-approval", "1%2f..%2f..%2frest"):
        assert client.get(f"/form-waiting/{path}").status_code == 404, path
    assert client.post("/form-waiting/1", content=b"x" * 20_001).status_code == 404
    assert len(world.forms) == 1


def test_equal_or_missing_keys_stop_the_start(monkeypatch):
    monkeypatch.setenv("BLUE_CONSOLE_KEY", "same")
    monkeypatch.setenv("APPROVAL_FORM_USER", "s.analyst")
    monkeypatch.delenv("N8N_RELAY_KEY", raising=False)
    with pytest.raises(RuntimeError, match="N8N_RELAY_KEY"):
        app_from_env()
    monkeypatch.setenv("N8N_RELAY_KEY", "same")
    with pytest.raises(RuntimeError, match="equal"):
        app_from_env()


def test_the_flow_only_carries_messages():
    """D-030: no decision nodes (IF, Switch, Code), no cloud nodes, one address, no secrets in the JSON."""
    assert sorted(node["type"].split(".")[-1] for node in FLOW["nodes"]) == [
        "httpRequest", "respondToWebhook", "wait", "webhook"]
    text = json.dumps(FLOW)
    assert re.findall(r"https?://[^/\"]+", text) == ["http://blue-approval-relay:8000"]
    for node in FLOW["nodes"]:
        for reference in node.get("credentials", {}).values():
            assert set(reference) == {"id", "name"}
    nodes = {node["name"]: node["parameters"] for node in FLOW["nodes"]}
    assert nodes["Approval request"]["authentication"] == "headerAuth"
    assert nodes["Wait for the analyst"]["incomingAuthentication"] == "basicAuth"
    assert nodes["Wait for the analyst"]["limitWaitTime"] is True


def test_compose_keeps_n8n_apart():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    n8n = compose["services"]["n8n"]
    assert "@sha256:" in n8n["image"] and n8n["networks"] == ["workflow"]
    assert compose["networks"]["workflow"]["internal"] is True
    assert "ports" not in n8n and "env_file" not in n8n     # no host port, and not the whole .env
    assert n8n["environment"]["N8N_DIAGNOSTICS_ENABLED"] == "false"
    assert compose["services"]["blue-approval-relay"]["ports"] == ["127.0.0.1:8095:8000"]
