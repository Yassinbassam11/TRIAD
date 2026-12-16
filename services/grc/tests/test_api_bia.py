"""Tests for GET /internal/v1/bia (A-10): the A-07 BIA checks, sites and SLA audit, served to the CISO console."""
from __future__ import annotations

import pytest
import yaml

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.assets import default_register_path  # noqa: E402

pytestmark = pytest.mark.unit
RED_KEY, GRC_KEY = "test-red-key", "test-grc-key"  # Red key set by conftest.py
CONSOLE = {"X-TRIAD-Key": GRC_KEY}


@pytest.fixture
def client(monkeypatch) -> TestClient:
    monkeypatch.setenv("GRC_API_KEY", GRC_KEY)
    return TestClient(create_app())


def test_only_the_console_key_may_read(client):
    assert client.get("/internal/v1/bia").status_code == 401
    assert client.get("/internal/v1/bia", headers={"X-TRIAD-Key": RED_KEY}).status_code == 403
    assert client.get("/internal/v1/bia", headers=CONSOLE).status_code == 200


def test_every_asset_has_its_numbers_rules_and_site(client):
    body = client.get("/internal/v1/bia", headers=CONSOLE).json()
    assert body["budget"] == "medium"
    shop = next(a for a in body["assets"] if a["asset_id"] == "AST-SHOP-WEB")
    assert (shop["rto_minutes"], shop["violations"]) == (120, [])
    # RTO 120 min needs a mirrored site (hot takes about 4 h): over a medium budget, so the CISO must decide
    assert (shop["site"]["site"], shop["site"]["within_budget"]) == ("mirrored", False)
    assert client.get("/internal/v1/bia?budget=high", headers=CONSOLE).json()["assets"][0]["site"]["within_budget"]


def test_bad_budget_is_refused(client):
    response = client.get("/internal/v1/bia?budget=huge", headers=CONSOLE)
    assert response.status_code == 422 and "low, medium, high" in response.json()["detail"]


def test_sla_findings_are_served(client):
    slas = {s["sla_id"]: s for s in client.get("/internal/v1/bia", headers=CONSOLE).json()["slas"]}
    assert slas["SLA-HOSTING"]["findings"] == []                     # the clear example
    assert slas["SLA-IT-SUPPORT"]["findings"]                        # the vague example
    assert {"clause_id", "kind", "message"} <= set(slas["SLA-IT-SUPPORT"]["findings"][0])


def test_a_bia_rule_violation_is_shown(monkeypatch, tmp_path):
    register = yaml.safe_load(default_register_path().read_text(encoding="utf-8"))
    shop = next(a for a in register["assets"] if a["asset_id"] == "AST-SHOP-WEB")
    shop["backup_interval_minutes"] = shop["rpo_minutes"] + 5        # breaks rule 2: backup interval <= RPO
    path = tmp_path / "assets.yaml"
    path.write_text(yaml.safe_dump(register), encoding="utf-8")
    monkeypatch.setenv("GRC_API_KEY", GRC_KEY)
    body = TestClient(create_app(register_path=path)).get("/internal/v1/bia", headers=CONSOLE).json()
    rules = [v["rule"] for a in body["assets"] if a["asset_id"] == "AST-SHOP-WEB" for v in a["violations"]]
    assert rules == ["BACKUP_WITHIN_RPO"]
