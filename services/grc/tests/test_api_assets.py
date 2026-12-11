"""Tests for API-01 GET /api/v1/assets/profile (A-02, SRS M01-02)."""
from __future__ import annotations

import time

import pytest

pytest.importorskip("fastapi")  # FastAPI comes from services/grc/requirements.txt
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.assets import RegisterError  # noqa: E402
from grc.contracts import validate  # noqa: E402

client = TestClient(create_app())


@pytest.mark.unit
def test_all_profiles_match_the_contract():
    response = client.get("/api/v1/assets/profile")
    assert response.status_code == 200
    body = response.json()
    assert validate(body, "asset_profile_response.schema.json") == []
    assert len(body["profiles"]) == 8
    assert body["generated_at"].endswith("Z") and body["valid_until"] > body["generated_at"]


@pytest.mark.unit
def test_filter_by_asset_id():
    body = client.get("/api/v1/assets/profile", params={"asset_id": "AST-DC01"}).json()
    assert [p["asset_id"] for p in body["profiles"]] == ["AST-DC01"]
    assert body["profiles"][0]["protected"] is True


@pytest.mark.unit
def test_unknown_asset_id_gives_empty_list():
    response = client.get("/api/v1/assets/profile", params={"asset_id": "AST-NOPE"})
    assert response.status_code == 200
    assert response.json()["profiles"] == []


@pytest.mark.unit
def test_answers_in_under_500_ms():
    client.get("/api/v1/assets/profile")  # warm-up
    start = time.perf_counter()
    for _ in range(20):
        assert client.get("/api/v1/assets/profile").status_code == 200
    slowest_allowed = 0.5
    assert (time.perf_counter() - start) / 20 < slowest_allowed  # average of 20 calls (SRS M01-02)


@pytest.mark.unit
def test_bad_register_stops_the_service(tmp_path):
    bad = tmp_path / "assets.yaml"
    bad.write_text("profile_version: 1\nassets:\n  - asset_id: AST-X\n    criticality_tier: 9\n", encoding="utf-8")
    with pytest.raises(RegisterError, match="AST-X"):
        create_app(bad)
