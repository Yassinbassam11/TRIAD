"""The trace holds findings, incidents and CISO decisions of a run, so the contract must not read as open:
it needs a key, and only the console key may read it (Red and Blue get 403)."""
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.contract
def test_the_trace_endpoint_needs_a_key_in_the_contract():
    spec = json.loads((ROOT / "contracts" / "openapi.json").read_text(encoding="utf-8"))
    trace = spec["paths"]["/api/v1/trace/{exercise_run_id}"]["get"]
    assert trace.get("security") == [{"TriadKey": []}]
    assert trace["responses"]["401"] == {"$ref": "#/components/responses/Unauthorized"}


@pytest.mark.contract
def test_the_trace_is_console_only_in_the_contract():
    spec = json.loads((ROOT / "contracts" / "openapi.json").read_text(encoding="utf-8"))
    trace = spec["paths"]["/api/v1/trace/{exercise_run_id}"]["get"]
    assert trace["responses"]["403"] == {"$ref": "#/components/responses/Forbidden"}
    assert "GRC_API_KEY" in trace["description"] and "Red and Blue" in trace["description"]
    assert "console only" in (ROOT / "docs" / "integration" / "CONTRACTS.md").read_text(encoding="utf-8")
