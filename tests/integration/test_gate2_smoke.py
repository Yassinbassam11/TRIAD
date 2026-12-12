"""Gate 2 smoke test (G-13): API-01 -> API-03 -> API-04 on the GRC API, plus two 422 cases.

What is real and what is not:
- The GRC API is Ahmed's real A-02 code (services/grc). Red and Blue are NOT running: Red has no service yet and
  Blue has no findings/incidents API, so this test plays their part by sending the synthetic examples from
  contracts/examples/ (the same examples the G-02 mocks send).

Two modes:
- Default, no Docker: the GRC app runs inside this process with MemoryStore and fake API keys.
- Live: set TRIAD_SMOKE_GRC_URL (http://localhost:8003 = grc-api, http://localhost:8013 = mock-grc) and the keys
  RED_API_KEY / BLUE_API_KEY the service was started with. If the URL does not answer, the tests skip.

Run with -s to see one SMOKE line per call (this output is the Gate 2 evidence log):
    pytest tests/integration/test_gate2_smoke.py -m integration -v -s
"""
from __future__ import annotations

import copy
import json
import os
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

pytest.importorskip("fastapi")  # FastAPI comes from services/grc/requirements.txt
import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import validate  # noqa: E402
from grc.store import MemoryStore  # noqa: E402

pytestmark = pytest.mark.integration

EXAMPLES = Path(__file__).resolve().parents[2] / "contracts" / "examples"
PROFILE_URL = "/api/v1/assets/profile"
FINDINGS_URL = "/api/v1/findings"
INCIDENTS_URL = "/api/v1/incidents"
FAKE_RED_KEY = "smoke-red-key"  # fake keys for the in-process mode, never real ones
FAKE_BLUE_KEY = "smoke-blue-key"
PROFILE_LIMIT_MS = 500  # SRS M01-02


def example(kind: str, name: str) -> dict:
    """kind is 'valid' or 'invalid'. Only synthetic contract examples are sent."""
    return json.loads((EXAMPLES / kind / f"{name}.json").read_text(encoding="utf-8"))


@dataclass
class Smoke:
    mode: str  # "in-process" or "live <url>"
    client: httpx.Client  # TestClient is an httpx.Client too, so both modes use the same calls
    store: MemoryStore | None  # only in-process: lets us check the dead-letter list
    red_key: str
    blue_key: str


@pytest.fixture
def smoke(monkeypatch) -> Iterator[Smoke]:
    url = os.environ.get("TRIAD_SMOKE_GRC_URL")
    if not url:
        monkeypatch.setenv("RED_API_KEY", FAKE_RED_KEY)  # the app reads keys on every request
        monkeypatch.setenv("BLUE_API_KEY", FAKE_BLUE_KEY)
        store = MemoryStore()
        with TestClient(create_app(store=store)) as client:  # 'with' runs the startup (create_tables)
            yield Smoke("in-process", client, store, FAKE_RED_KEY, FAKE_BLUE_KEY)
        return

    red_key, blue_key = os.environ.get("RED_API_KEY", ""), os.environ.get("BLUE_API_KEY", "")
    with httpx.Client(base_url=url, timeout=5) as client:
        try:
            client.get(PROFILE_URL)
        except httpx.HTTPError as error:
            pytest.skip(f"GRC not reachable at {url}: {error}")
        yield Smoke(f"live {url}", client, None, red_key, blue_key)


def call(smoke: Smoke, step: str, method: str, path: str, **kwargs) -> tuple[httpx.Response, float]:
    """Send one request, time it and print one SMOKE line for the evidence log."""
    start = time.perf_counter()
    response = smoke.client.request(method, path, **kwargs)
    ms = (time.perf_counter() - start) * 1000
    try:
        answer = response.json().get("status", "-")  # accepted / duplicate / rejected; '-' for GET
    except (ValueError, AttributeError):
        answer = "not JSON"
    print(f"SMOKE [{smoke.mode}] {step}: {method} {path} -> {response.status_code} status={answer} "
          f"in {ms:.1f} ms | {response.text[:300]}")
    return response, ms


def test_chain_profile_then_finding_then_incident(smoke):
    """API-01 -> API-03 -> API-04 with no schema errors: every answer is 2xx (G-13 step 2)."""
    finding_envelope = example("valid", "envelope_finding")  # how Red sends: an envelope, source_system 'red'
    finding = finding_envelope["payload"]
    # The only incident envelope example is an 'incident.updated'. The bare incident is wrapped by GRC as
    # 'incident.opened', which is the natural first event for a new incident.
    incident = example("valid", "incident")
    assert incident["target_asset"] == finding["target_asset"]  # the three calls are about one asset
    assert incident["exercise_run_id"] == finding_envelope["exercise_run_id"]  # and one run

    # API-01 (SRS M01-02): the target asset's profile, schema-valid and under 500 ms.
    response, ms = call(smoke, "API-01 asset profile", "GET", PROFILE_URL,
                        params={"asset_id": finding["target_asset"]})
    assert response.status_code == 200
    body = response.json()
    assert validate(body, "asset_profile_response.schema.json") == []
    assert [p["asset_id"] for p in body["profiles"]] == [finding["target_asset"]]
    assert ms < PROFILE_LIMIT_MS

    # A fresh in-process store must say 'accepted'. A live service may already hold these examples from an
    # earlier run, so there 'duplicate' (also 202) is allowed; the SMOKE line shows which one it was.
    allowed = {"accepted"} if smoke.store is not None else {"accepted", "duplicate"}

    # API-03 (SRS M01-04): a verified finding from Red.
    response, _ = call(smoke, "API-03 verified finding", "POST", FINDINGS_URL, json=finding_envelope,
                       headers={"X-TRIAD-Key": smoke.red_key})
    assert response.status_code == 202
    assert response.json()["status"] in allowed

    # API-04 (SRS M01-05): the incident Blue opened for that finding.
    response, _ = call(smoke, "API-04 incident", "POST", INCIDENTS_URL, json=incident,
                       headers={"X-TRIAD-Key": smoke.blue_key})
    assert response.status_code == 202
    assert response.json()["status"] in allowed

    if smoke.store is not None:
        assert len(smoke.store.accepted) == 2 and smoke.store.dead_letter == []


def check_rejected(smoke: Smoke, step: str, body: dict, expected_field: str) -> None:
    """A bad finding gets 422, names the bad field and lands in the dead-letter list."""
    response, _ = call(smoke, step, "POST", FINDINGS_URL, json=body, headers={"X-TRIAD-Key": smoke.red_key})
    assert response.status_code == 422
    assert response.json()["status"] == "rejected"
    assert any(expected_field in error for error in response.json()["errors"])
    if smoke.store is not None:
        assert smoke.store.accepted == {}
        assert len(smoke.store.dead_letter) == 1


def test_schema_invalid_finding_gets_422(smoke):
    """G-13 step 2, malformed case: the contract's invalid example (no cwe_id)."""
    check_rejected(smoke, "422 schema-invalid finding", example("invalid", "finding_missing_cwe"), "cwe_id")


def test_unverified_finding_gets_422(smoke):
    """SRS M01-04: GRC rejects findings that are not verified. The valid example with one field changed."""
    finding = copy.deepcopy(example("valid", "finding_single"))
    finding["exploit_status"] = "unverified"  # a value the schema allows, so only the GRC rule can reject it
    check_rejected(smoke, "422 unverified finding", finding, "exploit_status")


def test_sarif_finding_accepted(smoke):
    """SRS M01-04: API-03 also accepts SARIF 2.1.0. There is no SARIF example file in contracts/, so the log is
    built by Red's own exporter (Y-10) from the contract example, the same way services/grc/tests do."""
    sarif = pytest.importorskip("red.report.sarif")  # skip cleanly where Red's package is not importable
    log = sarif.build_sarif([example("valid", "finding_single")])
    response, _ = call(smoke, "API-03 SARIF finding", "POST", FINDINGS_URL, content=json.dumps(log),
                       headers={"Content-Type": "application/sarif+json", "X-TRIAD-Key": smoke.red_key})
    assert response.status_code == 202
    # Live: the same finding_id may already be stored by the chain test or an earlier run, so 'duplicate' is OK.
    allowed = {"accepted"} if smoke.store is not None else {"accepted", "duplicate"}
    assert response.json()["status"] in allowed
    assert response.json()["finding_ids"] == [example("valid", "finding_single")["finding_id"]]
