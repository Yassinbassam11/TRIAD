"""Bad input must become 422 + dead-letter (or 401), never a 500 that loses the request.
Follow-ups from the reviews of PRs 64 and 65 (Yassin, Omar)."""
from __future__ import annotations

import copy
import json
import os

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import check_keys, create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from grc.sarif import SarifError, sarif_to_findings  # noqa: E402
from grc.store import MemoryStore, StoreUnavailable  # noqa: E402

RED_HEADERS = {"X-TRIAD-Key": "test-red-key"}  # set as RED_API_KEY by conftest.py
URL = "/api/v1/findings"
SARIF = {**RED_HEADERS, "Content-Type": "application/sarif+json"}


def example(name: str) -> dict:
    path = find_contracts_dir() / "examples" / "valid" / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def sarif_log(result: dict) -> dict:
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": [result]}]}


@pytest.fixture
def store() -> MemoryStore:
    return MemoryStore()


@pytest.fixture
def client(store) -> TestClient:
    return TestClient(create_app(store=store), raise_server_exceptions=False)  # a crash shows up as 500


@pytest.mark.unit
@pytest.mark.parametrize("result", [
    {"codeFlows": [{}]},                          # no threadFlows
    {"codeFlows": [{"threadFlows": []}]},         # empty threadFlows
    {"locations": [], "codeFlows": "x"},          # wrong type
    "not an object",
], ids=["no-threadFlows", "empty-threadFlows", "codeFlows-not-a-list", "result-not-an-object"])
def test_malformed_sarif_result_is_422_and_dead_lettered(client, store, result):
    response = client.post(URL, content=json.dumps(sarif_log(result)), headers=SARIF)
    assert response.status_code == 422
    assert response.json()["detail"][0].startswith("runs/0/results/0: unreadable SARIF result")
    assert len(store.dead_letter) == 1


@pytest.mark.unit
def test_run_that_is_not_an_object_is_422(client, store):
    response = client.post(URL, content=json.dumps({"version": "2.1.0", "runs": ["x"]}), headers=SARIF)
    assert response.status_code == 422
    assert len(store.dead_letter) == 1


@pytest.mark.unit
def test_empty_locations_means_no_target_not_a_crash():
    [finding] = sarif_to_findings(sarif_log({"ruleId": "CWE-89", "locations": []}))
    assert "target_asset" not in finding  # missing stays missing; the schema check rejects it later


@pytest.mark.unit
def test_missing_step_index_stays_missing():
    location = {"location": {"message": {"text": "a"}}, "state": {"verdict": {"value": "confirmed"}}}
    result = {"codeFlows": [{"threadFlows": [{"locations": [location, location]}]}]}
    [finding] = sarif_to_findings(sarif_log(result))
    assert all("step_index" not in step for step in finding["chain_steps"])  # was silently 0 before


@pytest.mark.unit
def test_missing_step_index_is_rejected_by_the_api(client):
    log = sarif_log({"codeFlows": [{"threadFlows": [{"locations": [{"state": {}}, {"state": {}}]}]}]})
    response = client.post(URL, content=json.dumps(log), headers=SARIF)
    assert response.status_code == 422
    assert any("step_index" in error for error in response.json()["detail"])


@pytest.mark.unit
def test_sarif_error_is_a_value_error():
    with pytest.raises(SarifError):
        sarif_to_findings({"version": "2.1.0", "runs": [{"results": "x"}]})


@pytest.mark.unit
@pytest.mark.parametrize("url", [URL, "/api/v1/incidents"])
def test_invalid_utf8_is_422_and_dead_lettered(client, store, url):
    headers = RED_HEADERS if url == URL else {"X-TRIAD-Key": "test-blue-key"}
    response = client.post(url, content=b'{"title": "caf\xe9"}', headers=headers)
    assert response.status_code == 422
    assert response.json()["detail"] == ["<root>: body is not valid UTF-8"]
    assert len(store.dead_letter) == 1


@pytest.mark.unit
def test_nul_character_is_422_and_dead_letter_body_has_no_nul(client, store):
    finding = copy.deepcopy(example("finding_single"))
    finding["title"] = "bad\u0000title"
    response = client.post(URL, json=finding, headers=RED_HEADERS)
    assert response.status_code == 422
    assert "NUL" in response.json()["detail"][0]
    stored = store.dead_letter[0]["body"]
    assert isinstance(stored, str) and "\x00" not in stored  # Postgres could store this


@pytest.mark.unit
def test_non_ascii_key_is_401_not_500(client):
    response = client.post(URL, json=example("finding_single"), headers={"X-TRIAD-Key": "clé".encode("latin-1")})
    assert response.status_code == 401


# ---------------------------------------------------------------- database down -> 503, not 500

class DownStore(MemoryStore):
    """A store whose database is unreachable."""

    def ping(self) -> None:
        raise StoreUnavailable("database unavailable: OperationalError")

    def save_event(self, envelope: dict) -> bool:
        self.ping()
        return False


@pytest.fixture
def down_client() -> TestClient:
    return TestClient(create_app(store=DownStore()), raise_server_exceptions=False)


@pytest.mark.unit
def test_database_down_gives_503_with_retry_after(down_client):
    response = down_client.post(URL, json=example("finding_single"), headers=RED_HEADERS)
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "5"
    assert response.json() == {"status": "unavailable", "detail": ["database unavailable: OperationalError"]}


@pytest.mark.unit
def test_healthz_is_503_when_the_database_is_down(down_client):
    assert down_client.get("/healthz").status_code == 503


@pytest.mark.unit
def test_postgres_store_turns_a_refused_connection_into_store_unavailable():
    pytest.importorskip("psycopg")
    from grc.pg_store import PostgresStore

    store = PostgresStore("postgresql://grc_svc:x@127.0.0.1:1/triad")  # nothing listens on port 1
    with pytest.raises(StoreUnavailable) as caught:
        store.ping()
    assert "x@" not in str(caught.value)  # the reply never shows the connection string or password


@pytest.mark.unit
def test_latest_incident_turns_a_failed_connection_into_store_unavailable(monkeypatch):
    psycopg = pytest.importorskip("psycopg")
    from grc.pg_store import PostgresStore

    def refuse(*args, **kwargs):
        raise psycopg.OperationalError("connection refused")

    monkeypatch.setattr(psycopg, "connect", refuse)
    with pytest.raises(StoreUnavailable):
        PostgresStore("postgresql://unused").latest_incident("INC-TEST")


# ---- timestamps. The schemas say "date-time"; a value that is not one must stop at the door (422), because the
# risk rules compare these times and replay them on every start.
BLUE_HEADERS = {"X-TRIAD-Key": "test-blue-key"}
BAD_TIMES = ["banana", "2026-02-30T10:00:00Z", "2026-12-16T10:00:00", "2026-12-16", "2026-13-45T99:99:99Z"]


@pytest.mark.unit
@pytest.mark.parametrize("bad", BAD_TIMES)
@pytest.mark.parametrize("where", ["event_time", "verified_at"])
def test_a_finding_with_an_impossible_time_is_refused(bad, where):
    store = MemoryStore()
    client = TestClient(create_app(store=store), raise_server_exceptions=False)
    event = example("envelope_finding")
    (event if where == "event_time" else event["payload"])[where] = bad
    response = client.post(URL, json=event, headers=RED_HEADERS)
    assert response.status_code == 422, response.text
    assert not store.accepted and len(store.dead_letter) == 1


@pytest.mark.unit
def test_an_incident_with_an_impossible_time_is_refused():
    store = MemoryStore()
    client = TestClient(create_app(store=store), raise_server_exceptions=False)
    event = example("envelope_incident")
    event["payload"]["contained_at"] = "2026-02-30T10:00:00Z"
    assert client.post("/api/v1/incidents", json=event, headers=BLUE_HEADERS).status_code == 422
    assert not store.accepted


@pytest.mark.unit
@pytest.mark.parametrize("good", ["2026-12-16T10:00:00.000Z", "2026-12-16T10:00:00Z", "2026-12-16T12:00:00.5+02:00"])
def test_real_times_are_accepted(good):
    client = TestClient(create_app(store=MemoryStore()))
    event = example("envelope_finding")
    event["event_time"] = event["payload"]["verified_at"] = good
    assert client.post(URL, json=event, headers=RED_HEADERS).status_code == 202


@pytest.mark.unit
def test_a_stored_event_with_a_bad_time_does_not_stop_the_restart():
    """Events accepted before the check above may still be in the database: skip them, keep the rest."""
    store = MemoryStore()
    bad = example("envelope_incident")
    bad["payload"].update(residual_status="contained", contained_at="2026-02-30T10:00:00Z")
    store.save_event(bad)
    store.save_event(example("envelope_finding"))
    client = TestClient(create_app(store=store), raise_server_exceptions=False)   # replays both
    later = example("envelope_finding")
    later["event_id"] = "7d3c1a52-0000-4000-8000-000000000001"
    later["event_type"] = "finding.updated"
    assert client.post(URL, json=later, headers=RED_HEADERS).status_code == 202


@pytest.mark.unit
@pytest.mark.parametrize("same_as", ["RED_API_KEY", "BLUE_API_KEY"])
def test_the_console_key_must_differ_from_the_red_and_blue_keys(monkeypatch, same_as):
    """With equal keys, that producer could upload regulations and sign treatments as the GRC console."""
    monkeypatch.setenv("GRC_API_KEY", os.environ[same_as])
    with pytest.raises(RuntimeError, match="GRC_API_KEY must differ"):
        check_keys()
