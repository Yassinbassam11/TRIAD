"""Tests for the store choice, the health check and the Postgres store (A-02.5)."""
from __future__ import annotations

import json
import os
import uuid

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import app_from_env, create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402
from grc.store import MemoryStore  # noqa: E402


def example(name: str) -> dict:
    path = find_contracts_dir() / "examples" / "valid" / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.unit
def test_health_check_answers():
    with TestClient(create_app()) as client:  # 'with' runs the startup step (create_tables)
        body = client.get("/healthz").json()
    assert body == {"status": "ok", "assets": 8, "store": "MemoryStore"}


@pytest.mark.unit
def test_no_database_and_no_memory_choice_refuses_to_start(monkeypatch):
    monkeypatch.delenv("GRC_DATABASE_URL", raising=False)
    monkeypatch.delenv("GRC_STORE", raising=False)
    with pytest.raises(RuntimeError, match="GRC_DATABASE_URL"):
        app_from_env()


@pytest.mark.unit
def test_memory_store_only_when_asked(monkeypatch):
    monkeypatch.delenv("GRC_DATABASE_URL", raising=False)
    monkeypatch.setenv("GRC_STORE", "memory")
    assert isinstance(app_from_env().state.store, MemoryStore)


@pytest.mark.unit
def test_database_url_selects_postgres(monkeypatch):
    pytest.importorskip("psycopg")
    monkeypatch.setenv("GRC_DATABASE_URL", "postgresql://grc_svc:x@127.0.0.1:1/triad")  # never connected here
    assert type(app_from_env().state.store).__name__ == "PostgresStore"


# ---------------------------------------------------------------- real Postgres (Hamza's laptop / compose)

@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("GRC_DATABASE_URL"), reason="needs GRC_DATABASE_URL (Postgres, grc_svc)")
def test_postgres_store_detects_duplicates_and_keeps_dead_letter():
    from grc.pg_store import PostgresStore

    store = PostgresStore(os.environ["GRC_DATABASE_URL"])
    store.create_tables()
    envelope = example("envelope_finding")
    envelope["event_id"] = str(uuid.uuid4())
    envelope["payload"]["finding_id"] = "FND-TEST-" + uuid.uuid4().hex[:8].upper()  # unique per test run

    assert store.save_event(envelope) is True
    assert store.save_event(envelope) is False  # same event_id
    retry = {**envelope, "event_id": str(uuid.uuid4())}
    assert store.save_event(retry) is False  # same finding_id, new event_id
    store.save_dead_letter("/api/v1/findings", ["<root>: test"], "{not json")


# ---------------------------------------------------------------- key setup checked at start (Omar, PR 71 review)

@pytest.mark.unit
@pytest.mark.parametrize("red,blue,message", [("", "", "set RED_API_KEY and BLUE_API_KEY"),
                                              ("same", "same", "must differ")])
def test_bad_key_setup_refuses_to_start(monkeypatch, red, blue, message):
    monkeypatch.setenv("GRC_STORE", "memory")
    monkeypatch.delenv("GRC_DATABASE_URL", raising=False)
    monkeypatch.setenv("RED_API_KEY", red)
    monkeypatch.setenv("BLUE_API_KEY", blue)
    with pytest.raises(RuntimeError, match=message):
        app_from_env()


@pytest.mark.unit
def test_one_key_missing_still_starts_with_a_warning(monkeypatch, caplog):
    monkeypatch.setenv("GRC_STORE", "memory")
    monkeypatch.delenv("GRC_DATABASE_URL", raising=False)
    monkeypatch.setenv("BLUE_API_KEY", "")
    app_from_env()
    assert "BLUE_API_KEY is empty" in caplog.text


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("GRC_DATABASE_URL"), reason="needs GRC_DATABASE_URL (Postgres, grc_svc)")
def test_postgres_latest_incident_is_newest_by_event_time():
    from grc.pg_store import PostgresStore

    store = PostgresStore(os.environ["GRC_DATABASE_URL"])
    store.create_tables()
    incident_id = "INC-TEST-" + uuid.uuid4().hex[:8].upper()  # unique per test run
    assert store.latest_incident(incident_id) is None
    for event_time, status in [("2026-12-15T10:00:00.000Z", "open"), ("2026-12-15T12:00:00.000Z", "recovered"),
                               ("2026-12-15T11:00:00.000Z", "contained")]:  # the last one is an older retry
        envelope = example("envelope_incident")
        envelope.update(event_id=str(uuid.uuid4()), event_type="incident.updated", event_time=event_time)
        envelope["payload"].update(incident_id=incident_id, status=status)
        assert store.save_event(envelope) is True
    assert store.latest_incident(incident_id)["status"] == "recovered"


@pytest.mark.unit
def test_memory_store_lists_events_oldest_first():
    store = MemoryStore()
    first, second = example("envelope_finding"), example("envelope_incident")
    store.save_event(first)
    store.save_event(second)
    store.save_event(first)                                  # a duplicate is not listed twice
    assert [e["event_id"] for e in store.events()] == [first["event_id"], second["event_id"]]


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("GRC_DATABASE_URL"), reason="needs GRC_DATABASE_URL (Postgres, grc_svc)")
def test_postgres_store_lists_events_oldest_first():
    """A-06 replays these on start; the order must be the order they arrived."""
    from grc.pg_store import PostgresStore

    store = PostgresStore(os.environ["GRC_DATABASE_URL"])
    store.create_tables()
    ids = []
    for _ in range(2):
        envelope = example("envelope_finding")
        envelope["event_id"] = str(uuid.uuid4())
        envelope["payload"]["finding_id"] = "FND-TEST-" + uuid.uuid4().hex[:8].upper()
        assert store.save_event(envelope) is True
        ids.append(envelope["event_id"])
    listed = [e["event_id"] for e in store.events()]
    assert ids[0] in listed and ids[1] in listed and listed.index(ids[0]) < listed.index(ids[1])


@pytest.mark.unit
def test_events_turns_a_failed_connection_into_store_unavailable(monkeypatch):
    psycopg = pytest.importorskip("psycopg")
    from grc.pg_store import PostgresStore
    from grc.store import StoreUnavailable

    def refuse(*args, **kwargs):
        raise psycopg.OperationalError("connection refused")

    monkeypatch.setattr(psycopg, "connect", refuse)
    with pytest.raises(StoreUnavailable):
        PostgresStore("postgresql://unused").events()
