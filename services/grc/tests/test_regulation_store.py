"""Tests for the regulation stores (A-03): both have the same methods, and the app picks Postgres when configured."""
from __future__ import annotations

import os
import uuid

import pytest
from grc.ingest.obligations import Extraction, Obligation, Rejected
from grc.ingest.registry import MemoryRegulationStore, RegulationBusy

OB = Obligation("OBL-T-0001", "T", "Article 1", 1, 2, "The shop shall keep records.", "Keep records.", "shop",
                "llm:fake")
RJ = Rejected("Article 2", "The shop shall delete everything.", "quote not found word for word")


def life_cycle(store, code: str) -> None:
    """The same checks for both stores."""
    store.create_tables()
    assert store.get(code) is None
    store.start(code, "a.pdf", 3, 2)
    assert store.get(code).status == "processing"
    with pytest.raises(RegulationBusy):
        store.start(code, "b.pdf", 3, 2)  # same code still processing
    store.finish(code, Extraction([OB], [RJ]))
    done = store.get(code)
    assert (done.status, done.filename, done.pages, done.clause_count) == ("done", "a.pdf", 3, 2)
    assert done.extraction.obligations == [OB] and done.extraction.rejected == [RJ]
    store.start(code, "b.pdf", 4, 1)  # a finished upload is replaced, old results go
    again = store.get(code)
    assert (again.status, again.filename, again.extraction.obligations) == ("processing", "b.pdf", [])
    store.fail(code, "ConnectionError: model down")
    assert (store.get(code).status, store.get(code).reason) == ("failed", "ConnectionError: model down")


@pytest.mark.unit
def test_memory_store_life_cycle():
    life_cycle(MemoryRegulationStore(), "T")


@pytest.mark.unit
def test_app_uses_postgres_regulation_store_when_database_is_set(monkeypatch):
    pytest.importorskip("psycopg")
    pytest.importorskip("fastapi")
    from grc.api.app import app_from_env

    monkeypatch.setenv("GRC_DATABASE_URL", "postgresql://grc_svc:x@127.0.0.1:1/triad")  # never connected here
    assert type(app_from_env().state.regulation_store).__name__ == "PostgresRegulationStore"


# ---------------------------------------------------------------- real Postgres (compose / Hamza's laptop)

@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("GRC_DATABASE_URL"), reason="needs GRC_DATABASE_URL (Postgres, grc_svc)")
def test_postgres_store_life_cycle_and_restart():
    from grc.ingest.pg_registry import PostgresRegulationStore

    code = "T" + uuid.uuid4().hex[:8].upper()  # unique per run
    store = PostgresRegulationStore(os.environ["GRC_DATABASE_URL"])
    life_cycle(store, code)
    store.start(code, "c.pdf", 1, 1)
    store.create_tables()  # what a restart does
    record = store.get(code)
    assert (record.status, record.reason) == ("failed", "interrupted: GRC restarted during extraction")


@pytest.mark.unit
@pytest.mark.parametrize("method, args", [
    ("create_tables", ()), ("start", ("T", "a.pdf", 1, 1)), ("finish", ("T", Extraction([OB], [RJ]))),
    ("fail", ("T", "why")), ("get", ("T",)),
])
def test_a_failed_connection_becomes_store_unavailable(monkeypatch, method, args):
    psycopg = pytest.importorskip("psycopg")
    from grc.ingest.pg_registry import PostgresRegulationStore
    from grc.store import StoreUnavailable

    def refuse(*_args, **_kwargs):
        raise psycopg.OperationalError("connection refused")

    monkeypatch.setattr(psycopg, "connect", refuse)
    with pytest.raises(StoreUnavailable):
        getattr(PostgresRegulationStore("postgresql://unused"), method)(*args)
