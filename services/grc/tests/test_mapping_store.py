"""The mapping stores (A-04): same behaviour in memory and in Postgres, and Postgres survives a restart.

The Postgres tests need GRC_DATABASE_URL (role grc_svc); without it they are skipped.
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from dataclasses import asdict

import pytest
from grc.mapping.links import FrameworkSpecific, Link, MappingSet, Refused
from grc.mapping.registry import MappingBusy, MemoryMappingStore, WrongRun
from grc.mapping.review import ReviewError, decide_link
from grc.risk.treatment import MemoryAuditor

NEEDS_DB = pytest.mark.skipif(not os.environ.get("GRC_DATABASE_URL"), reason="needs GRC_DATABASE_URL (Postgres)")
WHY = "TLS covers the web shop only."


def link(control: str) -> Link:
    return Link("OBL-T-0001", control, "equivalent", "TLS encrypts the traffic.", "encryption of data", "uses TLS 1.2",
                "llm")


MAPPING = MappingSet([link("CTL-A-01"), link("CTL-A-02")], [FrameworkSpecific("OBL-T-0002", "Only a date.", "llm")],
                     [Refused(link("CTL-A-03"), "quote not copied"),
                      Refused(FrameworkSpecific("OBL-T-0003", "short", "llm"), "rationale too short")])


def build(mapping, decisions) -> dict:
    return {"links": [k.status for k in mapping.links], "decisions": [d.control_id for d in decisions]}


def decide(store, code, finished_at, control, decision="reject", reason=WHY, user="c.owner", pause=0.0):
    def step(mapping):
        time.sleep(pause)
        return decide_link(code, mapping, "OBL-T-0001", control, decision, reason, user, "ciso", MemoryAuditor())
    return store.review(code, finished_at, step, build)


def finished(store, code: str) -> str:
    store.start(code, "c.owner", "upload-1")
    store.finish(code, build(MAPPING, []), MAPPING)
    return store.get(code).finished_at


def life_cycle(store, code: str) -> None:
    store.create_tables()
    assert store.get(code) is None
    store.start(code, "c.owner", "upload-1")
    run = store.get(code)
    assert (run.status, run.started_by, run.regulation_uploaded_at, run.view) == (
        "processing", "c.owner", "upload-1", None)
    with pytest.raises(MappingBusy):
        store.start(code, "a.admin", "upload-1")
    with pytest.raises(WrongRun):                                          # not finished: nothing to decide on yet
        decide(store, code, None, "CTL-A-01")
    store.finish(code, build(MAPPING, []), MAPPING)
    run = store.get(code)
    assert run.status == "done" and run.finished_at and run.mapping == MAPPING and run.decisions == []

    with pytest.raises(ReviewError):                                       # a broken rule saves nothing
        decide(store, code, run.finished_at, "CTL-A-01", reason="short")
    with pytest.raises(WrongRun):
        decide(store, code, "another run", "CTL-A-01")
    assert store.get(code).mapping == MAPPING and store.get(code).decisions == []
    first = decide(store, code, run.finished_at, "CTL-A-01")
    second = decide(store, code, run.finished_at, "CTL-A-01", "approve", "")   # changed: both stay, oldest first
    run = store.get(code)
    assert run.decisions == [first, second] and run.view == {
        "links": ["human_approved", "proposed"], "decisions": ["CTL-A-01", "CTL-A-01"]}
    assert [k.status for k in run.mapping.links] == ["human_approved", "proposed"]

    store.start(code, "a.admin", "upload-2")                               # a new run: old links and reviews go
    run = store.get(code)
    assert (run.status, run.started_by) == ("processing", "a.admin")
    assert (run.view, run.mapping, run.decisions) == (None, None, [])
    store.fail(code, "model down")
    assert (store.get(code).status, store.get(code).reason) == ("failed", "model down")
    store.start(code, "c.owner", "upload-2")                               # a failed run may be started again
    assert store.get(code).reason is None


def two_decisions_at_once(store, code: str) -> None:
    """Two people decide on two links at the same moment: neither decision may be lost."""
    store.create_tables()
    at = finished(store, code)
    threads = [threading.Thread(target=decide, args=(store, code, at, cid), kwargs={"pause": 0.3})
               for cid in ("CTL-A-01", "CTL-A-02")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    run = store.get(code)
    assert [k.status for k in run.mapping.links] == ["rejected", "rejected"] and len(run.decisions) == 2


@pytest.mark.unit
def test_memory_store_life_cycle():
    life_cycle(MemoryMappingStore(), "T")


@pytest.mark.unit
def test_memory_store_keeps_two_decisions_made_at_once():
    two_decisions_at_once(MemoryMappingStore(), "T")


@pytest.mark.unit
def test_the_links_come_back_from_json_exactly():
    pytest.importorskip("psycopg")
    from grc.mapping.pg_registry import from_json
    assert from_json(json.loads(json.dumps(asdict(MAPPING)))) == MAPPING


@pytest.mark.unit
def test_app_uses_the_postgres_mapping_store_when_a_database_is_set(monkeypatch):
    pytest.importorskip("psycopg")
    pytest.importorskip("fastapi")
    from grc.api.app import app_from_env

    monkeypatch.setenv("GRC_DATABASE_URL", "postgresql://grc_svc:x@127.0.0.1:1/triad")  # never connected here
    assert type(app_from_env().state.mapping_store).__name__ == "PostgresMappingStore"


@pytest.mark.unit
def test_the_app_creates_the_mapping_tables_at_start():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from grc.api.app import create_app
    calls = []

    class Store(MemoryMappingStore):
        def create_tables(self):
            calls.append("created")

    with TestClient(create_app(mapping_store=Store())):
        assert calls == ["created"]


@pytest.mark.unit
@pytest.mark.parametrize("method, args", [
    ("create_tables", ()), ("start", ("T", "c.owner", "u")), ("finish", ("T", {}, MAPPING)), ("fail", ("T", "why")),
    ("review", ("T", "x", None, None)), ("get", ("T",)),
])
def test_a_failed_connection_becomes_store_unavailable(monkeypatch, method, args):
    psycopg = pytest.importorskip("psycopg")
    from grc.mapping.pg_registry import PostgresMappingStore
    from grc.store import StoreUnavailable

    def refuse(*_args, **_kwargs):
        raise psycopg.OperationalError("connection refused")

    monkeypatch.setattr(psycopg, "connect", refuse)
    with pytest.raises(StoreUnavailable):
        getattr(PostgresMappingStore("postgresql://unused"), method)(*args)


# ---------------------------------------------------------------- real Postgres

@pytest.fixture
def pg():
    from grc.mapping.pg_registry import PostgresMappingStore
    return PostgresMappingStore(os.environ["GRC_DATABASE_URL"])


@pytest.fixture
def code() -> str:
    return "T" + uuid.uuid4().hex[:8].upper()  # unique per run


@pytest.mark.integration
@NEEDS_DB
def test_postgres_store_life_cycle(pg, code):
    life_cycle(pg, code)


@pytest.mark.integration
@NEEDS_DB
def test_postgres_store_keeps_two_decisions_made_at_once(pg, code):
    two_decisions_at_once(pg, code)


@pytest.mark.integration
@NEEDS_DB
def test_a_restart_keeps_the_reviews_and_ends_a_cut_off_run(pg, code):
    from grc.mapping.pg_registry import PostgresMappingStore
    pg.create_tables()
    at = finished(pg, code)
    decide(pg, code, at, "CTL-A-01")
    pg.start(code + "X", "c.owner", "upload-1")                            # still processing when GRC stops
    again = PostgresMappingStore(pg.url)
    again.create_tables()                                                  # what a restart does
    assert again.get(code) == pg.get(code) and again.get(code).view["links"] == ["rejected", "proposed"]
    cut = again.get(code + "X")
    assert (cut.status, cut.reason) == ("failed", "interrupted: GRC restarted during the mapping")


@pytest.mark.integration
@NEEDS_DB
def test_decisions_of_an_older_run_stay_in_the_database(pg, code):
    import psycopg
    pg.create_tables()
    decide(pg, code, finished(pg, code), "CTL-A-01")
    time.sleep(0.01)                                                       # finished_at has milliseconds
    finished(pg, code)
    assert pg.get(code).decisions == []
    with psycopg.connect(pg.url) as conn:
        assert conn.execute("SELECT count(*) FROM grc.link_decisions WHERE code = %s", (code,)).fetchone() == (1,)
