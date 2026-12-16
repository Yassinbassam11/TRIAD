"""Tests for the treatment stores (A-08): same behaviour in memory and in Postgres, one change per risk at a time."""
from __future__ import annotations

import os
import threading
import time
import uuid

import pytest
from grc.risk.treatment import PENDING, MemoryAuditor, TreatmentError, WrongState, propose, sign
from grc.risk.treatment_store import MemoryTreatmentStore, UnknownRisk

PLAN = "Parameterise the product search query."
WHY = "Fix is cheap and closes the main attack path."


def life_cycle(store, risk_id: str) -> None:
    audit = MemoryAuditor()
    store.create_tables()
    assert next(t for t in store.all() if t.risk_id == risk_id).state == "assessed"
    proposed = store.change(risk_id, lambda t: propose(t, "mitigate", PLAN, "a.admin", "admin", audit))
    assert proposed.approval == PENDING
    with pytest.raises(TreatmentError):  # a broken rule leaves the saved record as it was
        store.change(risk_id, lambda t: sign(t, True, "short", "c.owner", "ciso", audit))
    assert next(t for t in store.all() if t.risk_id == risk_id).approval == PENDING
    signed = store.change(risk_id, lambda t: sign(t, True, WHY, "c.owner", "ciso", audit))
    assert next(t for t in store.all() if t.risk_id == risk_id) == signed
    assert (signed.state, signed.signed_by) == ("treatment_approved", "c.owner")
    with pytest.raises(UnknownRisk):
        store.change("RSK-NOPE-001", lambda t: t)


def race(store, risk_id: str) -> list[str]:
    """Two CISO sign-offs on the same pending risk at the same moment; returns what each one got."""
    audit = MemoryAuditor()
    store.change(risk_id, lambda t: propose(t, "accept", PLAN, "a.admin", "admin", audit))
    results: list[str] = []

    def slow_sign(user: str) -> None:
        def step(t):
            time.sleep(0.2)  # both requests arrive while the first is still inside the rule check
            return sign(t, True, WHY + " " * 30, user, "ciso", audit)
        try:
            store.change(risk_id, step)
            results.append("signed")
        except WrongState:
            results.append("already decided")

    threads = [threading.Thread(target=slow_sign, args=(u,)) for u in ("c.owner", "c.owner2")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return sorted(results)


@pytest.mark.unit
def test_memory_store_life_cycle():
    life_cycle(MemoryTreatmentStore(["RSK-A-001"]), "RSK-A-001")


@pytest.mark.unit
def test_memory_store_two_sign_offs_at_once_only_one_wins():
    assert race(MemoryTreatmentStore(["RSK-A-001"]), "RSK-A-001") == ["already decided", "signed"]


@pytest.mark.unit
def test_app_uses_postgres_treatment_store_when_database_is_set(monkeypatch):
    pytest.importorskip("psycopg")
    pytest.importorskip("fastapi")
    from grc.api.app import app_from_env

    monkeypatch.setenv("GRC_DATABASE_URL", "postgresql://grc_svc:x@127.0.0.1:1/triad")  # never connected here
    assert type(app_from_env().state.treatment_store).__name__ == "PostgresTreatmentStore"


# ---------------------------------------------------------------- real Postgres (compose / Hamza's laptop)

def pg_store(risk_id: str):
    from grc.risk.pg_treatment_store import PostgresTreatmentStore

    return PostgresTreatmentStore(os.environ["GRC_DATABASE_URL"], [risk_id])


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("GRC_DATABASE_URL"), reason="needs GRC_DATABASE_URL (Postgres, grc_svc)")
def test_postgres_store_life_cycle():
    risk_id = "RSK-T" + uuid.uuid4().hex[:6].upper() + "-001"  # unique per run
    life_cycle(pg_store(risk_id), risk_id)


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("GRC_DATABASE_URL"), reason="needs GRC_DATABASE_URL (Postgres, grc_svc)")
def test_postgres_store_two_sign_offs_at_once_only_one_wins():
    risk_id = "RSK-T" + uuid.uuid4().hex[:6].upper() + "-001"
    store = pg_store(risk_id)
    store.create_tables()
    assert race(store, risk_id) == ["already decided", "signed"]


@pytest.mark.unit
@pytest.mark.parametrize("method, args", [
    ("create_tables", ()), ("all", ()), ("change", ("RSK-TEST-001", lambda treatment: treatment)),
])
def test_a_failed_connection_becomes_store_unavailable(monkeypatch, method, args):
    psycopg = pytest.importorskip("psycopg")
    from grc.risk.pg_treatment_store import PostgresTreatmentStore
    from grc.store import StoreUnavailable

    def refuse(*_args, **_kwargs):
        raise psycopg.OperationalError("connection refused")

    monkeypatch.setattr(psycopg, "connect", refuse)
    with pytest.raises(StoreUnavailable):
        getattr(PostgresTreatmentStore("postgresql://unused", ["RSK-TEST-001"]), method)(*args)
