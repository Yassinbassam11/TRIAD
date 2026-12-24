"""The stores of control test requests (A-12 step 3): same behaviour in memory and in Postgres.

No Postgres on most machines, so the unit tests cover what can be checked without one: the row conversion, that every
SQL statement lists the same columns, and the order of the statements and the rollback (with a fake connection).
The SQL itself runs only in the integration tests below, which need GRC_DATABASE_URL (compose / Hamza's laptop).
"""
from __future__ import annotations

import os
import re
import threading
import time
import uuid
from dataclasses import replace

import pytest
from grc.mapping.controls import load_controls
from grc.proof import ProofError, load_plans
from grc.proof_approval import MemoryProofStore, UnknownRequest, decide, propose
from grc.risk.treatment import MemoryAuditor, NotAllowed, WrongState

CONTROLS = load_controls()
PLAN = load_plans(CONTROLS)["CTL-ACC-03"]
ACC03 = next(c for c in CONTROLS if c.control_id == "CTL-ACC-03")
ASSET = "AST-MOBILE-API"
WHY = "Lab window is booked for Thursday and the target is the synthetic API."


def propose_as(rid: str, audit: MemoryAuditor, user: str = "r.operator"):
    """A propose step that stores the request under `rid`, so a test run never meets another run's row."""
    def step(current):
        tracked = propose(current, ACC03, PLAN, ASSET, user, "red_operator", audit)
        return replace(tracked, request=replace(tracked.request, request_id=rid))
    return step


def approve_as(user: str, audit: MemoryAuditor, pause: float = 0, approve: bool = True):
    def step(current):
        time.sleep(pause)             # both requests arrive while the first one is still inside the rule check
        return decide(current, approve, WHY, user, "ciso", audit)
    return step


def status_in(store, rid: str) -> str:
    return next(t for t in store.all() if t.request.request_id == rid).request.status


def life_cycle(store, rid: str) -> None:
    audit = MemoryAuditor()
    store.create_tables()
    with pytest.raises(UnknownRequest):                                         # a decision cannot create a request
        store.change(rid, approve_as("c.owner", audit))
    proposed = store.change(rid, propose_as(rid, audit), create=True)
    assert (proposed.request.status, proposed.proposed_by) == ("proposed", "r.operator")
    assert next(t for t in store.all() if t.request.request_id == rid) == proposed
    with pytest.raises(WrongState):                                             # one open request per control and asset
        store.change(rid, propose_as(rid, audit, "other.user"), create=True)
    with pytest.raises(ProofError):                                           # a broken rule changes nothing
        store.change(rid, lambda t: decide(t, True, "short", "c.owner", "ciso", audit))
    with pytest.raises(NotAllowed):
        store.change(rid, lambda t: decide(t, True, WHY, "r.operator", "ciso", audit))
    assert status_in(store, rid) == "proposed"
    approved = store.change(rid, approve_as("c.owner", audit))
    assert (approved.request.status, approved.decided_by, approved.rationale) == ("approved", "c.owner", WHY)
    assert next(t for t in store.all() if t.request.request_id == rid) == approved
    assert approved.request.cwe_ids == ("CWE-639",)                              # a tuple again after the round trip


def reject_then_propose_again(store, rid: str) -> None:
    audit = MemoryAuditor()
    store.create_tables()
    store.change(rid, propose_as(rid, audit), create=True)
    store.change(rid, approve_as("c.owner", audit, approve=False))
    assert status_in(store, rid) == "rejected"
    again = store.change(rid, propose_as(rid, audit, "other.user"), create=True)
    assert (again.request.status, again.decided_by, again.rationale) == ("proposed", None, None)


def race_decisions(store, rid: str) -> list[str]:
    """Two CISOs decide on the same proposed test at the same moment; returns what each one got."""
    audit = MemoryAuditor()
    store.create_tables()
    store.change(rid, propose_as(rid, audit), create=True)
    return run_together(lambda user: store.change(rid, approve_as(user, audit, 0.2)), "approved", "already decided")


def race_proposals(store, rid: str) -> list[str]:
    """Two people propose the same test, which does not exist yet, at the same moment."""
    audit = MemoryAuditor()
    store.create_tables()

    def slow(user):
        def step(current):
            time.sleep(0.2)
            return propose_as(rid, audit, user)(current)
        return store.change(rid, step, create=True)
    return run_together(slow, "proposed", "already open")


def run_together(call, won: str, lost: str) -> list[str]:
    results: list[str] = []

    def one(user: str) -> None:
        try:
            call(user)
            results.append(won)
        except WrongState:
            results.append(lost)

    threads = [threading.Thread(target=one, args=(u,)) for u in ("c.owner", "c.owner2")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return sorted(results)


# ---------------------------------------------------------------- memory

@pytest.mark.unit
def test_memory_store_life_cycle():
    life_cycle(MemoryProofStore(), "PTP-CTL-ACC-03-AST-MOBILE-API")


@pytest.mark.unit
def test_memory_store_reject_then_propose_again():
    reject_then_propose_again(MemoryProofStore(), "PTP-CTL-ACC-03-AST-MOBILE-API")


@pytest.mark.unit
def test_memory_store_two_decisions_at_once_only_one_wins():
    assert race_decisions(MemoryProofStore(), "PTP-CTL-ACC-03-AST-MOBILE-API") == ["already decided", "approved"]


@pytest.mark.unit
def test_memory_store_two_proposals_at_once_only_one_wins():
    assert race_proposals(MemoryProofStore(), "PTP-CTL-ACC-03-AST-MOBILE-API") == ["already open", "proposed"]


@pytest.mark.unit
def test_memory_store_lists_in_byte_order_of_the_request_id():
    store, audit = MemoryProofStore(), MemoryAuditor()
    for rid in ("PTP-B", "PTP-a", "PTP-A-1", "PTP-A"):
        store.change(rid, propose_as(rid, audit), create=True)
        audit = MemoryAuditor()
    assert [t.request.request_id for t in store.all()] == sorted(["PTP-B", "PTP-a", "PTP-A-1", "PTP-A"])


# ---------------------------------------------------------------- Postgres, without a database

psycopg = pytest.importorskip("psycopg")
from grc import pg_proof_store as pg  # noqa: E402
from grc.pg_proof_store import PostgresProofStore, to_row, to_tracked  # noqa: E402
from grc.store import StoreUnavailable  # noqa: E402


def sample(decided: bool = False):
    audit = MemoryAuditor()
    tracked = propose_as("PTP-CTL-ACC-03-AST-MOBILE-API", audit)(None)
    return decide(tracked, True, WHY, "c.owner", "ciso", audit) if decided else tracked


@pytest.mark.unit
@pytest.mark.parametrize("decided", [False, True], ids=["proposed", "approved"])
def test_a_row_and_a_request_convert_both_ways(decided):
    tracked = sample(decided)
    row = to_row(tracked)
    assert len(row) == len(pg.COLUMNS) and isinstance(row[4], list)             # cwe_ids go to Postgres as a list
    assert to_tracked(row) == tracked and isinstance(to_tracked(row).request.cwe_ids, tuple)


@pytest.mark.unit
def test_every_statement_lists_the_same_columns_in_the_same_order():
    columns = list(pg.COLUMNS)

    def names(text: str) -> list[str]:
        return [part.strip() for part in text.split(",")]

    for sql in (pg.SELECT_ALL, pg.SELECT_ONE):
        assert names(re.search(r"SELECT\s+(.*?)\s+FROM", sql, re.S).group(1)) == columns
    assert names(re.search(r"INSERT INTO grc\.proof_requests \((.*?)\)", pg.SAVE, re.S).group(1)) == columns
    assert len(names(re.search(r"VALUES \((.*?)\)", pg.SAVE, re.S).group(1))) == len(columns)
    for column in columns[1:]:                                                    # the key is not updated
        assert f"{column} = EXCLUDED.{column}" in pg.SAVE
    assert "request_id = EXCLUDED" not in pg.SAVE
    table = re.search(r"\((.*)\)", pg.CREATE_TABLE, re.S).group(1)
    assert [line.split()[0] for line in table.strip().splitlines()] == columns


@pytest.mark.unit
def test_the_table_only_allows_the_three_statuses_and_lists_in_byte_order():
    assert "CHECK (status IN ('proposed', 'approved', 'rejected'))" in pg.CREATE_TABLE
    assert 'COLLATE "C"' in pg.SELECT_ALL


class FakeResult:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row

    def __iter__(self):
        return iter([self.row] if self.row else [])


class FakeConnection:
    """Records the statements and whether the transaction was rolled back; no database."""

    def __init__(self, row=None):
        self.row, self.executed, self.rolled_back = row, [], False

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        self.rolled_back = kind is not None
        return False

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        return FakeResult(self.row)


def fake_database(monkeypatch, row=None) -> FakeConnection:
    conn = FakeConnection(row)
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: conn)
    return conn


@pytest.mark.unit
def test_change_locks_then_reads_then_saves_in_one_transaction(monkeypatch):
    conn = fake_database(monkeypatch, to_row(sample()))
    saved = PostgresProofStore("postgresql://unused").change("PTP-CTL-ACC-03-AST-MOBILE-API",
                                                             approve_as("c.owner", MemoryAuditor()))
    assert [sql for sql, _ in conn.executed] == [pg.LOCK, pg.SELECT_ONE, pg.SAVE]
    assert conn.executed[0][1] == ("PTP-CTL-ACC-03-AST-MOBILE-API",) == conn.executed[1][1]
    assert conn.executed[2][1] == to_row(saved) and saved.request.status == "approved" and not conn.rolled_back


@pytest.mark.unit
def test_a_request_that_does_not_exist_is_not_saved_unless_it_is_being_created(monkeypatch):
    conn = fake_database(monkeypatch, None)
    store = PostgresProofStore("postgresql://unused")
    with pytest.raises(UnknownRequest):
        store.change("PTP-NOPE", approve_as("c.owner", MemoryAuditor()))
    assert [sql for sql, _ in conn.executed] == [pg.LOCK, pg.SELECT_ONE]          # nothing written
    created = store.change("PTP-X", propose_as("PTP-X", MemoryAuditor()), create=True)
    assert created.request.status == "proposed" and conn.executed[-1][0] == pg.SAVE


@pytest.mark.unit
def test_a_broken_rule_saves_nothing_and_rolls_back(monkeypatch):
    conn = fake_database(monkeypatch, to_row(sample()))
    with pytest.raises(ProofError):
        PostgresProofStore("postgresql://unused").change(
            "PTP-CTL-ACC-03-AST-MOBILE-API", lambda t: decide(t, True, "short", "c.owner", "ciso", MemoryAuditor()))
    assert pg.SAVE not in [sql for sql, _ in conn.executed] and conn.rolled_back


@pytest.mark.unit
def test_all_reads_every_row_in_one_statement(monkeypatch):
    expected = sample(True)                       # built once: every sample has its own timestamp
    conn = fake_database(monkeypatch, to_row(expected))
    [tracked] = PostgresProofStore("postgresql://unused").all()
    assert tracked == expected and [sql for sql, _ in conn.executed] == [pg.SELECT_ALL]


@pytest.mark.unit
def test_create_tables_makes_the_table_and_nothing_else(monkeypatch):
    conn = fake_database(monkeypatch)
    PostgresProofStore("postgresql://unused").create_tables()
    assert [sql for sql, _ in conn.executed] == [pg.CREATE_TABLE]


@pytest.mark.unit
@pytest.mark.parametrize("method, args", [
    ("create_tables", ()), ("all", ()), ("change", ("PTP-X", lambda t: t)), ("change", ("PTP-X", lambda t: t, True)),
])
def test_a_failed_connection_becomes_store_unavailable(monkeypatch, method, args):
    def refuse(*_args, **_kwargs):
        raise psycopg.OperationalError("connection refused")

    monkeypatch.setattr(psycopg, "connect", refuse)
    with pytest.raises(StoreUnavailable):
        getattr(PostgresProofStore("postgresql://unused"), method)(*args)


@pytest.mark.unit
def test_app_uses_the_postgres_store_when_the_database_is_set(monkeypatch):
    pytest.importorskip("fastapi")
    from grc.api.app import app_from_env

    monkeypatch.setenv("GRC_DATABASE_URL", "postgresql://grc_svc:x@127.0.0.1:1/triad")   # never connected here
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")
    assert type(app_from_env().state.proof_store).__name__ == "PostgresProofStore"


@pytest.mark.unit
def test_app_uses_memory_without_a_database():
    pytest.importorskip("fastapi")
    from grc.api.app import create_app

    assert type(create_app().state.proof_store).__name__ == "MemoryProofStore"


@pytest.mark.unit
def test_grc_creates_the_proof_table_when_it_starts():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from grc.api.app import create_app

    class Spy(MemoryProofStore):
        created = 0

        def create_tables(self):
            Spy.created += 1

    with TestClient(create_app(proof_store=Spy())):          # the with block runs the start-up code
        assert Spy.created == 1


@pytest.mark.unit
def test_the_api_answers_503_when_the_database_is_down(monkeypatch):
    """The store raises StoreUnavailable; GRC's handler turns it into 503 + Retry-After, not a 500."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from grc.api.app import create_app

    class Down:
        def create_tables(self): ...

        def all(self):
            raise StoreUnavailable("database unavailable: OperationalError")

    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")
    headers = {"X-TRIAD-Key": "test-grc-key", "X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}
    response = TestClient(create_app(proof_store=Down())).get("/internal/v1/proof", headers=headers)
    assert response.status_code == 503 and response.headers["Retry-After"] == "5"


# ---------------------------------------------------------------- real Postgres (compose / Hamza's laptop)

needs_database = pytest.mark.skipif(not os.environ.get("GRC_DATABASE_URL"),
                                    reason="needs GRC_DATABASE_URL (Postgres, grc_svc)")


@pytest.fixture
def real_store():
    """A store on the real database and a unique request id per test; the row is deleted afterwards."""
    url = os.environ["GRC_DATABASE_URL"]
    store, rid = PostgresProofStore(url), "PTP-T" + uuid.uuid4().hex[:8].upper() + "-AST-T"
    store.create_tables()
    yield store, rid
    with psycopg.connect(url) as conn:
        conn.execute("DELETE FROM grc.proof_requests WHERE request_id = %s", (rid,))


@pytest.mark.integration
@needs_database
def test_postgres_store_life_cycle(real_store):
    life_cycle(*real_store)


@pytest.mark.integration
@needs_database
def test_postgres_store_reject_then_propose_again(real_store):
    reject_then_propose_again(*real_store)


@pytest.mark.integration
@needs_database
def test_postgres_store_two_decisions_at_once_only_one_wins(real_store):
    assert race_decisions(*real_store) == ["already decided", "approved"]


@pytest.mark.integration
@needs_database
def test_postgres_store_two_proposals_at_once_only_one_wins(real_store):
    assert race_proposals(*real_store) == ["already open", "proposed"]


@pytest.mark.integration
@needs_database
def test_postgres_store_keeps_a_request_after_a_restart(real_store):
    store, rid = real_store
    audit = MemoryAuditor()
    store.change(rid, propose_as(rid, audit), create=True)
    store.change(rid, approve_as("c.owner", audit))
    again = PostgresProofStore(os.environ["GRC_DATABASE_URL"])                 # a new object, as after a restart
    again.create_tables()
    assert status_in(again, rid) == "approved"
