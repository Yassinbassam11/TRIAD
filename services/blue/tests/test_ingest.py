"""Unit tests for the raw log intake (H-05). No database: the store is a list in memory."""

import json

import pytest
from blue.ingest.app import create_app
from blue.ingest.records import IngestError, check_tag, parse_batch
from fastapi.testclient import TestClient

pytestmark = pytest.mark.unit
TOKEN = "unit-test-token"  # noqa: S105 - test value, not a secret


class MemoryStore:
    def __init__(self):
        self.rows = []

    def create_table(self):
        pass

    def save(self, rows):
        self.rows.extend(rows)

    def counts(self, minutes):
        return [{"source": "sysmon", "events": len(self.rows), "last_received_at": "2026-12-08T10:00:00+00:00"}]


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("INGEST_TOKEN", TOKEN)
    store = MemoryStore()
    with TestClient(create_app(store)) as test_client:
        test_client.store = store
        yield test_client


def post(client, body, tag="sysmon.dc01", token=TOKEN):
    headers = {"X-Fluent-Tag": tag} if tag else {}
    if token:
        headers["X-Ingest-Token"] = token
    return client.post("/ingest/raw", content=json.dumps(body), headers=headers)


@pytest.mark.parametrize("tag, expected", [
    ("Windows_Security.DC01", ("windows_security.dc01", "windows_security")),
    ("opnsense.syslog", ("opnsense.syslog", "opnsense")),
    ("auditd.lnx-app01", ("auditd.lnx-app01", "auditd")),
])
def test_check_tag(tag, expected):
    assert check_tag(tag) == expected


@pytest.mark.parametrize("tag", [None, "", "sysmon", "nginx.web01", "sysmon.dc01; DROP TABLE x", "sysmon."])
def test_check_tag_rejects(tag):
    with pytest.raises(IngestError):
        check_tag(tag)


def test_parse_batch_keeps_records_unchanged():
    records = [{"EventID": 4769, "Computer": "DC01"}, {"message": "<134>1 2026-12-08T10:00:00Z fw filterlog ..."}]
    rows = parse_batch("windows_security.dc01", json.dumps(records).encode())
    assert [r.record for r in rows] == records
    assert {r.source for r in rows} == {"windows_security"}


@pytest.mark.parametrize("body", [b"not json", b"[]", b"[1, 2]", b"[{}]", b"\xff\xfe"])
def test_parse_batch_rejects_bad_bodies(body):
    with pytest.raises(IngestError):
        parse_batch("sysmon.dc01", body)


def test_ingest_accepts_a_batch(client):
    answer = post(client, [{"EventID": 1}, {"EventID": 13}])
    assert answer.status_code == 202
    assert answer.json() == {"accepted": 2, "tag": "sysmon.dc01"}
    assert len(client.store.rows) == 2


def test_ingest_needs_the_token(client):
    assert post(client, [{"EventID": 1}], token=None).status_code == 401
    assert post(client, [{"EventID": 1}], token="wrong").status_code == 401  # noqa: S106
    assert client.store.rows == []


def test_ingest_rejects_unknown_source_with_422(client):
    answer = post(client, [{"EventID": 1}], tag="nginx.web01")
    assert answer.status_code == 422
    assert "unknown source" in answer.json()["detail"]


def test_ingest_refuses_when_server_has_no_token(client, monkeypatch):
    monkeypatch.delenv("INGEST_TOKEN")
    assert post(client, [{"EventID": 1}]).status_code == 503


def test_stats_and_health(client):
    post(client, [{"EventID": 1}])
    assert client.get("/healthz").json() == {"status": "ok"}
    stats = client.get("/ingest/stats", headers={"X-Ingest-Token": TOKEN}).json()
    assert stats["sources"][0]["events"] == 1
