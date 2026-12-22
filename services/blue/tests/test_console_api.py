"""O-08: blue-console-api, the read-only Blue data for the SOC Analyst page. With TRIAD_BLUE_TEST_URL (blue_svc role)
the last test also runs the SQL on a real Postgres."""

import os

import psycopg
import pytest
from blue import console_api
from blue.console_api import PostgresReader, create_app
from fastapi.testclient import TestClient

KEY = {"X-TRIAD-Key": "console-key"}


class Reader:
    def __init__(self, rows=None, error=None):
        self.answer, self.error, self.asked = rows, error, []

    def rows(self, sql, params):
        self.asked.append((sql, params))
        if self.error:
            raise self.error
        return self.answer


def api(reader, key="console-key") -> TestClient:
    return TestClient(create_app(reader, key))


@pytest.mark.unit
@pytest.mark.parametrize("path", ["/internal/v1/alerts", "/internal/v1/triage", "/internal/v1/events?id=EVT-1",
                                  "/internal/v1/containment"])
def test_only_the_console_key_is_served(path):
    reader = Reader([])
    assert api(reader).get(path).status_code == 401
    assert api(reader).get(path, headers={"X-TRIAD-Key": "blue-key"}).status_code == 401
    assert api(reader, key="").get(path, headers=KEY).status_code == 503     # not configured: serves nobody
    assert reader.asked == []
    assert api(reader).get(path, headers=KEY).status_code == 200


@pytest.mark.unit
def test_rows_are_passed_on_and_a_missing_table_is_a_note():
    body = api(Reader([{"detection_id": "DET-1", "severity": "high"}])).get("/internal/v1/alerts", headers=KEY).json()
    assert body == {"alerts": [{"detection_id": "DET-1", "severity": "high"}], "note": ""}
    body = api(Reader(None)).get("/internal/v1/alerts", headers=KEY).json()
    assert body["alerts"] == [] and "O-03" in body["note"]
    reader = Reader([{"detection_id": "DET-1", "verdict": "needs_review"}])
    assert api(reader).get("/internal/v1/triage?limit=7", headers=KEY).json()["briefs"][0]["detection_id"] == "DET-1"
    assert reader.asked == [(console_api.BRIEFS, (7,))]
    body = api(Reader(None)).get("/internal/v1/triage", headers=KEY).json()
    assert body["briefs"] == [] and "O-04" in body["note"]


@pytest.mark.unit
def test_events_are_asked_by_id_and_the_list_is_bounded():
    reader = Reader([])
    client = api(reader)
    assert client.get("/internal/v1/events?id=EVT-1&id=EVT-2", headers=KEY).status_code == 200
    assert reader.asked == [(console_api.EVENTS, (["EVT-1", "EVT-2"],))]
    assert client.get("/internal/v1/events", headers=KEY).status_code == 422
    assert client.get("/internal/v1/events", params={"id": ["x"] * 101}, headers=KEY).status_code == 422
    assert client.get("/internal/v1/alerts?limit=0", headers=KEY).status_code == 422


@pytest.mark.unit
def test_database_down_is_503_without_connection_details():
    response = api(Reader(error=psycopg.OperationalError("host 10.0.0.1 password"))).get(
        "/internal/v1/containment", headers=KEY)
    assert response.status_code == 503 and "10.0.0.1" not in response.text


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("TRIAD_BLUE_TEST_URL"), reason="set TRIAD_BLUE_TEST_URL")
def test_reader_is_read_only_on_a_real_database():
    reader = PostgresReader(os.environ["TRIAD_BLUE_TEST_URL"])
    assert reader.rows("SELECT to_jsonb(t) FROM blue.no_such_table t LIMIT %s", (1,)) is None
    for sql, params in ((console_api.ALERTS, (5,)), (console_api.BRIEFS, (5,)),
                        (console_api.EVENTS, (["EVT-1"],)), (console_api.STEPS, (5,))):
        rows = reader.rows(sql, params)
        assert rows is None or all(isinstance(row, dict) for row in rows)
    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        reader.rows("CREATE TABLE blue.should_not_exist (n int)", ())
