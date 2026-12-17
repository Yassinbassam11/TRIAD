"""G-09 part 2a: GRC stopped. Red's real sender talks to the real GRC code through a link the test can cut.

ACTUAL BEHAVIOUR, DIFFERS FROM docs/TESTING.md F4 ("Red/Blue use cached profiles; outbox delivers later"):

- There is no outbox (D-022, docs/PLAN.md section 9). After 3 tries Red's sender gives up and never sends the
  finding again. It returns ok=False and logs that the send failed. Nothing keeps the finding for later.
- Red has no code that fetches or caches asset profiles. Only Blue does.

Blue's cached profile marked stale is already covered, so it is not repeated here:
    test_grc_down_keeps_cached_profiles_and_marks_stale
    test_grc_down_uses_cached_profile_and_marks_stale
The sender's retry rules on their own are covered by:
    test_a_503_is_retried_with_the_same_event_id
    test_connection_errors_and_503_share_one_attempt_limit
"""

import importlib.util
import json
import logging
from datetime import UTC, datetime
from pathlib import Path

import pytest

pytest.importorskip("fastapi")  # from services/grc/requirements.txt
import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.store import MemoryStore  # noqa: E402
from red.report.sender import Reporter  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("purple_run", ROOT / "scripts" / "purple_run.py")
purple_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(purple_run)

pytestmark = pytest.mark.unit

LOST_RUN = "EXR-20261217-DOWN01"
NEXT_RUN = "EXR-20261217-BACK01"


class Link(httpx.BaseTransport):
    """The network between Red and GRC. The next `failures` requests are refused; later ones reach GRC."""

    def __init__(self, grc: TestClient, failures: int) -> None:
        self.grc, self.failures = grc, failures
        self.tried: list[str] = []  # event_id of every request Red made

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.tried.append(json.loads(request.read())["event_id"])
        if self.failures > 0:
            self.failures -= 1
            raise httpx.ConnectError("connection refused", request=request)
        answer = self.grc.post(request.url.path, content=request.content, headers=dict(request.headers))
        return httpx.Response(answer.status_code, content=answer.content, headers=answer.headers)


@pytest.fixture
def grc(monkeypatch):
    keys = {name: purple_run.fake_key(name) for name in purple_run.KEY_NAMES}
    for name, value in keys.items():
        monkeypatch.setenv(name, value)
    store = MemoryStore()
    with TestClient(create_app(store=store)) as client:
        yield client, store, keys


def send(link: Link, red_key: str, finding: dict, sleeps: list[float]):
    reporter = Reporter(grc_url="http://127.0.0.1:8003", triad_key=red_key, inner=link, sleep=sleeps.append)
    [result] = reporter.send_finding(finding, send_to_blue=False)
    return result


def test_grc_stopped_red_tries_3_times_then_gives_up(grc, caplog):
    client, store, keys = grc
    finding, _ = purple_run.stand_in_payloads(LOST_RUN, datetime.now(UTC))
    link, sleeps = Link(client, failures=3), []
    with caplog.at_level(logging.WARNING, logger="red.report.sender"):
        result = send(link, keys["RED_API_KEY"], finding, sleeps)

    assert (result.ok, result.status_code) == (False, None)
    assert "connection refused" in result.error
    assert len(link.tried) == 3 and len(set(link.tried)) == 1  # the same event_id each time
    assert len(sleeps) == 2  # it waits between tries
    assert "finding_send_failed target=grc" in caplog.text
    assert store.events() == [] and store.dead_letter == []


def test_grc_back_before_the_last_try_gets_the_finding_once(grc):
    client, store, keys = grc
    finding, _ = purple_run.stand_in_payloads(LOST_RUN, datetime.now(UTC))
    link = Link(client, failures=2)
    result = send(link, keys["RED_API_KEY"], finding, [])

    assert (result.ok, result.status_code, result.body["status"]) == (True, 202, "accepted")
    assert [e["payload"]["finding_id"] for e in store.events()] == [finding["finding_id"]]


def test_next_run_after_grc_returns_is_complete_and_the_lost_finding_is_absent(grc):
    client, store, keys = grc
    lost, _ = purple_run.stand_in_payloads(LOST_RUN, datetime.now(UTC))
    link = Link(client, failures=3)
    assert not send(link, keys["RED_API_KEY"], lost, []).ok

    # GRC is back (the link no longer fails). ACTUAL BEHAVIOUR: nothing arrives by itself.
    assert link.failures == 0 and len(link.tried) == 3
    assert store.events() == [] and client.app.state.live.history == []

    finding, incident = purple_run.stand_in_payloads(NEXT_RUN, datetime.now(UTC))
    assert send(link, keys["RED_API_KEY"], finding, []).body["status"] == "accepted"
    posted = purple_run.post(client, "incident contained", "/api/v1/incidents", keys["BLUE_API_KEY"],
                             purple_run.envelope(incident, "incident.opened", incident["contained_at"]))
    risk, changes = purple_run.risk_step(client, keys["GRC_API_KEY"], finding["finding_id"], incident["incident_id"])

    assert (posted["status"], risk["status"]) == ("STAND-IN", "PASS")
    assert [e["payload"]["exercise_run_id"] for e in store.events()] == [NEXT_RUN, NEXT_RUN]
    assert {c["source_id"] for c in changes} == {finding["finding_id"], incident["incident_id"]}
    assert lost["finding_id"] not in {c.source_id for c in client.app.state.live.history}
