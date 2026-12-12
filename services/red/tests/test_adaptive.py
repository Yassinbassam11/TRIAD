"""Y-12 (stretch): on a 403/429 the requester switches strategy (timing, encoding, path)
and logs the switch. "Log shows the strategy change after a block" is the task's own
deliverable, so these tests check the log record, not just the returned status."""

import logging

import pytest
from red.adapters.http import HttpResult
from red.net.adaptive import STRATEGIES, AdaptiveRequester

pytestmark = pytest.mark.unit

URL = "http://127.0.0.1:8081/api/widgets/abc"


class FakeHttp:
    """Returns the next queued status; records exactly what was sent (method, url, kwargs)."""

    def __init__(self, statuses):
        self._statuses = list(statuses)
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        status = self._statuses.pop(0)
        return HttpResult(status=status, headers={}, text="", url=url, elapsed_ms=1.0)


def test_a_200_never_switches_strategy():
    http = FakeHttp([200])
    requester = AdaptiveRequester(http, backoff_seconds=0)
    result = requester.request("GET", URL)
    assert result.status == 200
    assert requester.current_strategy.name == "direct"
    assert requester.switches == []


def test_a_403_switches_from_direct_to_timing_backoff_and_logs_it(caplog):
    http = FakeHttp([403, 200])
    requester = AdaptiveRequester(http, backoff_seconds=0)
    with caplog.at_level(logging.INFO):
        result = requester.request("GET", URL)
    assert result.status == 200
    assert requester.current_strategy.name == "timing_backoff"
    assert len(requester.switches) == 1
    assert requester.switches[0].status == 403
    assert requester.switches[0].from_strategy == "direct"
    assert requester.switches[0].to_strategy == "timing_backoff"
    assert any("adaptive_strategy_switch" in r.message for r in caplog.records)
    assert len(http.calls) == 2  # the blocked attempt, then the retry


def test_a_429_switches_strategy_the_same_way_as_a_403():
    http = FakeHttp([429, 200])
    requester = AdaptiveRequester(http, backoff_seconds=0)
    requester.request("GET", URL)
    assert requester.switches[0].status == 429


def test_the_switch_is_sticky_across_calls():
    """A later call on the same requester starts from the strategy the last block left it on,
    not back at "direct" -- a real WAF rule that blocked one shape would block it again."""
    http = FakeHttp([403, 200, 403, 200])
    requester = AdaptiveRequester(http, backoff_seconds=0)
    requester.request("GET", URL)
    assert requester.current_strategy.name == "timing_backoff"
    requester.request("GET", URL)
    assert requester.current_strategy.name == "path_case_variant"
    assert len(requester.switches) == 2


def test_path_case_variant_actually_changes_the_request_sent():
    # Each call switches strategy at most once (on its own first block) and then sends the
    # new strategy's retry: direct -> blocked -> timing_backoff -> blocked (call 1 ends here,
    # on timing_backoff) -> blocked again -> path_case_variant (call 2).
    http = FakeHttp([403, 403, 403, 200])
    requester = AdaptiveRequester(http, backoff_seconds=0)
    requester.request("GET", URL)
    requester.request("GET", URL)
    assert requester.current_strategy.name == "path_case_variant"
    _, sent_url, _ = http.calls[-1]
    assert sent_url != URL
    assert sent_url.lower().endswith("/api/widgets/abc")  # same path, different case


def test_percent_encoding_strategy_escapes_the_path_slashes():
    http = FakeHttp([403, 403, 403, 403, 403, 200])
    requester = AdaptiveRequester(http, backoff_seconds=0)
    requester.request("GET", URL)
    requester.request("GET", URL)
    requester.request("GET", URL)
    assert requester.current_strategy.name == "percent_encoding"
    _, sent_url, _ = http.calls[-1]
    assert "%2F" in sent_url


def test_once_the_last_strategy_is_reached_it_stops_switching():
    last = STRATEGIES[-1].name
    http = FakeHttp([403] * 10 + [200])
    requester = AdaptiveRequester(http, backoff_seconds=0)
    # Drive it through every strategy; it should settle on the last one and stay there.
    for _ in range(len(STRATEGIES) - 1):
        requester.request("GET", URL)
    assert requester.current_strategy.name == last
    switches_so_far = len(requester.switches)
    requester.request("GET", URL)  # still 403: no further strategy to switch to
    assert requester.current_strategy.name == last
    assert len(requester.switches) == switches_so_far


def test_timing_backoff_strategy_actually_waits(monkeypatch):
    slept = []
    monkeypatch.setattr("red.net.adaptive.time.sleep", lambda seconds: slept.append(seconds))
    http = FakeHttp([403, 200])
    requester = AdaptiveRequester(http, backoff_seconds=1.5)
    requester.request("GET", URL)
    assert slept == [1.5]  # only the retry (now on timing_backoff) sleeps, not the first try
