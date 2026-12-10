import pytest

from triad_common.reliability import backoff_delay, retry

pytestmark = pytest.mark.unit


class Flaky:
    def __init__(self, failures: int, error: Exception | None = None):
        self.failures, self.error, self.calls = failures, error or ConnectionError("down"), 0

    def __call__(self):
        self.calls += 1
        if self.calls <= self.failures:
            raise self.error
        return "ok"


def test_succeeds_after_transient_failures():
    waits = []
    fn = Flaky(2)
    assert retry(fn, retry_on=(ConnectionError,), attempts=3, sleep=waits.append) == "ok"
    assert fn.calls == 3 and len(waits) == 2
    assert 0.5 <= waits[0] <= 0.55 and 1.0 <= waits[1] <= 1.1          # back-off doubles, jitter <= 10 %


def test_gives_up_after_last_attempt():
    fn = Flaky(5)
    with pytest.raises(ConnectionError):
        retry(fn, retry_on=(ConnectionError,), attempts=3, sleep=lambda _: None)
    assert fn.calls == 3


def test_other_errors_are_not_retried():
    fn = Flaky(1, ValueError("bad request"))
    with pytest.raises(ValueError):
        retry(fn, retry_on=(ConnectionError,), attempts=3, sleep=lambda _: None)
    assert fn.calls == 1


def test_delay_is_capped():
    assert [backoff_delay(n, base=1, max_delay=5) for n in (1, 2, 3, 4, 5)] == [1, 2, 4, 5, 5]
