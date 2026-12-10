"""Retry with exponential back-off (H-08 / INT-03). Shared by Red, Blue and GRC.

    from triad_common.reliability import retry
    profiles = retry(lambda: fetch_profiles(url), retry_on=(httpx.TransportError,), attempts=3)

- Only the exceptions in `retry_on` are retried: a timeout or a refused connection may fix itself, a 4xx or a
  schema error will not, so those are raised at once.
- Delay before attempt n+1: base * 2**(n-1), at most max_delay, plus up to 10 % random jitter so several services do
  not retry at the same moment.
- `sleep` can be replaced in tests.
"""

import logging
import random
import time
from collections.abc import Callable
from typing import TypeVar

log = logging.getLogger(__name__)
T = TypeVar("T")


def backoff_delay(attempt: int, base: float = 0.5, max_delay: float = 30.0) -> float:
    """Seconds to wait after failed attempt number `attempt` (1, 2, ...), without jitter."""
    return min(max_delay, base * 2 ** (attempt - 1))


def retry(fn: Callable[[], T], *, retry_on: tuple[type[BaseException], ...], attempts: int = 3,
          base: float = 0.5, max_delay: float = 30.0, sleep: Callable[[float], None] = time.sleep) -> T:
    if attempts < 1:
        raise ValueError("attempts must be at least 1")
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except retry_on as error:
            if attempt == attempts:
                raise
            delay = backoff_delay(attempt, base, max_delay)
            delay += random.uniform(0, delay / 10)  # noqa: S311 - jitter, not security
            log.warning("attempt %d/%d failed (%s), retrying in %.1fs", attempt, attempts, error, delay)
            sleep(delay)
    raise AssertionError("unreachable")
