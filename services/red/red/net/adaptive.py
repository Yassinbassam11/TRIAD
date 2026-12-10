"""Adaptive WAF / rate-limit evasion (Y-12, stretch, SRS E01-01 / 418-R3S).

On a 403 (WAF block) or 429 (rate limit) response, switches strategy -- timing,
encoding, or path -- and retries once, logging the switch so a reviewer can see
when and why the agent changed behaviour ("Log shows the strategy change after a
block", the task's own deliverable). The switch is sticky: once blocked, later
calls on the same `AdaptiveRequester` start from the new strategy, not back at
"direct", since a real WAF rule that blocked the first request would block a
repeat of the same shape again.

This wraps `HttpTool` (Y-05) and does not touch `red.scope` or `red.net.http`
underneath it: every retry still goes through the same scoped, pinned-IP
transport as the original request. Only the request's own shape (timing,
encoding, path) changes.
"""

import logging
import time
from dataclasses import dataclass
from urllib.parse import quote, urlsplit, urlunsplit

from red.adapters.http import HttpResult, HttpTool

logger = logging.getLogger(__name__)

BLOCKED_STATUSES = frozenset({403, 429})


@dataclass(frozen=True)
class Strategy:
    name: str
    description: str


# Order matters: each later strategy is tried only after the one before it got blocked.
STRATEGIES: tuple[Strategy, ...] = (
    Strategy("direct", "send the request unchanged"),
    Strategy("timing_backoff", "wait before retrying, in case this was a rate limit"),
    Strategy("path_case_variant", "vary the path's letter case, in case the WAF rule is case-sensitive"),
    Strategy("percent_encoding", "percent-encode the path's slashes, in case the WAF decodes once but the app twice"),
)


@dataclass(frozen=True)
class StrategySwitch:
    """One record of an observed block and the strategy change that followed it."""

    status: int
    from_strategy: str
    to_strategy: str
    url: str


def _case_variant(path: str) -> str:
    """Upper the letters at even positions, lower the rest. Deterministic, so a retry of the
    same path always produces the same variant (useful for tests and for comparing runs)."""
    return "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(path))


def _percent_encode_slashes(path: str) -> str:
    segments = path.split("/")
    return "%2F".join(quote(segment, safe="") for segment in segments)


def _apply_strategy(strategy: Strategy, url: str) -> str:
    if strategy.name not in ("path_case_variant", "percent_encoding"):
        return url
    parts = urlsplit(url)
    if strategy.name == "path_case_variant":
        new_path = _case_variant(parts.path)
    else:
        new_path = _percent_encode_slashes(parts.path)
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


class AdaptiveRequester:
    """Sends through `http`, switching strategy on a block. One instance per run of
    requests against one target, so the sticky strategy applies across calls."""

    def __init__(self, http: HttpTool, *, backoff_seconds: float = 0.5) -> None:
        self._http = http
        self._backoff_seconds = backoff_seconds
        self._strategy_index = 0
        self.switches: list[StrategySwitch] = []

    @property
    def current_strategy(self) -> Strategy:
        return STRATEGIES[self._strategy_index]

    def request(self, method: str, url: str, **kwargs) -> HttpResult:
        result = self._send(method, url, **kwargs)
        if result.status in BLOCKED_STATUSES and self._strategy_index < len(STRATEGIES) - 1:
            blocked = self.current_strategy
            self._strategy_index += 1
            switched_to = self.current_strategy
            logger.info(
                "adaptive_strategy_switch status=%d from=%s to=%s url=%s",
                result.status, blocked.name, switched_to.name, url,
            )
            self.switches.append(StrategySwitch(result.status, blocked.name, switched_to.name, url))
            result = self._send(method, url, **kwargs)
        return result

    def _send(self, method: str, url: str, **kwargs) -> HttpResult:
        strategy = self.current_strategy
        if strategy.name == "timing_backoff" and self._backoff_seconds:
            time.sleep(self._backoff_seconds)
        return self._http.request(method, _apply_strategy(strategy, url), **kwargs)
