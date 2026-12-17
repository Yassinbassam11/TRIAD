"""HTTP tool (Y-05)."""

import time
from collections.abc import Mapping
from dataclasses import dataclass

from red.net.http import make_client, set_client_attack_stage
from red.net.record import FlowLog, RecordingTransport
from red.scope import ScopeGuard


@dataclass(frozen=True)
class HttpResult:
    status: int
    headers: Mapping[str, str]  # case-insensitive
    text: str
    url: str  # final URL, after any redirects
    elapsed_ms: float


class HttpTool:
    """One session: cookies are kept between requests.

    ScopeViolation and httpx errors are raised to the caller.
    """

    def __init__(
        self, run_id: str, *, guard: ScopeGuard | None = None, flows: FlowLog | None = None,
        timeout: float = 10.0, inner=None,  # replaces the network in tests
        attack_stage: str | None = None,  # SRS M01-03: default is no X-Attack-Stage header
    ) -> None:
        if flows is not None:
            inner = RecordingTransport(flows, inner)
        self._client = make_client(run_id, guard=guard, inner=inner, timeout=timeout, attack_stage=attack_stage)

    def set_attack_stage(self, stage: str | None) -> None:
        """Set the attack stage put on this tool's later requests (e.g. a chain step). Refuses a bad value."""
        set_client_attack_stage(self._client, stage)

    def request(
        self, method: str, url: str, *, params=None, headers=None, json=None, data=None,
        follow_redirects: bool = False,
    ) -> HttpResult:
        started = time.perf_counter()  # response.elapsed is not set once the recorder has read the body
        response = self._client.request(
            method, url, params=params, headers=headers, json=json, data=data, follow_redirects=follow_redirects,
        )
        return HttpResult(
            status=response.status_code,
            headers=response.headers,
            text=response.text,
            url=str(response.url),
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpTool":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
