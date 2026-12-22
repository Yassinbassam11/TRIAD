"""Send findings to GRC and Blue (Y-10).

Both services expose the same `POST /api/v1/findings` (docs/integration/CONTRACTS.md section
2, confirmed against `docs/ARCHITECTURE.md`'s data-flow diagram: "RED -> GRC" and "RED -> BLUE"
on this same path; both run at `127.0.0.1:8003` and `127.0.0.1:8002` by default in
`docker-compose.yml`, inside the Red allowlist). The finding is wrapped in one envelope with a
fixed `event_id`, so GRC and Blue see the **same finding_id** (Y-10 acceptance) and, if a POST
is retried, both treat the retry as the duplicate it is rather than a second finding.

This goes through `red.net.http.make_client` (the scoped transport), the same as every other
Red module that opens a connection: `test_scope.py::test_only_scope_and_net_can_open_connections`
enforces that rule project-wide, and it is a sound one even for the Red service's own calls to
its TRIAD peers, not only its offensive traffic.
"""

import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from red.net.http import BaseTransport, TransportError, make_client
from red.report.finding_json import utc_now
from red.scope import ScopeGuard
from triad_common.reliability import retry

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "1.0.0"  # contracts are frozen at 1.0.0 (D-025); never read from .env (CLAUDE.md contract rule)
MAX_RETRY_AFTER_S = 30  # Retry-After comes from the receiver, so it is capped


def _retry_after_s(response: Any) -> int:
    """Seconds to wait after a 503. 1 if the header is missing or not a whole number of seconds."""
    value = response.headers.get("Retry-After", "").strip()
    return min(int(value), MAX_RETRY_AFTER_S) if value.isdecimal() else 1


@dataclass(frozen=True)
class SendResult:
    target: str  # "grc" or "blue"
    status_code: int | None
    ok: bool
    error: str | None = None
    body: dict[str, Any] | None = None  # the parsed JSON reply, e.g. {"status": "accepted"|"duplicate", ...}


def build_envelope(finding: dict[str, Any], *, source_system: str = "red", event_id: str | None = None) -> dict:
    """Wrap one finding in the shared envelope (envelope.schema.json)."""
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "event_type": "finding.verified",
        "schema_version": SCHEMA_VERSION,
        "exercise_run_id": finding["exercise_run_id"],
        "source_system": source_system,
        "event_time": utc_now(),
        "provenance": "verified",
        "correlation": {"finding_id": finding["finding_id"]},
        "payload": finding,
    }


@dataclass
class Reporter:
    """POSTs the same envelope to GRC and Blue over the scoped transport (red.net.http).

    `blue_url` is optional: a caller that only has GRC up (Y-13's export script, when Blue is not
    running) passes `send_to_blue=False` to `send_finding` instead of giving a `blue_url`. An
    existing caller that gives both URLs and never passes `send_to_blue` keeps sending to both,
    exactly as before.
    """

    grc_url: str
    blue_url: str | None = None
    triad_key: str = ""
    guard: ScopeGuard | None = None
    inner: BaseTransport | None = None  # replaces the real network in tests
    timeout_s: float = 10.0
    retry_attempts: int = 3  # tries in total per target, for transport errors and 503 together
    sleep: Callable[[float], None] = time.sleep  # replaced in tests

    def _send(self, client: Any, url: str, envelope: dict, headers: dict[str, str], tries: list[int]) -> Any:
        """Retry only when no reply arrives or on 503, always with the same envelope (same event_id).

        Any other reply (202, 401, 403, 422, 500...) is returned at once: sending it again would not help.
        `tries` is a one-element list used as a mutable counter of POST attempts, so the caller can report
        how many tries were spent even when the retry budget runs out and a `TransportError` propagates.
        """

        def post() -> Any:
            tries[0] += 1
            return client.post(url, json=envelope, headers=headers)

        while True:
            response = retry(
                post, retry_on=(TransportError,), attempts=self.retry_attempts - tries[0], sleep=self.sleep
            )
            if response.status_code != 503 or tries[0] >= self.retry_attempts:
                return response
            delay = _retry_after_s(response)
            logger.warning("finding_send_busy url=%s status=503 attempt=%d retry_in_s=%d", url, tries[0], delay)
            self.sleep(delay)

    def _log_dropped(
        self, target: str, envelope: dict, *, tries: int, last_status: int | None = None, last_error: str | None = None
    ) -> None:
        """One explicit line when a finding is given up on after the retry budget (connection errors or 503).

        Only the envelope's own ids and the transport outcome go in: never a value or key from the reply body.
        """
        logger.warning(
            "finding_dropped target=%s finding_id=%s run_id=%s last_status=%s last_error=%s tries=%d",
            target,
            envelope["correlation"]["finding_id"],
            envelope["exercise_run_id"],
            last_status,
            last_error,
            tries,
        )

    def _post(self, client: Any, target: str, base_url: str, envelope: dict) -> SendResult:
        url = base_url.rstrip("/") + "/api/v1/findings"
        headers = {"X-TRIAD-Key": self.triad_key}
        tries = [0]
        try:
            response = self._send(client, url, envelope, headers, tries)
        except TransportError as error:
            logger.warning("finding_send_failed target=%s url=%s error=%s", target, url, error)
            self._log_dropped(target, envelope, tries=tries[0], last_error=str(error))
            return SendResult(target, None, False, str(error))
        ok = response.status_code in (200, 202)
        if not ok:
            logger.warning("finding_send_rejected target=%s url=%s status=%s", target, url, response.status_code)
            if response.status_code == 503:  # the only rejection reached after spending the retry budget
                self._log_dropped(target, envelope, tries=tries[0], last_status=503)
        else:
            logger.info(
                "finding_sent target=%s url=%s status=%s finding_id=%s",
                target, url, response.status_code, envelope["correlation"]["finding_id"],
            )
        try:
            body = response.json()
        except ValueError:
            body = None
        return SendResult(target, response.status_code, ok, body=body)

    def send_finding(self, finding: dict[str, Any], *, send_to_blue: bool = True) -> list[SendResult]:
        """Send the same finding (same envelope event_id) to GRC, and to Blue unless `send_to_blue=False`.

        Raises ValueError if `send_to_blue` is true (the default, for existing callers) and no `blue_url`
        was given: that combination was always a caller mistake, just one `send_finding` used to catch by
        trying to POST to blue_url=None instead of saying so.
        """
        if send_to_blue and not self.blue_url:
            raise ValueError("send_to_blue is True but no blue_url was given")
        envelope = build_envelope(finding)
        run_id = envelope["exercise_run_id"]
        with make_client(run_id, guard=self.guard, inner=self.inner, timeout=self.timeout_s) as client:
            results = [self._post(client, "grc", self.grc_url, envelope)]
            if send_to_blue:
                results.append(self._post(client, "blue", self.blue_url, envelope))
            return results
