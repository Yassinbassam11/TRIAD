"""The gate's calls to blue-soar (docs/blue/SOAR_API.md). It keeps two failures apart:

NotSent        blue-soar did not take the request, so no device was touched. The decision can wait for a human again.
OutcomeUnknown the request was sent but no usable answer came back. A device may have been changed: never retried.
"""

import httpx

from blue.soar.base import Action

TIMEOUT = httpx.Timeout(45, connect=5)   # shorter than the 60 s the console waits for the gate (O-08)


class NotSent(Exception):
    pass


class OutcomeUnknown(Exception):
    pass


class SoarClient:
    def __init__(self, base_url: str, key: str, adapters: dict[str, str], transport: httpx.BaseTransport | None = None):
        self.url, self.key = base_url.rstrip("/") + "/soar/v1/actions", key
        self.adapters, self.transport = adapters, transport       # action kind -> blue-soar adapter name

    def run(self, action: Action) -> dict:
        """Returns blue-soar's answer: action_id, status (contained, dry_run, denied, failed_containment), detail."""
        body = {"kind": action.kind, "target": action.target, "adapter": self.adapters[action.kind],
                "requested_by": action.requested_by, "reason": action.reason[:500], "incident_id": action.incident_id,
                "ttl_minutes": action.ttl_minutes, "execute": True}   # blue-soar has its own second switch
        try:
            with httpx.Client(timeout=TIMEOUT, transport=self.transport) as client:
                response = client.post(self.url, json=body, headers={"X-SOAR-Key": self.key})
        except (httpx.ConnectError, httpx.ConnectTimeout) as error:
            raise NotSent(f"blue-soar is not reachable ({type(error).__name__})") from error
        except httpx.HTTPError as error:
            raise OutcomeUnknown(f"no answer from blue-soar ({type(error).__name__})") from error
        if response.status_code == 503 or 400 <= response.status_code < 500:     # refused before any device call
            raise NotSent(f"blue-soar refused the request ({response.status_code}): {response.text[:300]}")
        try:
            response.raise_for_status()
            answer = response.json()
            return {"action_id": answer["action_id"], "status": answer["status"], "detail": answer["detail"]}
        except (httpx.HTTPStatusError, ValueError, KeyError, TypeError) as error:
            raise OutcomeUnknown(f"unusable answer from blue-soar ({response.status_code})") from error
