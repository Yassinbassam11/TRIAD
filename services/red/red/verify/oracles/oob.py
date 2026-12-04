"""Out-of-band callback oracle (Y-06). Shared by SSRF and reflected XSS.

The attack plants a unique token in a URL it tries to make something else fetch: the target
server (SSRF) or the victim's browser (XSS). A hit at the lab listener carrying that token
proves the fetch happened. No hit means no proof -- a reflected payload that never executed
is rejected, not kept.

The listener is `lab/oob-listener`; `GET /hits?token=...` returns the matching hits. We also
re-check the token inside each returned hit, so a hit for a different token can never verify
this candidate.
"""

import json
import secrets

from red.adapters.http import HttpTool
from red.lab import OOB_LISTENER
from red.verify.oracle import Oracle, Proof, Verdict


def new_token() -> str:
    """A unique, URL-safe, log-safe token for one attempt (hex only)."""
    return "t" + secrets.token_hex(8)


def _parse_hits(text: str) -> list:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    return data if isinstance(data, list) else []


def _carries_token(hit: object, token: str) -> bool:
    return token in json.dumps(hit)


class OobCallbackOracle(Oracle):
    name = "oob_callback"

    def __init__(
        self, http: HttpTool, token: str, *, listener: str = OOB_LISTENER, requests: list[dict] | None = None,
    ) -> None:
        self._http = http
        self._token = token
        self._listener = listener.rstrip("/")
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        expected = f"lab listener receives a request carrying token {self._token}"
        result = self._http.request("GET", f"{self._listener}/hits", params={"token": self._token})
        hits = [hit for hit in _parse_hits(result.text) if _carries_token(hit, self._token)]
        if hits:
            observed = json.dumps(hits[0])[:1000]
            return Verdict.VERIFIED, Proof(self.name, expected, observed, self._requests)
        return Verdict.REJECTED, Proof(self.name, expected, "no listener hit for this token", self._requests)
