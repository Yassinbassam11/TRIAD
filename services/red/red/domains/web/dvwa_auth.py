"""DVWA authentication helper (standalone addition, not wired into the planner).

The 2026-12-24 unseen-target follow-up (`docs/evidence/red/2026-12-24_unseen-target-dvwa.md`)
found DVWA's login form works through the existing `HttpTool`, but needs its own CSRF-token
dance: every form on DVWA carries a `user_token` hidden field that is re-fetched and resent
each time, the same convention its setup and security pages use. This module is the one place
that dance lives, mirroring `juice_auth.py`'s role for Juice Shop, so every new DVWA-targeting
module below shares one tested login path instead of six copies of the same scraping code.

`HttpTool` keeps cookies for the life of one session (see its own docstring), so `login()` and
`set_security_low()` only need to be called once each, on the same `HttpTool`, before any
vulnerable page is visited.

**Honest limitation:** the `user_token` extraction is a plain substring scrape (no HTML parser)
because the token always appears in the same `name='user_token' ... value='...'` shape on every
DVWA page this was checked against (login, security, setup). A DVWA version that changes that
markup would make `_extract_token` return `None`, and both functions would then return False
rather than send a malformed request.
"""

import re

from red.adapters.http import HttpTool

LOGIN_PATH = "/login.php"
SECURITY_PATH = "/security.php"
# Documented default account on every vanilla DVWA image; not a secret.
DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "password"  # noqa: S105 - lab-only, DVWA's own published default

_TOKEN_RE = re.compile(r"user_token['\"]?\s+value=['\"]([a-f0-9]{32})['\"]")


def _extract_token(html_text: str) -> str | None:
    match = _TOKEN_RE.search(html_text)
    return match.group(1) if match else None


def login(
    http: HttpTool, base_url: str, *, username: str = DEFAULT_USERNAME, password: str = DEFAULT_PASSWORD,
) -> bool:
    """Log in on `http`'s own session. Returns True only if DVWA actually redirects past login.php
    (its real success/failure signal -- the `Location` header, not any word in the body; the
    2026-12-24 evidence found DVWA's body never says anything a generic `signal` could use)."""
    base = base_url.rstrip("/")
    page = http.request("GET", base + LOGIN_PATH)
    token = _extract_token(page.text)
    if token is None:
        return False
    result = http.request(
        "POST", base + LOGIN_PATH,
        data={"username": username, "password": password, "Login": "Login", "user_token": token},
    )
    return result.status in (302, 200) and "login.php" not in result.headers.get("location", "/login.php")


def set_security_low(http: HttpTool, base_url: str) -> bool:
    """Set DVWA's security level to "low" (every vulnerability is reachable unmodified there).
    Must be called after `login()` on the same session; returns False, never raises, if the
    security page itself is unreachable (e.g. not logged in)."""
    base = base_url.rstrip("/")
    page = http.request("GET", base + SECURITY_PATH)
    token = _extract_token(page.text)
    if token is None:
        return False
    result = http.request(
        "POST", base + SECURITY_PATH,
        data={"security": "low", "seclev_submit": "Submit", "user_token": token},
    )
    return result.status in (200, 302)


def login_and_set_security_low(
    http: HttpTool, base_url: str, *, username: str = DEFAULT_USERNAME, password: str = DEFAULT_PASSWORD,
) -> bool:
    """Convenience for every module below: both steps, in order. Returns True only if both did."""
    return login(http, base_url, username=username, password=password) and set_security_low(http, base_url)
