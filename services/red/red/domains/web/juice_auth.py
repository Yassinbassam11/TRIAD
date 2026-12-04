"""Juice Shop authentication helpers (Y-06, reused by Y-07).

Several attacks need a logged-in session (the SSRF image-URL feature, business-logic tests).
`register` creates a throwaway lab account and `login` returns its JWT. Both talk only through
the given scoped `HttpTool`, so the scope guard and the run ID still apply.

Endpoint shapes (`/api/Users/`, `/rest/user/login`, the auth token in `authentication.token`)
are Juice Shop's and are exercised by the lab test; the login parser tolerates any other shape
by returning None rather than raising.
"""

import json

from red.adapters.http import HttpTool
from red.lab import JUICE_SHOP

REGISTER_PATH = "/api/Users/"
LOGIN_PATH = "/rest/user/login"
# Weak but policy-valid; this is a throwaway account on the isolated lab, not a secret.
LAB_PASSWORD = "Lab-Pass123!"  # noqa: S105 - lab-only credential


def register(http: HttpTool, base_url: str, email: str, password: str = LAB_PASSWORD) -> bool:
    """Create a lab account. Returns True on success; an already-existing email is not an error."""
    result = http.request(
        "POST", base_url.rstrip("/") + REGISTER_PATH,
        json={"email": email, "password": password, "passwordRepeat": password},
    )
    return result.status in (200, 201)


def login(http: HttpTool, base_url: str, email: str, password: str = LAB_PASSWORD) -> str | None:
    """Return the JWT from `authentication.token`, or None if login failed or the shape differed."""
    result = http.request("POST", base_url.rstrip("/") + LOGIN_PATH, json={"email": email, "password": password})
    if result.status != 200:
        return None
    try:
        token = json.loads(result.text)["authentication"]["token"]
    except (ValueError, KeyError, TypeError):
        return None
    return token if isinstance(token, str) and token else None


def register_and_login(
    http: HttpTool, base_url: str = JUICE_SHOP, *, email: str, password: str = LAB_PASSWORD,
) -> str | None:
    """Create the account (ignoring "already exists") and return its JWT."""
    register(http, base_url, email, password)
    return login(http, base_url, email, password)
