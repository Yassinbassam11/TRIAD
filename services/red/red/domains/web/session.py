"""Session fixation check (Y-06). Targets Juice Shop by default.

Three separate sessions, so no other cookie can leak into the proof: the victim (gets a
pre-login cookie, then logs in while holding it) and two clean attacker requests that send only
that old value, one before the login and one after.

Without a pre-login cookie there is nothing to fix, so the result is INCONCLUSIVE. Juice Shop
uses a token that its browser code stores after login, so this is the expected result there.
"""

from collections.abc import Callable

from red.adapters.http import HttpResult, HttpTool
from red.domains.web.juice_auth import register_and_login
from red.lab import JUICE_SHOP
from red.verify.export_gate import keep
from red.verify.oracle import Candidate, Proof, Verdict, VerifiedFinding
from red.verify.oracles.oob import new_token
from red.verify.oracles.session_fixation import SessionFixationOracle

COOKIE_NAME = "token"
PROTECTED_PATH = "/rest/user/whoami"

# Logs the account in on the given session. Returns True on success.
Login = Callable[[HttpTool, str, str], bool]


def _juice_login(http: HttpTool, base_url: str, email: str) -> bool:
    return register_and_login(http, base_url, email=email) is not None


def _candidate(url: str) -> Candidate:
    return Candidate(
        domain="web_session",
        title="Session fixation: session cookie is not rotated at login",
        cwe_id="CWE-384",
        stride_category="Spoofing",
        mitre_technique_id="T1190",
        target=url,
        severity="high",
    )


def _cookie_value(result: HttpResult, name: str) -> str | None:
    for header in result.headers.get_list("set-cookie"):
        key, _, value = header.split(";", 1)[0].partition("=")
        if key.strip() == name and value:
            return value.strip()
    return None


def run(
    new_http: Callable[[], HttpTool], *, base_url: str = JUICE_SHOP, cookie_name: str = COOKIE_NAME,
    cookie_path: str = "/", protected_path: str = PROTECTED_PATH, login: Login = _juice_login,
    email: str | None = None,
) -> VerifiedFinding | None:
    """`new_http` returns a new session with an empty cookie jar. `email` marks the account."""
    email = email or f"fix-{new_token()}@horusmart.lab"
    base = base_url.rstrip("/")
    protected = base + protected_path
    candidate = _candidate(protected)

    def inconclusive(reason: str) -> None:
        proof = Proof(SessionFixationOracle.name, "a pre-login session cookie and a working login", reason)
        return keep(candidate, Verdict.INCONCLUSIVE, proof)

    def replay(value: str) -> HttpResult:
        with new_http() as attacker:
            return attacker.request("GET", protected, headers={"Cookie": f"{cookie_name}={value}"})

    with new_http() as victim:
        value = _cookie_value(victim.request("GET", base + cookie_path), cookie_name)
        if value is None:
            return inconclusive(f"no '{cookie_name}' cookie was set before login")
        before = replay(value)
        if not login(victim, base, email):  # the victim's cookie jar sends the old value
            return inconclusive("login failed")
        after = replay(value)

    verdict, proof = SessionFixationOracle(
        before, after, email,
        requests=[
            {"method": "GET", "path": cookie_path, "note": f"receive '{cookie_name}' cookie"},
            {"method": "GET", "path": protected_path, "note": "only the old cookie, before login"},
            {"method": "LOGIN", "path": "", "note": f"log in as {email} while holding the old cookie"},
            {"method": "GET", "path": protected_path, "note": "only the old cookie, after login"},
        ],
    ).judge()
    return keep(candidate, verdict, proof)
