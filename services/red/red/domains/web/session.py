"""Session fixation and session hijacking checks (Y-06). Target Juice Shop by default.

Fixation (`run`): three separate sessions, so no other cookie can leak into the proof: the
victim (gets a pre-login cookie, then logs in while holding it) and two clean attacker
requests that send only that old value, one before the login and one after.

Without a pre-login cookie there is nothing to fix, so the result is INCONCLUSIVE. Juice Shop
uses a token that its browser code stores after login, so this is the expected result there.

Hijacking (`run_hijack`): a different question from fixation -- not "does the value change at
login", but "once the victim HAS a live, valid session token, is it fully reusable by anyone
who gets hold of it". The victim logs in normally and the token their own login issues is
captured, then replayed from a second, independent client that performs no login of its own.

Everything both checks need to point at another target was already a parameter before this
note (`base_url`, `cookie_name`, `cookie_path`, `protected_path`, `login`) -- this is the
pattern `sqli_blind.py`'s own `login`/`success_check` parameters copied (2026-12-24,
docs/evidence/red/2026-12-24_unseen-target-dvwa.md's "unseen target" follow-up). The one piece
of `run_hijack` that was still hard-coded to Juice Shop's own convention -- sending the
captured token as BOTH a Bearer header and a cookie (`_auth_headers`) -- is now also a
parameter, `auth_headers`, with that same behaviour as its unchanged default.
"""

from collections.abc import Callable

from red.adapters.http import HttpResult, HttpTool
from red.domains.web.juice_auth import register_and_login
from red.lab import JUICE_SHOP
from red.verify.export_gate import keep
from red.verify.oracle import Candidate, Proof, Verdict, VerifiedFinding
from red.verify.oracles.oob import new_token
from red.verify.oracles.session_fixation import SessionFixationOracle, has_access
from red.verify.oracles.session_hijack import SessionHijackOracle

COOKIE_NAME = "token"
PROTECTED_PATH = "/rest/user/whoami"

# Logs the account in on the given session. Returns True on success.
Login = Callable[[HttpTool, str, str], bool]
# Logs the account in and returns its live session token (e.g. the login JWT), or None.
LoginWithToken = Callable[[HttpTool, str, str], str | None]
# Builds the headers that carry a captured session token on a replayed request.
AuthHeaders = Callable[[str], dict[str, str]]


def _juice_login(http: HttpTool, base_url: str, email: str) -> bool:
    return register_and_login(http, base_url, email=email) is not None


def _juice_login_token(http: HttpTool, base_url: str, email: str) -> str | None:
    return register_and_login(http, base_url, email=email)


def _auth_headers(token: str) -> dict[str, str]:
    """Sent both as a Bearer header and as the `token` cookie: Juice Shop's REST routes read
    the header, its browser-rendered pages read the cookie (same convention as ssrf_oob.py)."""
    return {"Authorization": f"Bearer {token}", "Cookie": f"{COOKIE_NAME}={token}"}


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


def _hijack_candidate(url: str) -> Candidate:
    return Candidate(
        domain="web_session",
        title="Session hijacking: a captured session token is fully reusable from another client",
        cwe_id="CWE-294",
        stride_category="Spoofing",
        mitre_technique_id="T1550.001",
        target=url,
        severity="critical",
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


def run_hijack(
    new_http: Callable[[], HttpTool], *, base_url: str = JUICE_SHOP, protected_path: str = PROTECTED_PATH,
    login: LoginWithToken = _juice_login_token, email: str | None = None,
    auth_headers: AuthHeaders = _auth_headers,
) -> VerifiedFinding | None:
    """`new_http` returns a new session with an empty cookie jar / no auth of its own.

    The victim logs in for real and the live token their own login issues is captured, then
    replayed from a second, independent client that never logs in -- only ever sending that
    exact captured value.

    `auth_headers`, if given, replaces only how the captured token is carried on the replayed
    request (e.g. a different cookie name, no bearer header at all) -- the default is Juice
    Shop's own Bearer-plus-cookie convention, unchanged. `SessionHijackOracle` still does the
    actual judging, on whatever `login` and `auth_headers` produce.
    """
    email = email or f"hijack-{new_token()}@horusmart.lab"
    base = base_url.rstrip("/")
    protected = base + protected_path
    candidate = _hijack_candidate(protected)

    def inconclusive(reason: str) -> VerifiedFinding | None:
        proof = Proof(SessionHijackOracle.name, "a working login that issues a live session token", reason)
        return keep(candidate, Verdict.INCONCLUSIVE, proof)

    with new_http() as victim:
        token = login(victim, base, email)
        if token is None:
            return inconclusive(f"login failed for {email}")
        victim_result = victim.request("GET", protected, headers=auth_headers(token))
        if not has_access(victim_result, email):
            return inconclusive("the victim's own freshly issued token did not grant access")

    with new_http() as attacker:  # never logs in; only ever holds the captured token
        baseline = attacker.request("GET", protected)                            # no token at all
        replay = attacker.request("GET", protected, headers=auth_headers(token))  # captured token

    verdict, proof = SessionHijackOracle(
        baseline, replay, email,
        requests=[
            {"method": "LOGIN", "path": "", "note": f"victim logs in as {email}, issuing a live token"},
            {"method": "GET", "path": protected_path, "note": "second client, no token at all (baseline)"},
            {"method": "GET", "path": protected_path, "note": "second client, replaying the victim's captured token"},
        ],
    ).judge()
    return keep(candidate, verdict, proof)
