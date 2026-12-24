"""Y-06: the SQLi engine. Boolean decides; timing can only corroborate, never carry a verdict."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpResult, HttpTool
from red.domains.web import sqli_blind
from red.verify.oracle import Verdict

pytestmark = pytest.mark.unit

TRUE_BODY = '{"authentication":{"token":"abc"}}'
FALSE_BODY = '{"error":"Invalid email or password."}'


def result(status: int, text: str) -> HttpResult:
    return HttpResult(status=status, headers={}, text=text, url="http://127.0.0.1:8080/rest/user/login", elapsed_ms=1.0)


def test_login_bypass_verifies():
    verdict, _ = sqli_blind.judge_login(result(200, TRUE_BODY), result(401, FALSE_BODY))
    assert verdict is Verdict.VERIFIED


def test_identical_responses_reject():
    same = result(401, FALSE_BODY)
    verdict, _ = sqli_blind.judge_login(same, same)
    assert verdict is Verdict.REJECTED


def test_timing_alone_cannot_verify():
    # Boolean sees no difference; a huge timing gap must NOT rescue the finding.
    same = result(401, FALSE_BODY)
    verdict, _ = sqli_blind.judge_login(same, same, timing=([10, 11], [3000, 3100], 2000))
    assert verdict is Verdict.REJECTED


def test_timing_only_annotates_an_already_verified_result():
    verdict, proof = sqli_blind.judge_login(
        result(200, TRUE_BODY), result(401, FALSE_BODY), timing=([10, 11], [2100, 2200], 2000),
    )
    assert verdict is Verdict.VERIFIED
    assert "timing[verified]" in proof.observed


def test_run_returns_a_finding_against_a_mock(guard):
    def handle(request):
        body = request.content.decode()
        if "1=1" in body:
            return httpx.Response(200, json={"authentication": {"token": "abc"}})
        return httpx.Response(401, json={"error": "Invalid email or password."})

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_blind.run(http, base_url="http://127.0.0.1:8080")
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-89"


# --- `login` parameter (2026-12-24, unseen-target follow-up): same pattern as session.py's
# `login=_juice_login`. A fake callable below replaces the request entirely, so these are not
# real network calls -- `HttpTool` is only constructed to satisfy `run()`'s signature.

def test_run_uses_the_login_parameter_instead_of_its_own_request(guard):
    """A custom `login` is called for both the true and the false payload, with the exact
    `(base_url, payload)` pair `run()` would otherwise have sent itself -- and its results,
    not a real request, are what gets judged."""
    calls = []

    def fake_login(http: HttpTool, base_url: str, payload: str) -> HttpResult:
        calls.append((base_url, payload))
        if payload == sqli_blind.TRUE_PAYLOAD:
            return result(200, TRUE_BODY)
        return result(401, FALSE_BODY)

    with HttpTool(RUN_ID, guard=guard) as http:
        finding = sqli_blind.run(http, base_url="http://172.30.0.60", login=fake_login)

    assert calls == [
        ("http://172.30.0.60", sqli_blind.TRUE_PAYLOAD),
        ("http://172.30.0.60", sqli_blind.FALSE_PAYLOAD),
    ]
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-89"


def test_run_with_a_login_that_sees_no_difference_rejects(guard):
    """A `login` whose two responses look the same to the oracle's signal (`_has_auth_token`,
    unchanged) must not verify -- proving the swap is purely how login happens, not whether a
    finding is judged."""
    def fake_login(http: HttpTool, base_url: str, payload: str) -> HttpResult:
        return result(302, "same redirect either way")

    with HttpTool(RUN_ID, guard=guard) as http:
        finding = sqli_blind.run(http, base_url="http://172.30.0.60", login=fake_login)

    assert finding is None


def test_run_without_a_login_argument_still_uses_juice_shops_own_api(guard):
    """Byte-for-byte unchanged default: with no `login` argument, `run()` still sends the
    same JSON POST to Juice Shop's own login path it always did."""
    requests_seen = []

    def handle(request):
        requests_seen.append((request.method, str(request.url), request.content.decode()))
        return httpx.Response(401, json={"error": "Invalid email or password."})

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        sqli_blind.run(http, base_url="http://127.0.0.1:8080")

    assert requests_seen[0][0] == "POST"
    assert requests_seen[0][1] == "http://127.0.0.1:8080/rest/user/login"
    assert sqli_blind.TRUE_PAYLOAD in requests_seen[0][2]


# --- `success_check` parameter (2026-12-24, PR #205's own follow-up): the same idea as
# `login`, but for how a response is read as "logged in" or not. Fake callables only below.

def test_run_uses_a_custom_success_check_instead_of_the_authentication_marker(guard):
    """A `success_check` that reads a status code, not the word "authentication", must still
    verify when the true/false responses genuinely differ on it."""
    def fake_login(http: HttpTool, base_url: str, payload: str) -> HttpResult:
        status = 200 if payload == sqli_blind.TRUE_PAYLOAD else 403
        return result(status, "no 'authentication' word anywhere in this body")

    def status_is_200(r: HttpResult) -> object:
        return r.status == 200

    with HttpTool(RUN_ID, guard=guard) as http:
        finding = sqli_blind.run(
            http, base_url="http://172.30.0.60", login=fake_login, success_check=status_is_200,
        )

    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-89"


def test_run_with_a_custom_success_check_that_sees_no_difference_rejects(guard):
    """Even with a custom `login`, a `success_check` that reads the same value on both
    responses must not verify -- proving the swap is purely how success is read."""
    def fake_login(http: HttpTool, base_url: str, payload: str) -> HttpResult:
        return result(302, "irrelevant body")

    def always_false(r: HttpResult) -> object:
        return False

    with HttpTool(RUN_ID, guard=guard) as http:
        finding = sqli_blind.run(
            http, base_url="http://172.30.0.60", login=fake_login, success_check=always_false,
        )

    assert finding is None


def test_run_without_a_success_check_argument_still_uses_the_authentication_marker(guard):
    """Byte-for-byte unchanged default: with no `success_check` argument, the old
    "authentication" marker still decides, same as before this parameter existed."""
    finding_true = sqli_blind.run(
        HttpTool(RUN_ID, guard=guard), base_url="http://172.30.0.60",
        login=lambda http, base_url, payload: result(
            200 if payload == sqli_blind.TRUE_PAYLOAD else 401,
            TRUE_BODY if payload == sqli_blind.TRUE_PAYLOAD else FALSE_BODY,
        ),
    )
    assert finding_true is not None  # TRUE_BODY contains "authentication"; the old marker fires

    finding_same_status = sqli_blind.run(
        HttpTool(RUN_ID, guard=guard), base_url="http://172.30.0.60",
        login=lambda http, base_url, payload: result(200, "no marker word in either response"),
    )
    assert finding_same_status is None  # neither response has "authentication": old marker sees no difference


def test_judge_login_passes_success_check_through_to_the_oracle():
    """Direct unit coverage on `judge_login` itself, not just through `run()`."""
    def marker_in_body(r: HttpResult) -> object:
        return "marker" in r.text

    verdict, _ = sqli_blind.judge_login(
        result(200, "has marker"), result(200, "no sign of it"), success_check=marker_in_body,
    )
    assert verdict is Verdict.VERIFIED

    verdict, _ = sqli_blind.judge_login(
        result(200, "nothing to see here"), result(200, "nor here"), success_check=marker_in_body,
    )
    assert verdict is Verdict.REJECTED
