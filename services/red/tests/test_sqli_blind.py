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
