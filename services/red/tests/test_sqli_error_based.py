"""Y-15: error-based SQLi form and injectable timing sampler in domains/web/sqli_blind.py."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpResult, HttpTool
from red.domains.web import sqli_blind
from red.verify.oracle import Verdict

pytestmark = pytest.mark.unit

VALID_BODY = '{"error":"Invalid email or password."}'
DB_ERROR_BODY = '{"message":"SequelizeDatabaseError: SQLITE_ERROR: unrecognized token"}'


def result(status: int, text: str) -> HttpResult:
    return HttpResult(status=status, headers={}, text=text, url="http://127.0.0.1:8080/rest/user/login", elapsed_ms=1.0)


def test_a_db_error_marker_verifies():
    verdict, _ = sqli_blind.judge_login_error_based(result(200, VALID_BODY), result(500, DB_ERROR_BODY))
    assert verdict is Verdict.VERIFIED


def test_no_error_marker_in_either_response_rejects():
    verdict, _ = sqli_blind.judge_login_error_based(result(200, VALID_BODY), result(400, VALID_BODY))
    assert verdict is Verdict.REJECTED


def test_an_error_marker_on_the_valid_request_too_rejects():
    # If the "valid" request also errors, the difference does not prove injection.
    verdict, _ = sqli_blind.judge_login_error_based(result(500, DB_ERROR_BODY), result(500, DB_ERROR_BODY))
    assert verdict is Verdict.REJECTED


def test_run_error_based_returns_a_finding_against_a_mock(guard):
    def handle(request):
        body = request.content.decode()
        if "email" in body and "'" in body:
            return httpx.Response(500, json={"message": "SQLITE_ERROR: near \"'\""})
        return httpx.Response(200, json={"error": "Invalid email or password."})

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_blind.run_error_based(http, base_url="http://127.0.0.1:8080")
    assert finding is not None
    assert "error-based" in finding.candidate.title


def test_timing_sampler_is_called_only_when_boolean_already_verified(guard):
    calls = []

    def sampler():
        calls.append(1)
        return [10.0, 11.0], [2100.0, 2200.0], 2000.0

    def handle(request):
        body = request.content.decode()
        if "1=1" in body:
            return httpx.Response(200, json={"authentication": {"token": "abc"}})
        return httpx.Response(401, json={"error": "Invalid email or password."})

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_blind.run(http, base_url="http://127.0.0.1:8080", timing_sampler=sampler)
    assert len(calls) == 1
    assert "timing[verified]" in finding.proof.observed


def test_timing_sampler_is_not_called_when_boolean_rejects(guard):
    calls = []

    def sampler():
        calls.append(1)
        return [10.0], [20.0], 2000.0

    def handle(request):
        return httpx.Response(401, json={"error": "Invalid email or password."})

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_blind.run(http, base_url="http://127.0.0.1:8080", timing_sampler=sampler)
    assert finding is None
    assert calls == []
