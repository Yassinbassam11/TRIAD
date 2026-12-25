"""Error-based SQLi on DVWA's sqli page: MariaDB's own syntax-error text vs a valid-looking id."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpResult, HttpTool
from red.domains.web import sqli_error_based
from red.verify.oracle import Verdict

pytestmark = pytest.mark.unit

BASE = "http://172.30.0.60"
URL = BASE + sqli_error_based.SQLI_PATH
ERROR_TEXT = (
    "You have an error in your SQL syntax; check the manual that corresponds to your MariaDB "
    "server version for the right syntax to use near ''1''' at line 1"
)
VALID_TEXT = "<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>"


def result(text: str) -> HttpResult:
    return HttpResult(status=200, headers={}, text=text, url=URL, elapsed_ms=1.0)


def test_a_real_db_error_verifies():
    verdict, _ = sqli_error_based.judge(result(ERROR_TEXT), result(VALID_TEXT))
    assert verdict is Verdict.VERIFIED


def test_no_error_either_way_rejects():
    verdict, _ = sqli_error_based.judge(result(VALID_TEXT), result(VALID_TEXT))
    assert verdict is Verdict.REJECTED


def test_run_returns_a_finding_against_a_mock(guard):
    def handle(request):
        if request.url.params.get("id") == sqli_error_based.ERROR_PAYLOAD:
            return httpx.Response(200, text=ERROR_TEXT)
        return httpx.Response(200, text=VALID_TEXT)

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_error_based.run(http, base_url=BASE)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-89"


def test_run_finds_nothing_when_the_app_never_errors(guard):
    always_valid = httpx.MockTransport(lambda r: httpx.Response(200, text=VALID_TEXT))
    with HttpTool(RUN_ID, guard=guard, inner=always_valid) as http:
        finding = sqli_error_based.run(http, base_url=BASE)
    assert finding is None
