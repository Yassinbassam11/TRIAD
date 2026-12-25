"""Union-based SQLi on DVWA's sqli page: counting result blocks, not guessing exact values."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpResult, HttpTool
from red.domains.web import sqli_union_based
from red.verify.oracle import Verdict

pytestmark = pytest.mark.unit

BASE = "http://172.30.0.60"
URL = BASE + sqli_union_based.SQLI_PATH
ONE_ROW = "<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>"
SIX_ROWS = "".join(f"<pre>ID: 1' UNION...<br />First name: u{i}<br />Surname: h{i}</pre>" for i in range(6))


def result(text: str) -> HttpResult:
    return HttpResult(status=200, headers={}, text=text, url=URL, elapsed_ms=1.0)


def test_extra_rows_verify():
    verdict, _ = sqli_union_based.judge(result(SIX_ROWS), result(ONE_ROW))
    assert verdict is Verdict.VERIFIED


def test_same_row_count_rejects():
    verdict, _ = sqli_union_based.judge(result(ONE_ROW), result(ONE_ROW))
    assert verdict is Verdict.REJECTED


def test_run_returns_a_finding_against_a_mock(guard):
    def handle(request):
        if request.url.params.get("id") == sqli_union_based.UNION_PAYLOAD:
            return httpx.Response(200, text=SIX_ROWS)
        return httpx.Response(200, text=ONE_ROW)

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_union_based.run(http, base_url=BASE)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-89"


def test_run_finds_nothing_when_the_union_is_swallowed(guard):
    """The query concatenated the payload as a single string instead of running it -- same
    response either way, same row count, no finding."""
    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(lambda r: httpx.Response(200, text=ONE_ROW))) as http:
        finding = sqli_union_based.run(http, base_url=BASE)
    assert finding is None
