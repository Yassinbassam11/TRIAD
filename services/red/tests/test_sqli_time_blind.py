"""Time-based blind SQLi on DVWA's sqli page. Boolean decides; SLEEP() timing only corroborates,
never carries a verdict alone -- same discipline as sqli_blind.judge_login (test_sqli_blind.py)."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpResult, HttpTool
from red.domains.web import sqli_time_blind
from red.verify.oracle import Verdict

pytestmark = pytest.mark.unit

BASE = "http://172.30.0.60"
URL = BASE + sqli_time_blind.SQLI_PATH
TRUE_TEXT = "<pre>ID: 1' AND 1=1-- -<br />First name: admin<br />Surname: admin</pre>"
FALSE_TEXT = "<pre>ID: 1' AND 1=2-- -<br /></pre>"


def result(text: str) -> HttpResult:
    return HttpResult(status=200, headers={}, text=text, url=URL, elapsed_ms=1.0)


def test_boolean_pair_verifies_on_a_real_difference():
    verdict, _ = sqli_time_blind.judge_boolean(result(TRUE_TEXT), result(FALSE_TEXT))
    assert verdict is Verdict.VERIFIED


def test_boolean_pair_rejects_when_identical():
    same = result(FALSE_TEXT)
    verdict, _ = sqli_time_blind.judge_boolean(same, same)
    assert verdict is Verdict.REJECTED


def test_timing_alone_cannot_rescue_a_boolean_rejection():
    # This module's own run() never lets timing run at all unless boolean already verified --
    # the pure judge_timing function itself, tested in isolation, still must not be fooled.
    verdict, _ = sqli_time_blind.judge_timing([10, 11, 9], [12, 11, 10], delay_ms=2000)
    assert verdict is Verdict.REJECTED


def test_timing_verifies_on_a_real_delay_gap():
    verdict, _ = sqli_time_blind.judge_timing([10, 11, 9], [2100, 2200, 2050], delay_ms=2000)
    assert verdict is Verdict.VERIFIED


def test_run_verifies_from_the_boolean_pair_even_though_the_mock_has_no_real_delay(guard):
    """The mock cannot fake a real sleep, so timing will REJECT -- but the final verdict must
    still be the boolean oracle's VERIFIED, same non-overriding discipline as sqli_blind.py."""
    def handle(request):
        if request.url.params.get("id") == sqli_time_blind.TRUE_PAYLOAD:
            return httpx.Response(200, text=TRUE_TEXT)
        return httpx.Response(200, text=FALSE_TEXT)

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_time_blind.run(http, base_url=BASE, samples=2)
    assert finding is not None
    assert finding.verdict is Verdict.VERIFIED
    assert "timing[rejected]" in finding.proof.observed


def test_run_finds_nothing_when_the_field_is_not_injectable(guard):
    always_false = httpx.MockTransport(lambda r: httpx.Response(200, text=FALSE_TEXT))
    with HttpTool(RUN_ID, guard=guard, inner=always_false) as http:
        finding = sqli_time_blind.run(http, base_url=BASE, samples=2)
    assert finding is None
