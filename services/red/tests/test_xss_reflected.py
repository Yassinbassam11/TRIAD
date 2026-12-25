"""Reflected XSS, detected by marker reflection (no browser needed) -- a narrower, cheaper
check than xss_callback.py's OOB-execution proof, not a replacement for it."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpResult, HttpTool
from red.domains.web import xss_reflected
from red.verify.oracle import Verdict

pytestmark = pytest.mark.unit

BASE = "http://172.30.0.60"
URL = BASE + xss_reflected.XSS_R_PATH


def result(text: str) -> HttpResult:
    return HttpResult(status=200, headers={}, text=text, url=URL, elapsed_ms=1.0)


def test_unescaped_marker_verifies():
    raw = result(f"<pre>Hello {xss_reflected.MARKER}</pre>")
    encoded = result("<pre>Hello &lt;script&gt;alert(1)&lt;/script&gt;</pre>")
    verdict, _ = xss_reflected.judge(raw, encoded)
    assert verdict is Verdict.VERIFIED


def test_always_encoded_rejects():
    encoded = result("<pre>Hello &lt;script&gt;alert(1)&lt;/script&gt;</pre>")
    verdict, _ = xss_reflected.judge(encoded, encoded)
    assert verdict is Verdict.REJECTED


def test_run_returns_a_finding_against_a_mock(guard):
    def handle(request):
        name = request.url.params.get("name")
        if name == xss_reflected.MARKER:
            return httpx.Response(200, text=f"<pre>Hello {xss_reflected.MARKER}</pre>")
        return httpx.Response(200, text=f"<pre>Hello {name}</pre>")

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = xss_reflected.run(http, base_url=BASE)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-79"


def test_run_finds_nothing_when_the_app_encodes_everything(guard):
    def handle(request):
        return httpx.Response(200, text="<pre>Hello &lt;script&gt;alert(1)&lt;/script&gt;</pre>")

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = xss_reflected.run(http, base_url=BASE)
    assert finding is None
