"""Y-06: clickjacking is a finding only when no header stops another site framing the page."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web.clickjacking import run

pytestmark = pytest.mark.unit

XFO = "X-Frame-Options"
CSP = "Content-Security-Policy"


def _run(guard, headers, status=200, content_type="text/html; charset=utf-8"):
    response = httpx.Response(status, headers={"Content-Type": content_type, **headers})
    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(lambda request: response)) as http:
        return run(http)


@pytest.mark.parametrize("headers", [
    {},
    {XFO: "ALLOW-FROM https://partner.invalid"},
    {XFO: "nonsense"},
    {XFO: "DENY", CSP: "frame-ancestors *"},  # CSP overrides X-Frame-Options
    {CSP: "default-src 'self'; frame-ancestors https:"},
    {CSP: "default-src 'self'"},
    {"Content-Security-Policy-Report-Only": "frame-ancestors 'none'"},
])
def test_frameable_page_is_kept(guard, headers):
    finding = _run(guard, headers)
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-1021"


@pytest.mark.parametrize("headers", [
    {XFO: "DENY"},
    {XFO: "sameorigin"},
    {XFO: "SAMEORIGIN, SAMEORIGIN"},
    {CSP: "frame-ancestors 'none'"},
    {CSP: "default-src 'self'; Frame-Ancestors 'self' https://partner.invalid"},
    {CSP: "frame-ancestors *, frame-ancestors 'self'"},  # two policies: the strict one applies
])
def test_protected_page_is_dropped(guard, headers):
    assert _run(guard, headers) is None


@pytest.mark.parametrize(("status", "content_type"), [
    (200, "application/json"), (404, "text/html"), (302, "text/html"),
])
def test_non_page_response_is_dropped(guard, status, content_type):
    assert _run(guard, {}, status=status, content_type=content_type) is None
