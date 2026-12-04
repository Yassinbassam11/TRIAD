"""Y-06: CORS is a finding only when our origin is reflected AND credentials are allowed."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web.cors import EVIL_ORIGIN, run
from red.scope import ScopeViolation

pytestmark = pytest.mark.unit

ALLOW_ORIGIN = "Access-Control-Allow-Origin"
ALLOW_CREDENTIALS = "Access-Control-Allow-Credentials"


def _run(guard, headers):
    def handle(request):
        assert request.headers["origin"] == EVIL_ORIGIN
        return httpx.Response(200, headers=headers)

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        return run(http)


def test_reflected_origin_with_credentials_is_kept(guard):
    finding = _run(guard, {ALLOW_ORIGIN: EVIL_ORIGIN, ALLOW_CREDENTIALS: "true"})
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-942"


@pytest.mark.parametrize("headers", [
    {},
    {ALLOW_ORIGIN: "*"},
    {ALLOW_ORIGIN: "*", ALLOW_CREDENTIALS: "true"},
    {ALLOW_ORIGIN: EVIL_ORIGIN},
    {ALLOW_ORIGIN: EVIL_ORIGIN, ALLOW_CREDENTIALS: "false"},
    {ALLOW_ORIGIN: "http://localhost:4200", ALLOW_CREDENTIALS: "true"},
])
def test_anything_less_is_dropped(guard, headers):
    assert _run(guard, headers) is None


def test_out_of_scope_target_is_blocked_before_sending(guard):
    sent = []
    inner = httpx.MockTransport(lambda request: sent.append(request) or httpx.Response(200))
    with HttpTool(RUN_ID, guard=guard, inner=inner) as http, pytest.raises(ScopeViolation):
        run(http, base_url="http://example.com")
    assert sent == []
