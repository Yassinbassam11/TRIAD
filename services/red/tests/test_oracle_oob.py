"""Y-06: the OOB callback oracle verifies only on a listener hit carrying its own token."""

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.verify.oracle import Verdict
from red.verify.oracles.oob import OobCallbackOracle, new_token

pytestmark = pytest.mark.unit

LISTENER = "http://127.0.0.1:8088"


def tool(guard, handler):
    return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handler))


def test_hit_carrying_the_token_verifies(guard):
    token = new_token()

    def handle(request):
        assert request.url.path == "/hits"
        assert request.url.params.get("token") == token
        return httpx.Response(200, json=[{"path": f"/ssrf/{token}", "query": ""}])

    with tool(guard, handle) as http:
        verdict, proof = OobCallbackOracle(http, token, listener=LISTENER).judge()
    assert verdict is Verdict.VERIFIED
    assert token in proof.observed


def test_no_hit_is_rejected(guard):
    with tool(guard, lambda request: httpx.Response(200, json=[])) as http:
        verdict, _ = OobCallbackOracle(http, new_token(), listener=LISTENER).judge()
    assert verdict is Verdict.REJECTED


def test_a_hit_for_another_token_does_not_verify(guard):
    # Even if the listener returns something, it must carry *our* token.
    def handle(request):
        return httpx.Response(200, json=[{"path": "/ssrf/tsomeoneelse", "query": ""}])

    with tool(guard, handle) as http:
        verdict, _ = OobCallbackOracle(http, new_token(), listener=LISTENER).judge()
    assert verdict is Verdict.REJECTED


def test_tokens_are_unique():
    assert new_token() != new_token()
