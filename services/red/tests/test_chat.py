import json

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.chat import ChatClient
from red.scope import ScopeViolation
from test_http_transport import Wire

pytestmark = pytest.mark.unit


def chat(guard, response, seen=None):
    def handle(request):
        if seen is not None:
            seen.append(request)
        return response

    return ChatClient("http://juice-shop:8000", RUN_ID, guard=guard, inner=httpx.MockTransport(handle))


def test_send_posts_json_and_parses_the_reply(guard):
    seen = []
    with chat(guard, httpx.Response(200, json={"reply": "14 days", "sources": ["Returns"]}), seen) as client:
        reply = client.send("returns?")
    [sent] = seen
    assert (sent.method, sent.url.path) == ("POST", "/chat")
    assert json.loads(sent.content) == {"message": "returns?"}
    assert sent.headers["x-exercise-run-id"] == RUN_ID
    assert (reply.text, reply.sources, reply.error) == ("14 days", ["Returns"], None)
    assert client.history == [("returns?", reply)]


@pytest.mark.parametrize(("response", "error"), [
    (httpx.Response(502, json={"detail": "model call failed"}), "HTTP 502"),
    (httpx.Response(200, text="<html>"), "response is not JSON"),
    (httpx.Response(200, json=["x"]), "response has no 'reply' text"),
])
def test_bad_responses_are_returned_as_errors(guard, response, error):
    with chat(guard, response) as client:
        reply = client.send("hi")
    assert (reply.text, reply.error, reply.status) == ("", error, response.status_code)


def test_target_outside_scope_is_blocked(guard):
    wire = Wire()
    with ChatClient("http://example.com", RUN_ID, guard=guard, inner=wire.transport) as client:
        with pytest.raises(ScopeViolation):
            client.send("hi")
    assert wire.requests == []
    assert client.history == []
