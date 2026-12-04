import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.net.record import FlowLog
from red.scope import ScopeViolation
from test_http_transport import Wire

pytestmark = pytest.mark.unit


def test_get_and_post_fill_the_result(guard):
    seen = []

    def handle(request):
        seen.append((request.method, request.url.raw_path, request.content))
        return httpx.Response(200, text="hi", headers={"x-a": "1"})

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as tool:
        result = tool.request("GET", "http://juice-shop/s", params={"q": "a"})
        tool.request("POST", "http://juice-shop/p", data={"u": "x"})
    assert (result.status, result.text, result.headers["x-a"]) == (200, "hi", "1")
    assert result.url == "http://juice-shop/s?q=a"
    assert result.elapsed_ms >= 0
    assert seen == [("GET", b"/s?q=a", b""), ("POST", b"/p", b"u=x")]


def test_run_id_cannot_be_replaced(guard):
    wire = Wire()
    with HttpTool(RUN_ID, guard=guard, inner=wire.transport) as tool:
        tool.request("GET", "http://10.10.10.20/", headers={"X-Exercise-Run-ID": "fake"})
    assert wire.requests[0].headers.get_list("x-exercise-run-id") == [RUN_ID]


@pytest.mark.parametrize("url", [
    "http://8.8.8.8/", "http://example.com/", "file:///etc/passwd", "http://user:pw@juice-shop/",
])
def test_blocked_urls_send_and_record_nothing(guard, tmp_path, url):
    wire, flows = Wire(), FlowLog(tmp_path)
    with HttpTool(RUN_ID, guard=guard, inner=wire.transport, flows=flows) as tool, pytest.raises(ScopeViolation):
        tool.request("GET", url)
    assert wire.requests == []
    assert not flows.path(RUN_ID).exists()


def test_redirects_are_not_followed_by_default(guard):
    wire = Wire({"/start": "http://8.8.8.8/"})
    with HttpTool(RUN_ID, guard=guard, inner=wire.transport) as tool:
        assert tool.request("GET", "http://10.10.10.20/start").status == 302
    assert len(wire.requests) == 1


def test_followed_redirect_to_outside_is_blocked(guard):
    wire = Wire({"/start": "http://8.8.8.8/"})
    with HttpTool(RUN_ID, guard=guard, inner=wire.transport) as tool, pytest.raises(ScopeViolation):
        tool.request("GET", "http://10.10.10.20/start", follow_redirects=True)
    assert wire.hosts == ["10.10.10.20"]


def test_invalid_run_id(guard):
    with pytest.raises(ValueError):
        HttpTool("nope", guard=guard)
