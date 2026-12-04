import asyncio
import base64
import json

import httpx
import pytest
from conftest import RUN_ID
from red.net.http import make_async_client, make_client
from red.net.record import MAX_BODY, AsyncRecordingTransport, FlowLog, RecordingTransport
from red.scope import ScopeViolation
from test_http_transport import Wire

pytestmark = pytest.mark.unit


@pytest.fixture
def flows(tmp_path):
    return FlowLog(tmp_path)


def lines(flows):
    path = flows.path(RUN_ID)
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def client(guard, flows, handler, **options):
    inner = RecordingTransport(flows, httpx.MockTransport(handler))
    return make_client(RUN_ID, guard=guard, inner=inner, **options)


def test_records_run_id_pinned_ip_host_and_bodies(guard, flows):
    with client(guard, flows, lambda r: httpx.Response(201, text="made")) as c:
        assert c.post("http://juice-shop:3000/x", content=b"hello").text == "made"
    [flow] = lines(flows)
    assert (flow["run_id"], flow["host"], flow["url"]) == (RUN_ID, "juice-shop:3000", "http://172.30.0.5:3000/x")
    assert ["x-exercise-run-id", RUN_ID] in [[k.lower(), v] for k, v in flow["request"]["headers"]]
    assert flow["request"]["body"]["text"] == "hello"
    assert (flow["status"], flow["response"]["body"]["text"]) == (201, "made")


def test_large_and_binary_bodies(guard, flows):
    big = b"a" * (MAX_BODY - 1) + "é".encode()  # the cap cuts the last character in half
    with client(guard, flows, lambda r: httpx.Response(200, content=b"\xff\x00")) as c:
        assert c.post("http://10.10.10.20/", content=big).content == b"\xff\x00"
    [flow] = lines(flows)
    request = flow["request"]["body"]
    assert (request["size"], request["truncated"], len(request["text"])) == (MAX_BODY + 1, True, MAX_BODY - 1)
    assert base64.b64decode(flow["response"]["body"]["base64"]) == b"\xff\x00"


def test_blocked_request_writes_no_flow(guard, flows):
    wire = Wire()
    inner = RecordingTransport(flows, wire.transport)
    with make_client(RUN_ID, guard=guard, inner=inner) as c, pytest.raises(ScopeViolation):
        c.get("http://8.8.8.8/")
    assert wire.requests == []
    assert not flows.path(RUN_ID).exists()


def test_one_line_per_redirect_hop_and_none_for_the_blocked_hop(guard, flows):
    wire = Wire({"/a": "/b", "/b": "http://8.8.8.8/"})
    inner = RecordingTransport(flows, wire.transport)
    with make_client(RUN_ID, guard=guard, inner=inner, follow_redirects=True) as c, pytest.raises(ScopeViolation):
        c.get("http://10.10.10.20/a")
    assert [f["url"] for f in lines(flows)] == ["http://10.10.10.20/a", "http://10.10.10.20/b"]


def test_failed_request_is_recorded(guard, flows):
    def refuse(request):
        raise httpx.ConnectError("refused")

    with client(guard, flows, refuse) as c, pytest.raises(httpx.ConnectError):
        c.get("http://10.10.10.20/")
    [flow] = lines(flows)
    assert "refused" in flow["error"] and "status" not in flow


def test_async_recording(guard, flows):
    async def run():
        inner = AsyncRecordingTransport(flows, httpx.MockTransport(lambda r: httpx.Response(200, text="ok")))
        async with make_async_client(RUN_ID, guard=guard, inner=inner) as c:
            await c.get("http://10.10.10.20/")

    asyncio.run(run())
    assert lines(flows)[0]["response"]["body"]["text"] == "ok"


def test_flow_path_refuses_a_bad_run_id(flows):
    with pytest.raises(ValueError):
        flows.path("../..")
