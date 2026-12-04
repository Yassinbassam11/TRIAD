import asyncio
import logging

import httpx
import pytest
from conftest import RUN_ID
from red.net.http import make_async_client, make_client
from red.scope import ScopeViolation

pytestmark = pytest.mark.unit


class Wire:
    """Stands in for the network and records what would have been sent."""

    def __init__(self, redirects=None):
        self.redirects = redirects or {}
        self.requests = []
        self.transport = httpx.MockTransport(self.handle)

    def handle(self, request):
        self.requests.append(request)
        location = self.redirects.get(request.url.path)
        if location:
            return httpx.Response(302, headers={"location": location})
        return httpx.Response(200)

    @property
    def hosts(self):
        return [request.url.host for request in self.requests]


def client(guard, wire):
    return make_client(RUN_ID, guard=guard, inner=wire.transport, follow_redirects=True)


def test_blocked_request_never_reaches_the_wire(guard):
    wire = Wire()
    with client(guard, wire) as c, pytest.raises(ScopeViolation):
        c.get("http://8.8.8.8/")
    assert wire.requests == []


@pytest.mark.parametrize("location", ["http://8.8.8.8/", "//8.8.8.8/", "http://example.com/", "http://[::1]/"])
def test_redirect_to_outside_is_blocked(guard, location):
    wire = Wire({"/start": location})
    with client(guard, wire) as c, pytest.raises(ScopeViolation):
        c.get("http://10.10.10.20/start")
    assert wire.hosts == ["10.10.10.20"]


def test_redirect_chain_is_checked_at_every_hop(guard):
    wire = Wire({"/a": "http://10.10.20.30/b", "/b": "http://8.8.8.8/"})
    with client(guard, wire) as c, pytest.raises(ScopeViolation):
        c.get("http://10.10.10.20/a")
    assert wire.hosts == ["10.10.10.20", "10.10.20.30"]


def test_relative_redirect_keeps_the_hostname(guard):
    wire = Wire({"/a": "/b"})
    with client(guard, wire) as c:
        response = c.get("http://juice-shop:3000/a")
    assert str(response.url) == "http://juice-shop:3000/b"
    assert wire.hosts == ["172.30.0.5", "172.30.0.5"]


def test_connects_to_checked_ip_and_keeps_host_and_tls_name(guard):
    wire = Wire()
    with client(guard, wire) as c:
        c.get("https://juice-shop:3000/")
    [sent] = wire.requests
    assert sent.url.host == "172.30.0.5"
    assert sent.headers["host"] == "juice-shop:3000"
    assert sent.extensions["sni_hostname"] == "juice-shop"


def test_dns_rebinding_is_blocked(guard, resolver):
    wire = Wire()
    with client(guard, wire) as c:
        c.get("http://juice-shop/")
        resolver.table["juice-shop"] = ["8.8.8.8"]
        with pytest.raises(ScopeViolation):
            c.get("http://juice-shop/")
    assert wire.hosts == ["172.30.0.5"]
    assert resolver.calls == ["juice-shop", "juice-shop"]  # resolved again each time


def test_every_hop_has_the_run_id_and_it_cannot_be_replaced(guard):
    wire = Wire({"/a": "/b"})
    with client(guard, wire) as c:
        c.get("http://10.10.10.20/a", headers={"X-Exercise-Run-ID": "fake"})
        c.post("http://10.10.10.20/c")
    assert [r.headers.get_list("x-exercise-run-id") for r in wire.requests] == [[RUN_ID]] * 3


def test_client_needs_a_valid_run_id():
    with pytest.raises(ValueError):
        make_client("EXR-1")


def test_proxy_environment_variables_are_ignored(guard, monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://8.8.8.8:8080")
    with make_client(RUN_ID, guard=guard) as c:
        assert not c.trust_env
        assert c._mounts == {}


def test_block_is_logged_with_run_id(guard, caplog):
    with caplog.at_level(logging.WARNING), client(guard, Wire()) as c, pytest.raises(ScopeViolation):
        c.get("http://8.8.8.8/")
    assert [(r.url, r.run_id) for r in caplog.records] == [("http://8.8.8.8/", RUN_ID)]


def test_async_client_blocks_redirect_and_tags_requests(guard):
    wire = Wire({"/start": "http://8.8.8.8/"})

    async def run():
        async with make_async_client(RUN_ID, guard=guard, inner=wire.transport, follow_redirects=True) as c:
            await c.get("http://juice-shop/start")

    with pytest.raises(ScopeViolation):
        asyncio.run(run())
    assert wire.hosts == ["172.30.0.5"]
    assert wire.requests[0].headers["x-exercise-run-id"] == RUN_ID
