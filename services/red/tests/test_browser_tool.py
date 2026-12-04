"""BrowserTool against a local server. Needs: playwright install chromium

As in test_browser_guard.py, the "outside" address is 127.0.0.2: still this machine.
"""

import asyncio
import json

import pytest
from conftest import RUN_ID

pytest.importorskip("playwright")
from playwright.async_api import Error  # noqa: E402
from red.adapters.browser import BrowserTool  # noqa: E402
from red.net.record import FlowLog  # noqa: E402
from red.scope import ScopeViolation  # noqa: E402
from test_browser_guard import paths, server  # noqa: E402, F401

pytestmark = [pytest.mark.integration, pytest.mark.slow]


def visit(url, flows=None):
    async def run():
        async with BrowserTool(RUN_ID, flows=flows) as tool:
            return await tool.visit(url)

    return asyncio.run(run())


def base(httpd):
    return f"http://127.0.0.1:{httpd.server_port}"


def test_visit_returns_the_page_and_records_it(server, tmp_path):  # noqa: F811
    flows = FlowLog(tmp_path)
    result = visit(f"{base(server)}/hello", flows)
    assert (result.status, result.final_url) == (200, f"{base(server)}/hello")
    assert "page /hello" in result.html
    assert result.response_headers["content-type"] == "text/html"
    assert ("/hello", RUN_ID) in [(path, run_id) for path, run_id, _ in server.seen]
    recorded = [json.loads(line) for line in flows.path(RUN_ID).read_text(encoding="utf-8").splitlines()]
    assert f"{base(server)}/hello" in [flow["url"] for flow in recorded]


def test_visit_waits_for_the_end_of_a_redirect(server):  # noqa: F811
    result = visit(f"{base(server)}/login")
    assert (result.status, result.final_url) == (200, f"{base(server)}/home")
    assert "page /home" in result.html


def test_blocked_start_url(server):  # noqa: F811
    with pytest.raises(ScopeViolation):
        visit(f"http://127.0.0.2:{server.server_port}/outside")
    assert server.seen == []


def test_redirect_to_outside_is_blocked(server):  # noqa: F811
    with pytest.raises(Error):
        visit(f"{base(server)}/to-outside")
    assert "/outside" not in paths(server)
