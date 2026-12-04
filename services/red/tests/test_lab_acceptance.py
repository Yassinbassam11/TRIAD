"""Y-05 acceptance against the live Y-04 lab: each tool works and shows up in the proxy log.

Run: TRIAD_LAB=1 pytest services/red -m lab
TRIAD_COMPOSE_DIR: the checkout that started the lab, if it is not this one.
"""

import asyncio
import json
import os
import secrets
import time
from datetime import UTC, datetime

import pytest
from red import lab
from red.adapters.chat import ChatClient
from red.adapters.http import HttpTool
from red.adapters.openapi import ApiClient, load_spec
from red.adapters.proxy_log import REPO_ROOT, entries_for_run, read_access_log
from red.net.record import FlowLog

pytestmark = [
    pytest.mark.lab,
    pytest.mark.slow,
    pytest.mark.skipif(os.environ.get("TRIAD_LAB") != "1", reason="needs the lab: set TRIAD_LAB=1"),
]


def test_every_tool_appears_in_the_proxy_log():
    from red.adapters.browser import BrowserTool

    run_id = f"EXR-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"
    flows = FlowLog(REPO_ROOT / "evidence" / "red")

    with HttpTool(run_id, flows=flows) as http:
        assert http.request("GET", f"{lab.JUICE_SHOP}/rest/products/search", params={"q": "a"}).status == 200

    async def browse():
        async with BrowserTool(run_id, flows=flows, timeout=60) as browser:
            return await browser.visit(f"{lab.JUICE_SHOP}/")

    assert "Juice Shop" in asyncio.run(browse()).title

    [login] = [e for e in load_spec() if (e.method, e.path) == ("POST", "/identity/api/auth/login")]
    with ApiClient(lab.CRAPI, run_id, flows=flows) as api:
        # No such account: we only need crAPI to answer.
        answer = api.call(login, json={"email": "nobody@horusmart.lab", "password": "Wrong-Pass1!"})
        assert answer.status < 500

    with ChatClient(lab.ASSIST_CHAT, run_id, flows=flows) as chat:
        reply = chat.send("How long does delivery take?")
        assert reply.error is None and reply.text

    time.sleep(1)  # let nginx write its last line
    logged = entries_for_run(read_access_log(os.environ.get("TRIAD_COMPOSE_DIR", REPO_ROOT)), run_id)
    seen = {(e.port, e.method, e.uri.split("?")[0]) for e in logged}
    assert (8080, "GET", "/rest/products/search") in seen  # HTTP tool
    assert (8080, "GET", "/") in seen  # browser
    assert (8081, "POST", "/identity/api/auth/login") in seen  # API client
    assert (8082, "POST", "/chat") in seen  # chat client
    recorded = [json.loads(line) for line in flows.path(run_id).read_text(encoding="utf-8").splitlines()]
    assert {"127.0.0.1:8080", "127.0.0.1:8081", "127.0.0.1:8082"} <= {flow["host"] for flow in recorded}
    print(f"\nrun_id={run_id} proxy_lines={len(logged)} flows={flows.path(run_id)}")
