"""Real Chromium against a local server. Needs: playwright install chromium

Every "outside" URL here is 127.0.0.2: it is not in the allowlist, but it is still
this machine, so a failing test cannot send anything to the internet.
"""

import asyncio
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import RUN_ID

pytest.importorskip("playwright")
from playwright.async_api import Error, async_playwright  # noqa: E402
from red.net.browser import scoped_browser_context  # noqa: E402

pytestmark = [pytest.mark.integration, pytest.mark.slow]


class Target(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append((self.path, self.headers.get("X-Exercise-Run-ID"), self.headers.get("Cookie")))
        outside = f"http://127.0.0.2:{self.server.server_port}/outside"
        redirects = {"/login": "/home", "/to-outside": outside, "/img-redirect": "/pixel"}
        if self.path in redirects:
            self.send_response(302)
            self.send_header("Location", redirects[self.path])
            if self.path == "/login":
                self.send_header("Set-Cookie", "session=abc; Path=/")
                self.send_header("Set-Cookie", "theme=dark; Path=/")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(f"<p id=ok>page {self.path}</p>".encode())

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    # Listen on all loopback-reachable addresses so an escape to 127.0.0.2 would be recorded.
    httpd = ThreadingHTTPServer(("0.0.0.0", 0), Target)  # noqa: S104
    httpd.seen = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def paths(server):
    return [path for path, _, _ in server.seen]


def browse(server, steps):
    async def run():
        async with async_playwright() as playwright, scoped_browser_context(playwright, RUN_ID) as context:
            page = await context.new_page()
            await steps(context, page, f"http://127.0.0.1:{server.server_port}")

    asyncio.run(run())


def test_allowed_page_loads_with_run_id(server):
    async def steps(context, page, base):
        await page.goto(base + "/home")
        assert await page.inner_text("#ok") == "page /home"

    browse(server, steps)
    assert server.seen and all(run_id == RUN_ID for _, run_id, _ in server.seen)


def test_allowed_redirect_is_followed_with_cookies(server):
    async def steps(context, page, base):
        await page.goto(base + "/login")
        await page.wait_for_url(base + "/home")
        await page.wait_for_selector("#ok")

    browse(server, steps)
    cookie = next(cookie for path, _, cookie in server.seen if path == "/home")
    assert "session=abc" in cookie and "theme=dark" in cookie


def test_outside_requests_never_leave(server, caplog):
    async def steps(context, page, base):
        outside = base.replace("127.0.0.1", "127.0.0.2")
        with pytest.raises(Error):
            await page.goto(outside + "/direct")
        with pytest.raises(Error):
            await (await context.new_page()).goto(base + "/to-outside")
        page = await context.new_page()  # the old one is showing an error page
        await page.goto(base + "/home")
        await page.evaluate(
            """async (outside) => {
                await fetch(outside + '/fetch', {mode: 'no-cors'}).catch(() => 0);
                for (const src of [outside + '/img', '/to-outside']) {
                    await new Promise(done => { const i = new Image(); i.onload = i.onerror = done; i.src = src; });
                }
                await new Promise(done => {
                    const ws = new WebSocket(outside.replace('http', 'ws') + '/ws');
                    ws.onclose = ws.onerror = done;
                });
            }""",
            outside,
        )
        # Playwright's own request APIs skip routing; the dead proxy must stop them.
        with pytest.raises(Error):
            await context.request.get(outside + "/api-request")

    with caplog.at_level(logging.WARNING):
        browse(server, steps)
    assert set(paths(server)) <= {"/to-outside", "/home", "/favicon.ico"}
    assert any(r.getMessage().startswith("scope_blocked") for r in caplog.records)


def test_subresource_redirect_is_not_followed(server):
    async def steps(context, page, base):
        await page.goto(base + "/home")
        await page.evaluate(
            """() => new Promise(done => {
                const i = new Image(); i.onload = i.onerror = done; i.src = '/img-redirect';
            })"""
        )

    browse(server, steps)
    assert "/img-redirect" in paths(server)
    assert "/pixel" not in paths(server)
