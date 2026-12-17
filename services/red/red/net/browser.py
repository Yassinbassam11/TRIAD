"""Scoped headless browser (Y-03).

The browser never talks to a target itself:
- Every request is intercepted and re-sent through AsyncScopedTransport.
- The browser's own proxy is a dead port, so anything not intercepted fails.

Chromium follows a redirect WITHOUT calling the route handler again, so a 3xx
response is never handed to the browser. Do not change that.
"""

import html
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Final

import httpx
from playwright.async_api import BrowserContext, Playwright, Request, Route, WebSocketRoute, async_playwright
from playwright.async_api import Error as BrowserError  # noqa: F401 - for callers outside red.net

from red.net.http import AsyncScopedTransport
from red.scope import ScopeGuard, ScopeViolation

logger = logging.getLogger(__name__)

# Nothing listens on port 9. "<-loopback>" stops Chromium skipping the proxy for 127.x.
DEAD_PROXY: Final = {"server": "http://127.0.0.1:9", "bypass": "<-loopback>"}
BROWSER_ARGS: Final = (
    "--dns-prefetch-disable",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
)
_REDIRECTS: Final = frozenset({301, 302, 303, 307, 308})
# Set only on the page that stands in for a navigation redirect, so a caller can wait past it.
REDIRECT_MARKER: Final = "x-triad-redirect"
# The body we hand back is already decoded and complete. A target cannot fake the marker.
_DROP_RESPONSE_HEADERS: Final = frozenset(
    {"content-encoding", "content-length", "transfer-encoding", "connection", REDIRECT_MARKER}
)


def _response_headers(response: httpx.Response) -> dict[str, str]:
    headers: dict[str, str] = {}
    for name, value in response.headers.multi_items():
        name = name.lower()
        if name in _DROP_RESPONSE_HEADERS:
            continue
        separator = "\n" if name == "set-cookie" else ", "  # Playwright splits cookies on newlines
        headers[name] = f"{headers[name]}{separator}{value}" if name in headers else value
    return headers


async def _redirect(route: Route, request: Request, response: httpx.Response, transport: AsyncScopedTransport):
    target = httpx.URL(request.url).join(response.headers["location"])
    transport.guard.check_url(target, transport.run_id)  # off-list target: log and raise

    keeps_method = response.status_code in (307, 308) and request.method != "GET"
    if not request.is_navigation_request() or keeps_method:
        logger.warning("redirect_not_followed url=%s target=%s run_id=%s", request.url, target, transport.run_id)
        await route.abort("blockedbyclient")
        return

    # Start a new navigation, which is intercepted and checked like any other.
    headers = {"content-type": "text/html; charset=utf-8", REDIRECT_MARKER: "1"}
    cookies = _response_headers(response).get("set-cookie")
    if cookies:
        headers["set-cookie"] = cookies
    body = f'<meta http-equiv="refresh" content="0;url={html.escape(str(target))}">'
    await route.fulfill(status=200, headers=headers, body=body)


async def _handle(route: Route, request: Request, transport: AsyncScopedTransport) -> None:
    try:
        headers = {
            name: value
            for name, value in (await request.all_headers()).items()
            if not name.startswith(":") and name.lower() not in ("content-length", "accept-encoding")
        }
        headers["accept-encoding"] = "identity"
        outgoing = httpx.Request(request.method, request.url, headers=headers, content=request.post_data_buffer)
        response = await transport.handle_async_request(outgoing)
        try:
            body = await response.aread()
        finally:
            await response.aclose()
        if response.status_code in _REDIRECTS and "location" in response.headers:
            await _redirect(route, request, response, transport)
        else:
            await route.fulfill(status=response.status_code, headers=_response_headers(response), body=body)
    except ScopeViolation:
        await route.abort("blockedbyclient")  # already logged by the guard
    except (httpx.HTTPError, httpx.InvalidURL) as error:
        logger.warning("browser_request_failed url=%s error=%s", request.url, error)
        await route.abort("failed")


@asynccontextmanager
async def scoped_browser_context(
    playwright: Playwright,
    run_id: str,
    *,
    guard: ScopeGuard | None = None,
    inner: httpx.AsyncBaseTransport | None = None,
    attack_stage: str | None = None,
) -> AsyncIterator[BrowserContext]:
    """The only way the Red agent opens a browser."""
    transport = AsyncScopedTransport(run_id, guard, inner, attack_stage)

    async def handle(route: Route, request: Request) -> None:
        await _handle(route, request, transport)

    async def block_websocket(websocket: WebSocketRoute) -> None:
        # A direct connection would not be pinned to a checked IP, so none is allowed yet.
        logger.warning("websocket_blocked url=%s run_id=%s", websocket.url, run_id)
        await websocket.close()

    browser = await playwright.chromium.launch(proxy=DEAD_PROXY, args=list(BROWSER_ARGS))
    try:
        # Service workers can send requests that routing does not see.
        context = await browser.new_context(service_workers="block")
        await context.route("**/*", handle)
        await context.route_web_socket("**/*", block_websocket)
        yield context
    finally:
        await browser.close()
        await transport.aclose()


@asynccontextmanager
async def scoped_browser_session(
    run_id: str, *, guard: ScopeGuard | None = None, inner: httpx.AsyncBaseTransport | None = None,
    attack_stage: str | None = None,
) -> AsyncIterator[BrowserContext]:
    """scoped_browser_context() for code outside red.net, which may not import Playwright."""
    async with (
        async_playwright() as playwright,
        scoped_browser_context(playwright, run_id, guard=guard, inner=inner, attack_stage=attack_stage) as context,
    ):
        yield context
