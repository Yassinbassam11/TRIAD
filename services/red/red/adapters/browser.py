"""Headless browser tool (Y-05). The browser itself comes from red.net.browser."""

import asyncio
from dataclasses import dataclass

from red.net.browser import REDIRECT_MARKER, BrowserError, scoped_browser_session
from red.net.record import AsyncRecordingTransport, FlowLog
from red.run_id import validate_run_id
from red.scope import ScopeGuard


@dataclass(frozen=True)
class PageResult:
    final_url: str
    status: int
    title: str
    html: str
    response_headers: dict[str, str]


def _no_fragment(url: str) -> str:
    return url.split("#", 1)[0]


class BrowserTool:
    """One browser session: cookies are kept between visits.

    A start URL outside the lab raises ScopeViolation. A page that redirects
    outside, or fails to load, raises BrowserError or TimeoutError.
    """

    def __init__(
        self, run_id: str, *, guard: ScopeGuard | None = None, flows: FlowLog | None = None, timeout: float = 15.0,
        attack_stage: str | None = None,  # SRS M01-03: default is no X-Attack-Stage header
    ) -> None:
        self.run_id = validate_run_id(run_id)
        self.guard = guard or ScopeGuard()
        self.flows = flows
        self.timeout = timeout
        self.attack_stage = attack_stage
        self._session = None
        self._context = None

    async def __aenter__(self) -> "BrowserTool":
        inner = AsyncRecordingTransport(self.flows) if self.flows is not None else None
        self._session = scoped_browser_session(
            self.run_id, guard=self.guard, inner=inner, attack_stage=self.attack_stage)
        self._context = await self._session.__aenter__()
        return self

    async def __aexit__(self, *exc) -> None:
        await self._session.__aexit__(*exc)

    async def visit(self, url: str, *, wait_ms: float = 0) -> PageResult:
        # The route handler would only abort. Check here so the caller gets the real reason.
        await asyncio.to_thread(self.guard.check_url, url, self.run_id)
        page = await self._context.new_page()
        try:
            result = await self._visit(page, url)
            # A single-page app renders after the document settles. Dwell with the page still
            # open so client-rendered content (and anything it triggers) can run before we leave.
            if wait_ms:
                await page.wait_for_timeout(wait_ms)
            return result
        finally:
            await page.close()

    async def _visit(self, page, url: str) -> PageResult:
        responses, loaded, failed = [], [], []

        def is_main_navigation(request) -> bool:
            return request.is_navigation_request() and request.frame == page.main_frame

        page.on("response", lambda r: responses.append(r) if is_main_navigation(r.request) else None)
        page.on("requestfailed", lambda r: failed.append(r) if is_main_navigation(r) else None)
        page.on("load", lambda p: loaded.append(_no_fragment(p.url)))

        def settled() -> bool:
            if not responses or REDIRECT_MARKER in responses[-1].headers:
                return False
            return bool(loaded) and loaded[-1] == _no_fragment(responses[-1].url)

        async with asyncio.timeout(self.timeout):
            await page.goto(url, timeout=self.timeout * 1000)
            # goto returns on the first document; wait for the end of a redirect chain.
            while not settled() and not failed:
                await page.wait_for_timeout(20)
        if failed:
            raise BrowserError(f"navigation failed: {failed[-1].url} ({failed[-1].failure})")

        response = responses[-1]
        return PageResult(
            final_url=page.url,
            status=response.status,
            title=await page.title(),
            html=await page.content(),
            response_headers=dict(response.headers),
        )
