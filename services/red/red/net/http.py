"""Scoped httpx transports: the one way out to targets (Y-03).

httpx calls the transport for every request, including every redirect hop, so
each hop is checked. The connection goes to the IP that was checked, which stops
DNS rebinding. Adapters (HTTP, chat client, flow replay) use make_client() or
make_async_client() and never build their own httpx client.
"""

import asyncio

import httpx

from red.attack_stage import ATTACK_STAGE_HEADER, validate_attack_stage
from red.run_id import RUN_ID_HEADER, validate_run_id
from red.scope import CheckedTarget, ScopeGuard


def _pinned(request: httpx.Request, target: CheckedTarget, run_id: str, attack_stage: str | None) -> httpx.Request:
    """Copy of the request that connects to the checked IP and carries the run ID (and stage, if any)."""
    # Set here, not on the client, so a caller cannot remove or replace it. Reached only after the
    # scope check has passed, so neither header ever goes to a host outside the allowlist.
    request.headers[RUN_ID_HEADER] = run_id
    if attack_stage is not None:  # default: no X-Attack-Stage header at all
        request.headers[ATTACK_STAGE_HEADER] = attack_stage
    extensions = {k: v for k, v in request.extensions.items() if k not in ("sni_hostname", "target")}
    if target.host != str(target.ip):
        extensions["sni_hostname"] = target.host  # TLS must still see the name
    return httpx.Request(
        request.method,
        request.url.copy_with(host=str(target.ip)),
        headers=request.headers,  # keeps the original Host header
        stream=request.stream,
        extensions=extensions,
    )


class ScopedTransport(httpx.BaseTransport):
    def __init__(
        self, run_id: str, guard: ScopeGuard | None = None, inner: httpx.BaseTransport | None = None,
        attack_stage: str | None = None,
    ):
        self.run_id = validate_run_id(run_id)
        self.guard = guard or ScopeGuard()
        self._inner = inner or httpx.HTTPTransport(trust_env=False)
        self.attack_stage = validate_attack_stage(attack_stage)

    def set_attack_stage(self, stage: str | None) -> None:
        """Change the stage put on later requests. Refuses a value outside the allowed set."""
        self.attack_stage = validate_attack_stage(stage)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        target = self.guard.check_url(request.url, self.run_id)
        return self._inner.handle_request(_pinned(request, target, self.run_id, self.attack_stage))

    def close(self) -> None:
        self._inner.close()


class AsyncScopedTransport(httpx.AsyncBaseTransport):
    def __init__(
        self, run_id: str, guard: ScopeGuard | None = None, inner: httpx.AsyncBaseTransport | None = None,
        attack_stage: str | None = None,
    ):
        self.run_id = validate_run_id(run_id)
        self.guard = guard or ScopeGuard()
        self._inner = inner or httpx.AsyncHTTPTransport(trust_env=False)
        self.attack_stage = validate_attack_stage(attack_stage)

    def set_attack_stage(self, stage: str | None) -> None:
        """Change the stage put on later requests. Refuses a value outside the allowed set."""
        self.attack_stage = validate_attack_stage(stage)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        # DNS lookup is blocking, so run the check in a thread.
        target = await asyncio.to_thread(self.guard.check_url, request.url, self.run_id)
        return await self._inner.handle_async_request(_pinned(request, target, self.run_id, self.attack_stage))

    async def aclose(self) -> None:
        await self._inner.aclose()


# trust_env=False: HTTP_PROXY and similar variables must not reroute traffic.
# No **kwargs on purpose: "proxy" or "mounts" would go around the scoped transport.


def make_client(
    run_id: str, *, guard: ScopeGuard | None = None, inner: httpx.BaseTransport | None = None,
    follow_redirects: bool = False, timeout: float = 10.0, attack_stage: str | None = None,
) -> httpx.Client:
    return httpx.Client(
        transport=ScopedTransport(run_id, guard, inner, attack_stage),
        trust_env=False, follow_redirects=follow_redirects, timeout=timeout,
    )


def make_async_client(
    run_id: str, *, guard: ScopeGuard | None = None, inner: httpx.AsyncBaseTransport | None = None,
    follow_redirects: bool = False, timeout: float = 10.0, attack_stage: str | None = None,
) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=AsyncScopedTransport(run_id, guard, inner, attack_stage),
        trust_env=False, follow_redirects=follow_redirects, timeout=timeout,
    )


def set_client_attack_stage(client: httpx.Client | httpx.AsyncClient, stage: str | None) -> None:
    """Change the attack stage the client's scoped transport puts on later requests.

    Lives here because only `red.net` (and `red.scope`) may touch an httpx client's transport; the
    transport is the one `make_client`/`make_async_client` built above.
    """
    client._transport.set_attack_stage(stage)  # type: ignore[union-attr]  # our ScopedTransport, built above


# Re-exported so a caller outside net/ never needs its own `import httpx` for these two names
# (test_scope.py::test_only_scope_and_net_can_open_connections enforces that only scope.py and
# net/ name an httpx type or build a client).
BaseTransport = httpx.BaseTransport
TransportError = httpx.TransportError
