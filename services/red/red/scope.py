"""Scope guard: decides if the Red agent may send traffic to a URL (Y-03).

The allowlist is a constant in this file on purpose. It is never read from
config, environment variables or LLM output. Do not add a way to change it.
"""

import logging
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Address, ip_address, ip_network
from types import MappingProxyType
from typing import Final

import httpx

logger = logging.getLogger(__name__)

ALLOWED_NETWORKS: Final = (
    ip_network("127.0.0.1/32"),
    ip_network("10.10.10.0/24"),
    ip_network("10.10.20.0/24"),
    ip_network("172.30.0.0/24"),
)
# Names with a fixed address. They are never sent to DNS.
PINNED_HOSTS: Final = MappingProxyType({"localhost": IPv4Address("127.0.0.1")})
ALLOWED_SCHEMES: Final = frozenset({"http", "https", "ws", "wss"})

# If the last label of a host looks like a number, resolvers and browsers read the
# whole host as an IPv4 address (2130706433, 0x7f000001, 127.1, ...).
_NUMERIC_LABEL: Final = re.compile(r"[0-9]+|0x[0-9a-f]*")


class ScopeViolation(Exception):
    """The URL is outside the lab allowlist. Nothing was sent."""

    def __init__(self, url: str, reason: str) -> None:
        super().__init__(f"blocked {url}: {reason}")
        self.url = url
        self.reason = reason


@dataclass(frozen=True)
class CheckedTarget:
    host: str
    ip: IPv4Address  # connect to this address, do not resolve the name again


def is_allowed_ip(ip) -> bool:
    return any(ip in network for network in ALLOWED_NETWORKS)


class ScopeGuard:
    def __init__(self, resolver: Callable = socket.getaddrinfo) -> None:
        self._resolver = resolver  # replaced only in tests

    def check_url(self, url: str | httpx.URL, run_id: str | None = None) -> CheckedTarget:
        """Return where to connect, or log the attempt and raise ScopeViolation."""
        host = ""

        def block(reason: str) -> ScopeViolation:
            logger.warning(
                "scope_blocked url=%s host=%s reason=%s run_id=%s",
                url, host, reason, run_id,
                extra={"url": str(url), "host": host, "reason": reason, "run_id": run_id},
            )
            return ScopeViolation(str(url), reason)

        # Different URL parsers disagree on these characters, so refuse them.
        if isinstance(url, str) and ("\\" in url or any(c <= " " for c in url)):
            raise block("backslash, space or control character in URL")
        try:
            parsed = httpx.URL(url)
            host = parsed.raw_host.decode("ascii").lower().rstrip(".")
        except (httpx.InvalidURL, TypeError, UnicodeError) as error:
            raise block(f"unparsable URL ({error})") from error

        if parsed.scheme not in ALLOWED_SCHEMES:
            raise block(f"scheme '{parsed.scheme}' not allowed")
        if parsed.userinfo:
            raise block("credentials in URL")
        if not host:
            raise block("no host")
        if "%" in host:
            raise block("percent-encoded host")
        if ":" in host:
            raise block("IPv6 address (none is in the allowlist)")

        if _NUMERIC_LABEL.fullmatch(host.rsplit(".", 1)[-1]):
            try:
                ip = IPv4Address(host)
            except ValueError:
                raise block("numeric host that is not a plain dotted IPv4 address") from None
            if not is_allowed_ip(ip):
                raise block("IP address not in allowlist")
            return CheckedTarget(host, ip)

        if host in PINNED_HOSTS:
            return CheckedTarget(host, PINNED_HOSTS[host])

        try:
            answers = self._resolver(host, None, type=socket.SOCK_STREAM)
            addresses = [ip_address(answer[4][0]) for answer in answers]
        except (OSError, UnicodeError, ValueError) as error:
            raise block(f"name did not resolve ({error})") from error
        if not addresses:
            raise block("name did not resolve")
        # One bad address is enough: we cannot know which one would be used.
        outside = [str(ip) for ip in addresses if not is_allowed_ip(ip)]
        if outside:
            raise block(f"name resolves outside allowlist: {', '.join(outside)}")
        return CheckedTarget(host, addresses[0])
