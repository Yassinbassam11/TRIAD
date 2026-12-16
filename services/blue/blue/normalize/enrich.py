"""Add asset_id and criticality_tier from the GRC asset profiles (H-06, API-01 GET /api/v1/assets/profile).

- Profiles are fetched once and kept until their `valid_until`; then fetched again.
- If GRC cannot be reached, the last profiles are kept and every event gets `stale_context: true` (ARCHITECTURE §7.2:
  H-08 must then ask for approval instead of acting alone). With no profiles at all, events keep asset_id None.
- Matching, first hit wins: host_id = profile hostname (short name, any case), then dst_ip, then src_ip = the
  profile's IP (the host part of ip_or_url). Loopback addresses and addresses shared by several profiles are never
  matched by IP (see address_index).
"""

import logging
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from urllib.parse import urlsplit

import httpx

from blue.normalize.event import parse_time

log = logging.getLogger(__name__)
PROFILE_PATH = "/api/v1/assets/profile"
RETRY = timedelta(minutes=1)


def fetch_profiles(base_url: str, key: str = "", transport: httpx.BaseTransport | None = None) -> dict:
    """GET the profiles. `key` is Blue's own BLUE_API_KEY, sent as X-TRIAD-Key so GRC knows who asks (CONTRACTS.md
    section 2). Without a key the request goes out without the header: GRC still answers while the GET is open."""
    headers = {"X-TRIAD-Key": key} if key else {}
    with httpx.Client(timeout=5, transport=transport) as client:
        response = client.get(base_url.rstrip("/") + PROFILE_PATH, headers=headers)
    response.raise_for_status()
    return response.json()


def short(name: str) -> str:
    return name.split(".")[0].upper()


def profile_address(ip_or_url: str) -> str:
    """'10.10.20.10' -> itself; 'http://shop.lab.horusmart:3000' -> 'shop.lab.horusmart'."""
    return (urlsplit(ip_or_url).hostname or "") if "://" in ip_or_url else ip_or_url


def is_loopback(address: str) -> bool:
    if address.lower() == "localhost":
        return True
    try:
        return ip_address(address).is_loopback
    except ValueError:
        return False


def address_index(profiles: list[dict]) -> dict[str, dict]:
    """Address -> profile, for the IP lookup. Two kinds of address are left out, so they never pick a wrong asset:
    - loopback (127.0.0.0/8, ::1, localhost): it means "this same machine" on every host, not one asset. The register
      lists the Docker web targets as http://127.0.0.1:<port> because Red reaches them that way (A-01, PR 62);
    - an address shared by several profiles: the port is not in the event, so we cannot tell which one it was.
    Such events can still match by hostname; otherwise they stay without asset_id (better than a wrong tier)."""
    groups: dict[str, list[dict]] = {}
    for profile in profiles:
        address = profile_address(profile["ip_or_url"])
        if address and not is_loopback(address):
            groups.setdefault(address, []).append(profile)
    for address, shared in groups.items():
        if len(shared) > 1:
            names = ", ".join(p["asset_id"] for p in shared)
            log.warning("address %s is used by %s: not matched by IP", address, names)
    return {address: shared[0] for address, shared in groups.items() if len(shared) == 1}


class AssetEnricher:
    def __init__(self, fetch: Callable[[], dict], now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.fetch = fetch
        self.now = now
        self.by_host: dict[str, dict] = {}
        self.by_address: dict[str, dict] = {}
        self.next_fetch = datetime.min.replace(tzinfo=timezone.utc)
        self.stale = True

    def refresh(self) -> None:
        """Fetch when the profiles expire; after a failure wait RETRY before trying again (no timeout per event)."""
        now = self.now()
        if now < self.next_fetch:
            return
        try:
            response = self.fetch()
            profiles = response["profiles"]
        except (httpx.HTTPError, ValueError, KeyError) as error:
            # A 401 means GRC is up but refused our X-TRIAD-Key: log it as such, so a wrong BLUE_API_KEY does not
            # look like an outage. The handling stays the same: keep the cached profiles, mark events stale.
            if isinstance(error, httpx.HTTPStatusError) and error.response.status_code == 401:
                log.warning("GRC rejected our X-TRIAD-Key (401): check BLUE_API_KEY; using %d cached profiles",
                            len(self.by_host))
            else:
                log.warning("GRC asset profiles unavailable, using %d cached profiles: %s", len(self.by_host), error)
            self.stale = True
            self.next_fetch = now + RETRY
            return
        self.by_host = {short(p["hostname"]): p for p in profiles}
        self.by_address = address_index(profiles)
        valid_until = parse_time(response["valid_until"]) if response.get("valid_until") else None
        expired = valid_until is not None and valid_until <= now
        self.next_fetch = now + RETRY if expired or valid_until is None else valid_until
        self.stale = expired        # GRC answered, but with profiles past their valid_until
        log.info("loaded %d asset profiles (version %s)", len(profiles), response.get("profile_version"))

    def enrich(self, event: dict) -> dict:
        self.refresh()
        profile = (self.by_host.get(short(event["host_id"]))
                   or self.by_address.get(event.get("dst_ip") or "")
                   or self.by_address.get(event.get("src_ip") or ""))
        if profile:
            event["asset_id"] = profile["asset_id"]
            event["criticality_tier"] = profile["criticality_tier"]
        event["stale_context"] = self.stale
        return event
