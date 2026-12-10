"""Action, adapter interface and the deterministic guard checked before any containment (H-07).

The lab ranges and the built-in never-block list are constants on purpose, like the Red allowlist: they are never
read from .env, the database or LLM output. GRC assets marked `protected` are added on top (API-01), never removed.
"""

import ipaddress
import re
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Final

BLOCK_TTL_MINUTES: Final = 30   # block_ip expires; account disable and isolation stay until a human rolls back
KINDS: Final = frozenset({"block_ip", "isolate_host", "disable_account"})   # contract containment_action values

# Hosts we may contain: lab DMZ, internal and attack networks (LAB_SETUP.md section 3). lab-mgmt is never a target.
TARGET_NETWORKS: Final = tuple(ipaddress.ip_network(n) for n in ("10.10.10.0/24", "10.10.20.0/24", "10.10.30.0/24"))
# Devices the adapters may talk to: lab-mgmt and the lab networks.
DEVICE_NETWORKS: Final = (ipaddress.ip_network("10.10.99.0/24"), *TARGET_NETWORKS)
# Self-DoS guardrails, the never-block list of SRS M07-03: OPNsense gateways, DC01 and the ModSecurity proxy (all web
# targets sit behind it). The services host 10.10.99.10 and FortiGate mgmt 10.10.99.2 are in lab-mgmt, which is
# outside TARGET_NETWORKS, so they can never be a target either.
NEVER_BLOCK_IPS: Final = frozenset({
    "10.10.10.1", "10.10.20.1", "10.10.30.1", "10.10.99.1",   # OPNsense gateways
    "10.10.20.10",                                             # DC01
    "10.10.10.20",                                             # ModSecurity proxy
})
NEVER_DISABLE_ACCOUNTS: Final = frozenset({"administrator", "krbtgt", "da_admin"})   # LAB_SETUP.md section 5
ACCOUNT_NAME = re.compile(r"^[A-Za-z0-9._-]{1,20}$")   # sAMAccountName subset: nothing a shell could interpret


class Denied(Exception):
    """The guard refused the action. Nothing was sent to any device."""


class AdapterError(Exception):
    """The device refused or could not be reached."""


@dataclass(frozen=True)
class Action:
    kind: str
    target: str                       # IP for block_ip / isolate_host, account name for disable_account
    reason: str                       # why: rule ID, incident, analyst note (logged)
    requested_by: str                 # "policy-gate" or the approving analyst
    incident_id: str | None = None
    ttl_minutes: int | None = None    # None = until rolled back; blocks use BLOCK_TTL_MINUTES (ARCHITECTURE 7.2)
    action_id: str = field(default_factory=lambda: f"ACT-{uuid.uuid4().hex[:12]}")


class Adapter(ABC):
    """One vendor driver. execute/verify/rollback must be idempotent: running them twice does no harm."""

    name: str
    kinds: frozenset[str]

    @abstractmethod
    def execute(self, action: Action) -> str: ...

    @abstractmethod
    def verify(self, action: Action) -> bool: ...

    @abstractmethod
    def rollback(self, action: Action) -> str: ...


def account_name(target: str) -> str:
    """'HORUSMART\\helpdesk01' or 'helpdesk01@horusmart.lab' -> 'helpdesk01'."""
    return target.split("\\")[-1].split("@")[0]


def is_lab_device(url_or_host: str) -> bool:
    host = re.sub(r"^\w+://", "", url_or_host).split("/")[0].split(":")[0]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in network for network in DEVICE_NETWORKS)


def protected_from_profiles(profiles: list[dict]) -> set[str]:
    """GRC asset profiles with protected=true -> their IPs and lower-case host names (never-block additions)."""
    names = set()
    for profile in profiles:
        if profile.get("protected"):
            names.add(str(profile.get("hostname", "")).lower())
            names.add(re.sub(r"^\w+://", "", str(profile.get("ip_or_url", ""))).split("/")[0].split(":")[0].lower())
    return names - {""}


def check(action: Action, adapter: Adapter, extra_protected: set[str] = frozenset()) -> None:
    """Raise Denied unless the action is allowed. Pure function: no network, no database."""
    if action.kind not in KINDS:
        raise Denied(f"unknown action kind {action.kind!r}")
    if action.kind not in adapter.kinds:
        raise Denied(f"adapter {adapter.name} cannot do {action.kind}")
    if not action.reason.strip() or not action.requested_by.strip():
        raise Denied("every action needs a reason and who requested it")
    if action.kind == "disable_account":
        name = account_name(action.target)
        if not ACCOUNT_NAME.match(name):
            raise Denied(f"not a plain account name: {action.target!r}")
        if name.lower() in NEVER_DISABLE_ACCOUNTS | extra_protected:
            raise Denied(f"account {name} is on the never-disable list")
        return
    try:
        address = ipaddress.ip_address(action.target)
    except ValueError:
        raise Denied(f"not an IP address: {action.target!r}") from None
    if not any(address in network for network in TARGET_NETWORKS):
        raise Denied(f"{address} is outside the lab target networks")
    if str(address) in NEVER_BLOCK_IPS | extra_protected:
        raise Denied(f"{address} is on the never-block list")
