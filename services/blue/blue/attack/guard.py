"""Safety checks and run log for the O-02 attack-runner (D-034).

Hard-coded on purpose, like Red's allowlist: never read from config, `.env` or LLM output.
- Targets: only the two lab victim hosts' segment, 10.10.20.0/24.
- Source: an acceptance run must come from 10.10.30.50 (through the FortiGate), or from 10.10.20.50 for the ARP stage.
  10.10.99.10 (the services host) is on the never-block list and does not pass the FortiGate, so it is refused.
- A "convenience" run (single command from compose) may use any source except the never-block one, and the log says so.
"""

import ipaddress
import json
import socket
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass

TARGET_NET = ipaddress.ip_network("10.10.20.0/24")
ACCEPTANCE_SOURCES = {"10.10.30.50": "lab-attack via FortiGate", "10.10.20.50": "lab-internal, ARP stage only"}
ARP_ONLY_SOURCE = "10.10.20.50"
NEVER_SOURCE = "10.10.99.10"


class Refused(Exception):
    """The run is not allowed; the message is the reason and goes to the log."""


def check_target(ip: str) -> None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise Refused(f"target {ip!r} is not an IP address") from None
    if addr not in TARGET_NET:
        raise Refused(f"target {ip} is outside the lab victim segment {TARGET_NET}")


def check_source(source: str, stage: str, mode: str, arp_leg_enabled: bool = False) -> None:
    """mode is "acceptance" or "convenience". `stage` is the scenario stage, e.g. "arp_spoof".

    `arp_leg_enabled` says the 10.10.20.50 leg is up. It is off by default (D-034, condition from Omar): while it is up
    the laptop sits on 10.10.20.x and traffic bypasses both firewalls, so only the ARP stage may run then.
    """
    if source == NEVER_SOURCE:
        raise Refused(f"source {source} is the services host (never-block list, misses the FortiGate)")
    if mode == "convenience":
        return
    if mode != "acceptance":
        raise Refused(f"unknown mode {mode!r}")
    if arp_leg_enabled and stage != "arp_spoof":
        raise Refused(f"the ARP leg is up: only the ARP stage may run, not {stage!r} (traffic bypasses both firewalls)")
    if source == ARP_ONLY_SOURCE and not arp_leg_enabled:
        raise Refused(f"source {source} is the ARP leg, which is off by default; enable it only for the ARP stage")
    if source not in ACCEPTANCE_SOURCES:
        raise Refused(f"acceptance runs need source 10.10.30.50 (or 10.10.20.50 for ARP), not {source}")
    if stage == "arp_spoof" and source != ARP_ONLY_SOURCE:
        raise Refused("the ARP stage needs the second leg 10.10.20.50 (same layer-2 segment)")


def local_source_for(target: str) -> str:
    """The address this host would use to reach `target`. A UDP connect sends no packet."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((target, 9))
        return s.getsockname()[0]


@dataclass
class RunLog:
    """One JSON line per event, with start and end times (SRS O-02: scripts log start/end times)."""

    emit: Callable[[str], None]
    run_id: str = ""

    def __post_init__(self) -> None:
        self.run_id = self.run_id or uuid.uuid4().hex[:12]

    def event(self, kind: str, **fields: object) -> None:
        self.emit(json.dumps({"run_id": self.run_id, "ts": time.time(), "event": kind, **fields}, sort_keys=True))


def run_stage(
    stage: str, target: str, source: str, mode: str, fn: Callable[[str, str], None], log: RunLog,
    arp_leg_enabled: bool = False,
) -> bool:
    """Check, then run `fn(source, target)`. A refusal is logged and returns False; errors are logged and re-raised."""
    try:
        check_target(target)
        check_source(source, stage, mode, arp_leg_enabled)
    except Refused as why:
        log.event("refused", stage=stage, target=target, source=source, mode=mode, reason=str(why))
        return False
    log.event("stage_start", stage=stage, target=target, source=source, mode=mode)
    try:
        fn(source, target)
    except Exception as err:
        log.event("stage_error", stage=stage, error=type(err).__name__)
        raise
    log.event("stage_end", stage=stage, target=target)
    return True
