"""Lab settings for the O-02 runner, and the guard that keeps every attack inside the lab.

Settings come from a YAML file (config.example.yaml shows every key). Passwords are never in the file:
the runner asks for them once at start-up (getpass) and keeps them only in memory.
"""

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

# Hard-coded on purpose (same rule as the Red allowlist): never read from config, .env or LLM output.
# Attack traffic may only go to these lab networks: lab-dmz, lab-internal, and the OPNsense LAN resolver.
LAB_TARGET_NETS = (ipaddress.ip_network("10.10.10.0/24"), ipaddress.ip_network("10.10.20.0/24"))


class OutOfLabError(ValueError):
    """A target address is outside the lab networks."""


def check_target(address: str) -> str:
    """Return the address if it is inside the lab; raise OutOfLabError otherwise."""
    ip = ipaddress.ip_address(address)
    if not any(ip in net for net in LAB_TARGET_NETS):
        raise OutOfLabError(f"{address} is not a lab target (allowed: 10.10.10.0/24, 10.10.20.0/24)")
    return address


@dataclass
class LabConfig:
    # Attacker addresses (the laptop's two host-only legs, D-0xx proposal of 18 Dec)
    attack_ip: str = "10.10.30.50"          # lab-attack leg: AD and Linux scenarios
    internal_ip: str = "10.10.20.50"        # lab-internal leg: network scenario only (ARP works only in one L2)
    internal_adapter: str = ""              # Windows adapter name of the lab-internal leg; "" = do not toggle it
    # Targets
    dc_ip: str = "10.10.20.10"
    domain: str = "horusmart.lab"
    netbios: str = "HORUSMART"
    linux_ip: str = "10.10.20.30"
    linux_user: str = "appuser"
    gateway_ip: str = "10.10.20.1"          # OPNsense LAN: ARP victim 2 and the DNS resolver (Unbound logs queries)
    tunnel_domain: str = "cdn-sync.horusmart.lab"
    # Spraying: user list (synthetic lab users) and seasonal candidates. The real helpdesk01 password is typed at
    # start-up and added to the list in memory only.
    spray_users: list[str] = field(default_factory=lambda: [
        "nour.adel", "karim.fathy", "salma.hany", "youssef.samir", "mariam.tarek", "omar.lotfy",
        "farida.nabil", "ali.mostafa", "hana.wael", "ziad.kamal", "helpdesk01"])
    spray_candidates: list[str] = field(default_factory=lambda: ["Winter2026!", "Summer2026!", "Autumn2026!"])
    # Run markers (collector on the services host) and output
    collector_ip: str = "10.10.99.10"
    collector_port: int = 5514
    runs_file: str = "data/datasets/runs.jsonl"
    gap_seconds: int = 30                   # quiet time after each run's reset (Ganna, 17 Dec)
    variant: str = "v1"
    spray_delay: float = 1.0        # seconds between spray attempts; raise it (e.g. 40) for a slow, under-threshold run

    def targets(self) -> list[str]:
        """Every address an attack may touch, checked against the lab guard."""
        return [check_target(a) for a in (self.dc_ip, self.linux_ip, self.gateway_ip)]


def load_config(path: str | None) -> LabConfig:
    cfg = LabConfig()
    if path:
        import yaml  # only needed when a file is given

        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        unknown = set(data) - set(cfg.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown config keys: {sorted(unknown)}")
        for key, value in data.items():
            setattr(cfg, key, value)
    cfg.targets()  # fail early if a target is outside the lab
    return cfg
