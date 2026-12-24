"""The three O-02 scenarios. Each module has run_attack(cfg, run, secrets), run_benign(cfg, secrets, until)
and reset(cfg, secrets)."""

from . import ad, linux, network

SCENARIOS = {"network": network, "ad": ad, "linux": linux}

# Which attacker address each scenario uses, and which hosts it targets (for runs.jsonl).
ATTACKER_LEG = {"network": "internal_ip", "ad": "attack_ip", "linux": "attack_ip"}
TARGET_HOSTS = {"network": ["LNX-APP01", "OPNsense"], "ad": ["DC01"], "linux": ["LNX-APP01"]}
# Secrets each scenario needs (asked once at start-up, kept in memory only).
NEEDS = {
    ("ad", "attack"): ["helpdesk_password"], ("ad", "benign"): ["staff_password"],
    ("linux", "attack"): ["linux_password"], ("linux", "benign"): ["linux_password"],
    ("network", "attack"): [], ("network", "benign"): [],
}
