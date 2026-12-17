"""Load and check the run list (data/datasets/runs.jsonl) that gives the dataset its labels (G-03, SRS M06-02).

One JSON object per line:
    run_id        EXR-YYYYMMDD-XXX, unique
    kind          attack | benign
    scenario      network | ad | linux
    variant       true for a modified attack that is only used for testing
    start_utc     UTC ISO 8601 with Z
    end_utc       UTC ISO 8601 with Z, after start_utc
    attacker_ips  list of IP addresses (empty for a benign run)
    target_hosts  list of host names or IP addresses (empty for a benign run)
    status        completed | aborted
    stages        optional list, not used for labels
"""

import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

RUN_ID = re.compile(r"EXR-[0-9]{8}-[A-Z0-9]{3,8}")
UTC_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z")
KINDS = ("attack", "benign")
SCENARIOS = ("network", "ad", "linux")
STATUSES = ("completed", "aborted")
REQUIRED = ("run_id", "kind", "scenario", "variant", "start_utc", "end_utc", "attacker_ips", "target_hosts", "status")
OPTIONAL = ("stages",)


class RunFileError(ValueError):
    """The run list is wrong. Nothing is loaded: a bad label is worse than no dataset."""


@dataclass(frozen=True)
class Run:
    run_id: str
    kind: str
    scenario: str
    variant: bool
    start: datetime
    end: datetime
    attacker_ips: frozenset[str]
    target_hosts: frozenset[str]   # lower case, so "DC01" and "dc01" match
    status: str


def _time(value) -> datetime:
    if not isinstance(value, str) or not UTC_TIME.fullmatch(value):
        raise ValueError(f"not a UTC time with Z: {value!r}")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _texts(value, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise ValueError(f"{name} must be a list of non-empty strings")
    return [item.strip() for item in value]


def parse_run(data: dict) -> Run:
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    if missing := [name for name in REQUIRED if name not in data]:
        raise ValueError(f"missing fields: {missing}")
    if unknown := sorted(set(data) - set(REQUIRED) - set(OPTIONAL)):
        raise ValueError(f"unknown fields: {unknown}")
    if not isinstance(data["run_id"], str) or not RUN_ID.fullmatch(data["run_id"]):
        raise ValueError(f"bad run_id: {data['run_id']!r}")
    for name, allowed in (("kind", KINDS), ("scenario", SCENARIOS), ("status", STATUSES)):
        if data[name] not in allowed:
            raise ValueError(f"{name} must be one of {allowed}, not {data[name]!r}")
    if not isinstance(data["variant"], bool):
        raise ValueError("variant must be true or false")
    if not isinstance(data.get("stages", []), list):
        raise ValueError("stages must be a list")

    start, end = _time(data["start_utc"]), _time(data["end_utc"])
    if end <= start:
        raise ValueError("end_utc must be after start_utc")

    attackers = frozenset(str(ipaddress.ip_address(ip)) for ip in _texts(data["attacker_ips"], "attacker_ips"))
    targets = frozenset(host.lower() for host in _texts(data["target_hosts"], "target_hosts"))
    if data["kind"] == "attack" and not (attackers or targets):
        raise ValueError("an attack run needs attacker_ips or target_hosts")
    if data["kind"] == "benign" and (attackers or targets):
        raise ValueError("a benign run must have empty attacker_ips and target_hosts")

    return Run(run_id=data["run_id"], kind=data["kind"], scenario=data["scenario"], variant=data["variant"],
               start=start, end=end, attacker_ips=attackers, target_hosts=targets, status=data["status"])


def load_runs(path: Path) -> list[Run]:
    """Return the completed runs, oldest first. Every line is checked, aborted runs too."""
    runs: list[Run] = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            runs.append(parse_run(json.loads(line)))
        except ValueError as error:
            raise RunFileError(f"line {number}: {error}") from error

    ids = [run.run_id for run in runs]
    if duplicates := sorted({run_id for run_id in ids if ids.count(run_id) > 1}):
        raise RunFileError(f"duplicate run_id: {duplicates}")
    runs.sort(key=lambda run: (run.start, run.run_id))
    for first, second in zip(runs, runs[1:], strict=False):
        if second.start < first.end:
            raise RunFileError(f"runs overlap: {first.run_id} and {second.run_id}")
    return [run for run in runs if run.status == "completed"]
