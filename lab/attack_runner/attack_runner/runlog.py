"""Run records for G-03: run IDs, stage timing, runs.jsonl lines and syslog run markers.

One clock: every time written to runs.jsonl and to a marker comes from utc_now(), and the marker carries the
same text as the record (services/blue/blue/detect/README.md, "Run markers").
"""

import json
import re
import socket
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

RUN_ID_RE = re.compile(r"^EXR-[0-9]{8}-[A-Z0-9]{3,8}$")   # CONVENTIONS.md section 1
STAGE_GAP_S = 65                 # G-03 labels 60 s windows: with a shorter gap two stages share a window
SCENARIO_CODE = {"network": "NET", "ad": "AD", "linux": "LNX"}


def utc_now() -> str:
    """UTC time with milliseconds and a Z, e.g. 2026-12-19T10:00:00.000Z (CONVENTIONS.md time format)."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_run_id(scenario: str, kind: str, number: int, day: str | None = None) -> str:
    """EXR-20261219-NET01 (attack) or EXR-20261219-BNET01 (benign). number is 1..99 per day and scenario."""
    day = day or datetime.now(timezone.utc).strftime("%Y%m%d")
    prefix = ("B" if kind == "benign" else "") + SCENARIO_CODE[scenario]
    run_id = f"EXR-{day}-{prefix}{number:02d}"
    if not RUN_ID_RE.match(run_id):
        raise ValueError(f"bad run id {run_id}")
    return run_id


def next_number(runs_file: Path, scenario: str, kind: str, day: str | None = None) -> int:
    """First unused run number for this day/scenario/kind, so a re-started loop never repeats an ID."""
    day = day or datetime.now(timezone.utc).strftime("%Y%m%d")
    prefix = f"EXR-{day}-" + ("B" if kind == "benign" else "") + SCENARIO_CODE[scenario]
    used = set()
    if runs_file.exists():
        for line in runs_file.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rid = json.loads(line)["run_id"]
                if rid.startswith(prefix) and rid[len(prefix):].isdigit():
                    used.add(int(rid[len(prefix):]))
    return max(used, default=0) + 1


@dataclass
class Run:
    run_id: str
    kind: str                       # attack | benign
    scenario: str                   # network | ad | linux
    variant: str                    # "v1" = the normal attack; anything else = a modified one, for tests only
    attacker_ips: list[str]
    target_hosts: list[str]
    start_utc: str = ""
    end_utc: str = ""
    status: str = "started"         # completed | failed | aborted
    stages: list[dict] = field(default_factory=list)
    note: str = ""                  # why it stopped; shown on the console, not in runs.jsonl
    stage_gap: int = 0              # quiet seconds before every stage after the first

    @contextmanager
    def stage(self, name: str, technique: str):
        """Time one attack stage. A stage that raises is still recorded, with its end time, then re-raised."""
        if self.stages and self.stage_gap:
            print(f"    waiting {self.stage_gap} s before {name}")
            time.sleep(self.stage_gap)
        record = {"name": name, "technique": technique, "start_utc": utc_now(), "end_utc": ""}
        self.stages.append(record)
        try:
            yield record
        finally:
            record["end_utc"] = utc_now()

    def record(self) -> dict:
        """The line for runs.jsonl, in the format of services/ml/ml/runs.py (G-03)."""
        attack = self.kind == "attack"
        return {"run_id": self.run_id, "kind": self.kind, "scenario": self.scenario,
                "variant": self.variant != "v1",
                "attacker_ips": self.attacker_ips if attack else [],
                "target_hosts": self.target_hosts if attack else [],
                "start_utc": self.start_utc, "end_utc": self.end_utc,
                "status": "completed" if self.status == "completed" else "aborted", "stages": self.stages}


def append_run(runs_file: Path, run: Run) -> None:
    runs_file.parent.mkdir(parents=True, exist_ok=True)
    with runs_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps(run.record(), separators=(",", ":")) + "\n")


def marker_line(event: str, run_id: str, when: str) -> str:
    """The text H-06 parses: 'triad_run start EXR-20261219-NET01 2026-12-19T10:00:00.000Z'."""
    if event not in ("start", "end"):
        raise ValueError(event)
    return f"triad_run {event} {run_id} {when}"


def syslog_packet(line: str, hostname: str = "attack-runner") -> bytes:
    """RFC 5424 frame (facility local0, severity notice) around the marker text."""
    return f"<133>1 {utc_now()} {hostname} triad-runner - - - {line}".encode()


class MarkerSender:
    """Sends run markers over UDP. UDP never blocks a run: a missing collector only prints a warning."""

    def __init__(self, ip: str, port: int, source_ip: str = "", enabled: bool = True):
        self.addr, self.source_ip, self.enabled = (ip, port), source_ip, enabled

    def send(self, event: str, run_id: str, when: str) -> None:
        line = marker_line(event, run_id, when)
        print(f"  marker: {line}")
        if not self.enabled:
            return
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                if self.source_ip:
                    s.bind((self.source_ip, 0))
                s.sendto(syslog_packet(line), self.addr)
        except OSError as err:
            print(f"  WARNING marker not sent: {err}")


def sleep_until_quiet(seconds: int) -> None:
    print(f"  gap {seconds} s")
    time.sleep(seconds)
