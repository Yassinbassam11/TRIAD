"""Reads the lab proxy's access log (Y-04 `triad_json` format) for one run."""

import json
import subprocess  # noqa: S404
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

ACCESS_LOG: Final = "/var/log/modsecurity/audit/access.json"
REPO_ROOT: Final = Path(__file__).resolve().parents[4]


@dataclass(frozen=True)
class ProxyEntry:
    time: str
    run_id: str
    port: int
    host: str
    method: str
    uri: str
    status: int


def parse_access_log(lines: Iterable[str]) -> list[ProxyEntry]:
    """Lines that are not complete log entries are skipped."""
    entries = []
    for line in lines:
        try:
            data = json.loads(line)
            entries.append(ProxyEntry(
                time=data["time"], run_id=data["run_id"], port=int(data["port"]), host=data["host"],
                method=data["method"], uri=data["uri"], status=int(data["status"]),
            ))
        except (ValueError, KeyError, TypeError):
            continue
    return entries


def entries_for_run(entries: Iterable[ProxyEntry], run_id: str) -> list[ProxyEntry]:
    return [entry for entry in entries if entry.run_id == run_id]


def read_access_log(compose_dir: str | Path = REPO_ROOT) -> list[ProxyEntry]:
    """compose_dir: the checkout whose docker-compose.yml started the lab."""
    command = ["docker", "compose", "exec", "-T", "proxy", "cat", ACCESS_LOG]
    output = subprocess.run(  # noqa: S603 - fixed argv, no shell
        command, cwd=compose_dir, capture_output=True, check=True, timeout=30,
    ).stdout
    return parse_access_log(output.decode("utf-8", errors="replace").splitlines())
