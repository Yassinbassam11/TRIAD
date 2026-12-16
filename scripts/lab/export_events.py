"""Export normalized events (blue.events) for a time range as JSON lines, one event per line (for G-03, Ganna).

    python scripts/lab/export_events.py --since 2026-12-16T10:00Z --until 2026-12-16T12:00Z
    python scripts/lab/export_events.py --since 2026-12-16 --source sysmon --source opnsense -o dc01.jsonl

- Times are UTC. A date alone means midnight UTC. --until is exclusive; without it, "until now".
- Each line is the stored normalized_event (contracts/schemas/normalized_event.schema.json), ordered by
  timestamp_utc, then event_id, so two exports of the same range are identical.
- `labels` (run ID, attack stage) is kept because window labelling needs it. DEP-02: it is a label, never a feature.
- Reads Postgres with psql inside the compose `postgres` container, so no password is typed or printed.
- Events are stored once by the normalizer; fields added to a parser later (for example dns_query from Sysmon 22)
  are only in events normalized after that change.
"""

import argparse
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from preflight import read_env_file, setting  # noqa: E402  (scripts/ is not a package)

SOURCES = {"fortigate", "opnsense", "suricata", "cisco_asa", "windows_security", "sysmon", "linux_auth",
           "linux_syslog", "auditd", "web_proxy", "other"}   # the `source` enum of normalized_event.schema.json


def utc(text: str) -> datetime:
    """'2026-12-16', '2026-12-16T10:00Z' or '2026-12-16T12:00:00+02:00' -> aware UTC datetime. Bad text -> error."""
    moment = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def build_query(since: datetime, until: datetime, sources: list[str]) -> str:
    """Values are inlined only after they are checked: times are re-written from datetime, sources from the enum."""
    unknown = set(sources) - SOURCES
    if unknown:
        raise ValueError(f"unknown source(s): {', '.join(sorted(unknown))}")
    if until <= since:
        raise ValueError("--until must be after --since")
    where = f"timestamp_utc >= '{since.isoformat()}' AND timestamp_utc < '{until.isoformat()}'"
    if sources:
        where += " AND source IN (" + ", ".join(f"'{s}'" for s in sorted(set(sources))) + ")"
    return f"SELECT event::text FROM blue.events WHERE {where} ORDER BY timestamp_utc, event_id"  # noqa: S608


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--since", required=True, help="start, UTC (included)")
    parser.add_argument("--until", help="end, UTC (excluded); default now")
    parser.add_argument("--source", action="append", default=[], help="only this source (repeatable)")
    parser.add_argument("-o", "--out", type=Path, help="output file (default blue_events_<since>_<until>.jsonl)")
    args = parser.parse_args(argv)
    try:
        since = utc(args.since)
        until = utc(args.until) if args.until else datetime.now(timezone.utc)
        query = build_query(since, until, args.source)
    except ValueError as error:
        parser.error(str(error))
    out = args.out or Path(f"blue_events_{since:%Y%m%dT%H%M}_{until:%Y%m%dT%H%M}.jsonl")
    env = read_env_file(ROOT / ".env")
    command = ["docker", "compose", "exec", "-T", "postgres", "psql", "-U", setting(env, "POSTGRES_USER", "triad"),
               "-d", setting(env, "POSTGRES_DB", "triad"), "-At", "-v", "ON_ERROR_STOP=1", "-c", query]
    with out.open("w", encoding="utf-8", newline="\n") as file:
        done = subprocess.run(command, cwd=ROOT, stdout=file, stderr=subprocess.PIPE, text=True,  # noqa: S603
                              encoding="utf-8", check=False)
    if done.returncode != 0:
        print(f"psql failed: {done.stderr.strip()[:300]}", file=sys.stderr)
        return 1
    lines = sum(1 for line in out.open(encoding="utf-8") if line.strip())
    print(f"{lines} events, {since:%Y-%m-%d %H:%M} to {until:%Y-%m-%d %H:%M} UTC -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
