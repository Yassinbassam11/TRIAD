#!/usr/bin/env python3
"""Fresh Red finding and Blue incident for the live demo (A-11).

The contract examples are dated 2026-12-15, so on demo day the breach clocks read "overdue". This script copies
them with every time moved forward so the incident was detected a few minutes ago, new event IDs, and today's date in
the run, finding and incident IDs. Durations (MTTD, MTTC) stay as in the examples. Both events are checked against the
contract schemas before anything is written or sent.

    python scripts/demo_events.py --out demo_events                    write the two JSON files
    python scripts/demo_events.py --send http://127.0.0.1:8003         send them (RED_API_KEY and BLUE_API_KEY from the env)

Only the lab: --send refuses any host that is not localhost, 127.0.0.1, ::1 or the compose name grc-api.
Synthetic data only; nothing here reads or writes a real system.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate_contracts import errors_for, load_registry  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "contracts" / "examples" / "valid"
ISO = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")
EXAMPLE_RUN = "EXR-20261215-"
LAST_EVENT_AGO = timedelta(minutes=5)       # the incident event is stamped this long before "now"
SCHEMA = json.loads((ROOT / "contracts" / "schemas" / "incident.schema.json").read_text(encoding="utf-8"))
RESIDUAL = tuple(SCHEMA["properties"]["residual_status"]["enum"])      # whatever the contract allows
LAB_HOSTS = {"localhost", "127.0.0.1", "::1", "grc-api"}


def parse(stamp: str) -> datetime:
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


def fmt(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def make_events(now: datetime, residual_status: str = "contained") -> tuple[dict, dict]:
    """(finding envelope, incident envelope). `now` is passed in, so tests do not depend on the real clock."""
    if residual_status not in RESIDUAL:
        raise ValueError(f"residual_status must be one of {', '.join(RESIDUAL)}")
    texts = [(EXAMPLES / name).read_text(encoding="utf-8") for name in ("envelope_finding.json",
                                                                       "envelope_incident.json")]
    last = max(parse(stamp) for text in texts for stamp in ISO.findall(text))
    delta = (now - LAST_EVENT_AGO) - last
    run = EXAMPLE_RUN.replace("20261215", (parse(ISO.findall(texts[0])[0]) + delta).strftime("%Y%m%d"))
    events = []
    for text in texts:
        text = ISO.sub(lambda m: fmt(parse(m.group()) + delta), text).replace(EXAMPLE_RUN, run)
        events.append(json.loads(text))
    for event in events:
        event["event_id"] = str(uuid.uuid4())
    events[1]["payload"]["residual_status"] = residual_status
    registry, schemas = load_registry()
    for event in events:
        problems = errors_for(event, "envelope.schema.json", registry, schemas)
        if problems:
            raise ValueError(f"generated {event['event_type']} breaks the contract: {problems[0]}")
    return events[0], events[1]


def post(base: str, path: str, key: str, event: dict) -> dict:
    headers = {"Content-Type": "application/json", "X-TRIAD-Key": key}
    request = urllib.request.Request(  # noqa: S310 - the host was checked in check_host
        base.rstrip("/") + path, data=json.dumps(event).encode(), method="POST", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        raise SystemExit(f"{path}: GRC answered {error.code}: {error.read().decode()[:200]}") from error


def check_host(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.hostname not in LAB_HOSTS:
        raise SystemExit(f"refusing {url}: demo events go only to {', '.join(sorted(LAB_HOSTS))}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", type=Path, help="folder for finding.json and incident.json")
    parser.add_argument("--send", metavar="GRC_URL", help="send both events to this GRC (lab hosts only)")
    parser.add_argument("--status", default="contained", choices=RESIDUAL, help="residual_status of the incident")
    args = parser.parse_args(argv)
    if not args.out and not args.send:
        parser.error("give --out, --send or both")
    if args.send:
        check_host(args.send)
        keys = {name: os.environ.get(name, "") for name in ("RED_API_KEY", "BLUE_API_KEY")}
        if not all(keys.values()):
            raise SystemExit("set RED_API_KEY and BLUE_API_KEY to send")
    finding, incident = make_events(datetime.now(UTC), args.status)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "finding.json").write_text(json.dumps(finding, indent=2) + "\n", encoding="utf-8")
        (args.out / "incident.json").write_text(json.dumps(incident, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.out / 'finding.json'} and {args.out / 'incident.json'}")
    if args.send:
        print("finding:", post(args.send, "/api/v1/findings", keys["RED_API_KEY"], finding))
        print("incident:", post(args.send, "/api/v1/incidents", keys["BLUE_API_KEY"], incident))
    payload = incident["payload"]
    print(f"run {payload['exercise_run_id']}, incident {payload['incident_id']}, detected {payload['detected_at']}, "
          f"residual_status {payload['residual_status']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
