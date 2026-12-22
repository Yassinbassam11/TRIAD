"""Run the rules over exported events and compare with the run manifest: the acceptance check of O-03.

    python -m blue.detect.replay events.jsonl [more.jsonl] --runs data/datasets/runs.jsonl

Input lines are normalized events (scripts/lab/export_events.py) or Windows records (lab/windows/07_export_events.ps1).
For an attack run it says which stages were detected; for a benign run it counts the alerts. Nothing is written.
"""

import argparse
import json
from datetime import datetime, timedelta
from pathlib import Path

from blue.detect.engine import Detection, Engine, load_rules, when
from blue.normalize.windows import parse_windows

MARGIN = timedelta(seconds=5)


def read_events(paths: list[Path]) -> list[dict]:
    events = {}
    for path in paths:
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            if line.strip():
                record = json.loads(line)
                event = parse_windows(record, "unknown") if "channel" in record else record
                if event:
                    events[event["event_id"]] = event
    return sorted(events.values(), key=lambda e: (when(e), e["event_id"]))


def detect(events: list[dict]) -> list[Detection]:
    engine = Engine(load_rules())
    return [d for event in events for d in engine.process(event)]


def check_runs(detections: list[Detection], runs: list[dict]) -> list[dict]:
    """One result per completed run. Techniques are compared by their exact ID."""
    results = []
    for run in runs:
        if run["status"] != "completed":
            continue
        start, end = (datetime.fromisoformat(run[k].replace("Z", "+00:00")) for k in ("start_utc", "end_utc"))
        alerts = [d for d in detections if start - MARGIN <= d.first_event_at <= end + MARGIN]
        found = {d.mitre_technique_id for d in alerts}
        wanted = [s["technique"] for s in run["stages"]]
        results.append({"run_id": run["run_id"], "kind": run["kind"], "alerts": len(alerts),
                        "detected": [t for t in wanted if t in found], "missed": [t for t in wanted if t not in found]})
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("events", nargs="+", type=Path)
    parser.add_argument("--runs", type=Path)
    args = parser.parse_args(argv)
    events = read_events(args.events)
    detections = detect(events)
    if not events:
        print("no events")
        return 1
    print(f"{len(events)} events, {events[0]['timestamp_utc']} to {events[-1]['timestamp_utc']}: "
          f"{len(detections)} detections")
    for d in detections:
        print(f"{d.first_event_at:%Y-%m-%d %H:%M:%S}  {d.rule_id:14} {d.severity:8} {d.explanation['summary']}")
    if args.runs:
        print()
        for r in check_runs(detections, [json.loads(x) for x in args.runs.read_text("utf-8").splitlines() if x]):
            print(f"{r['run_id']:24} {r['kind']:7} alerts={r['alerts']} detected={r['detected']} missed={r['missed']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
