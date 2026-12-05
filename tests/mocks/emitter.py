"""Shared sender for mock_red and mock_blue (G-02).

Builds envelopes from contracts/examples and POSTs them to a receiver (the mock GRC, or a real
Blue/GRC service). Each scenario also says which HTTP status the receiver should answer with,
so the exit code tells you if the receiver behaved as the contract says.

Scenarios:
  normal     one valid event                                   expect 202 accepted
  duplicate  the same event twice (same event_id)              expect 202 accepted, then 202 duplicate
  malformed  an envelope whose payload breaks the schema        expect 422
  late       a valid event with event_time 15 minutes old       expect 202 accepted
  chain      (Red only) a multi-step attack chain finding       expect 202 accepted
"""
from __future__ import annotations

import argparse
import json
import os
import uuid

from contract_check import ENVELOPE, SCHEMA_VERSION, load_example, utc_now, validate

LATE_MINUTES = 15
DEFAULT_URL = os.environ.get("TRIAD_MOCK_TARGET_URL", "http://localhost:8013")


def make_envelope(payload: dict, event_type: str, source: str, minutes_ago: int = 0) -> dict:
    """Wrap a payload in the shared envelope. A new event_id every call (UUIDv4)."""
    return {
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "schema_version": SCHEMA_VERSION,
        "exercise_run_id": payload.get("exercise_run_id"),
        "source_system": source,
        "event_time": utc_now(minutes_ago),
        "provenance": payload.get("provenance", "deterministic"),
        "payload": payload,
    }


def build_events(scenario: str, examples: dict[str, tuple[str, str]], event_type: str, source: str) -> list[dict]:
    """Return a list of {"body": ..., "expect": (status, result)} for one scenario.

    examples maps scenario -> (kind, example name), e.g. "malformed" -> ("invalid", "finding_missing_cwe").
    """
    kind, name = examples[scenario]
    payload = load_example(kind, name)
    minutes_ago = LATE_MINUTES if scenario == "late" else 0
    envelope = make_envelope(payload, event_type, source, minutes_ago)

    if scenario == "malformed":
        return [{"body": envelope, "expect": (422, "rejected")}]
    if validate(envelope, ENVELOPE):  # strict producer: our valid scenarios must really be valid
        raise ValueError(f"example {name} does not make a valid envelope; check contracts/examples")
    if scenario == "duplicate":
        return [{"body": envelope, "expect": (202, "accepted")}, {"body": envelope, "expect": (202, "duplicate")}]
    return [{"body": envelope, "expect": (202, "accepted")}]


def send(events: list[dict], url: str, timeout: float = 10.0) -> bool:
    """POST every event and print the reply. Return True if every reply matched the expected one."""
    import httpx  # imported here so build_events() works without httpx (CI installs only jsonschema)

    all_ok = True
    with httpx.Client(timeout=timeout) as client:
        for i, event in enumerate(events, start=1):
            resp = client.post(url, json=event["body"])
            try:
                result = resp.json().get("status")
            except ValueError:
                result = None
            ok = (resp.status_code, result) == event["expect"]
            all_ok = all_ok and ok
            print(f"[{i}/{len(events)}] {'OK  ' if ok else 'FAIL'} {resp.status_code} {result} "
                  f"(expected {event['expect'][0]} {event['expect'][1]}) event_id={event['body']['event_id']}")
            if not ok:
                print(f"       reply: {resp.text[:500]}")
    return all_ok


def run_cli(prog: str, path: str, examples: dict[str, tuple[str, str]], event_type: str, source: str) -> int:
    """Command-line entry used by mock_red.py and mock_blue.py. Returns the process exit code."""
    parser = argparse.ArgumentParser(prog=prog, description=f"Send {source} test events to {path}.")
    parser.add_argument("--scenario", choices=list(examples), default="normal")
    parser.add_argument("--url", default=DEFAULT_URL, help=f"receiver base URL (default {DEFAULT_URL})")
    parser.add_argument("--dry-run", action="store_true", help="print the events, do not send")
    args = parser.parse_args()

    events = build_events(args.scenario, examples, event_type, source)
    if args.dry_run:
        print(json.dumps([e["body"] for e in events], indent=2))
        return 0
    import httpx

    target = args.url.rstrip("/") + path
    print(f"{prog}: scenario={args.scenario} -> POST {target}")
    try:
        return 0 if send(events, target) else 1
    except httpx.HTTPError as exc:
        print(f"{prog}: cannot reach {target}: {exc}")
        return 2
