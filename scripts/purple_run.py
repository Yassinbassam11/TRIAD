#!/usr/bin/env python3
"""Purple scenario runner (G-12), P1: standalone mode. Run from the repo root:  make e2e  or

    python scripts/purple_run.py [--run-id EXR-20261217-ABC123] [--out docs/evidence/int/]

What is real: the GRC API code (A-02) and its live risk engine (A-06), in this process, with a fresh MemoryStore
and fake API keys made for this run only. No .env, no database, no network, no lab.
What is not: Red and Blue are stand-ins. Their events are the contract examples with this run's ID and new times.
So a step that depends on them is STAND-IN, never PASS, and G-12 is not accepted by this run.
With real Red and Blue on the running stack: python scripts/full_loop.py

Needs services/grc/requirements.txt and httpx. Exit code: 0 = no FAIL, 1 = a step FAILED, 2 = cannot run.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for folder in (REPO_ROOT / "libs", REPO_ROOT / "services" / "grc"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.contracts import validate  # noqa: E402
from grc.store import MemoryStore  # noqa: E402

EXAMPLES = REPO_ROOT / "contracts" / "examples" / "valid"
EXAMPLE_RUN_ID = "EXR-20261215-001"
RUN_ID = re.compile(r"EXR-[0-9]{8}-[A-Z0-9]{3,8}")  # contracts/schemas/envelope.schema.json
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")
KEY_NAMES = ("RED_API_KEY", "BLUE_API_KEY", "GRC_API_KEY")


def new_run_id() -> str:
    return f"EXR-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"


def fake_key(name: str) -> str:
    return secrets.token_hex(16)


def utc_text(moment: datetime) -> str:
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_time(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def stand_in_payloads(run_id: str, now: datetime) -> tuple[dict, dict]:
    """The example finding and incident for this run. Every time moves by the same amount, so their order and
    the MTTD/MTTC gaps stay as in the examples, with the first attack five minutes ago."""
    texts = [(EXAMPLES / f"{name}.json").read_text(encoding="utf-8") for name in ("finding_single", "incident")]
    shift = now - timedelta(minutes=5) - parse_time(json.loads(texts[1])["first_attack_event_at"])
    finding, incident = (
        json.loads(TIMESTAMP.sub(lambda m: utc_text(parse_time(m[0]) + shift), text.replace(EXAMPLE_RUN_ID, run_id)))
        for text in texts
    )
    incident["residual_status"] = "contained"  # the example says 'monitoring', which changes no risk
    return finding, incident


def envelope(payload: dict, event_type: str, event_time: str) -> dict:
    return {"event_id": str(uuid.uuid4()), "event_type": event_type, "schema_version": "1.0.0",
            "exercise_run_id": payload["exercise_run_id"], "source_system": "mock", "event_time": event_time,
            "provenance": payload.get("provenance", "deterministic"), "payload": payload}


def step(name: str, ok: bool, detail: str, passed: str = "PASS") -> dict:
    """`passed` is what a successful step may claim: PASS, or STAND-IN when a stand-in produced the data."""
    return {"step": name, "status": passed if ok else "FAIL", "detail": detail}


def post(client: TestClient, name: str, path: str, key: str, event: dict) -> dict:
    response = client.post(path, json=event, headers={"X-TRIAD-Key": key})
    body = response.json()
    ok = response.status_code == 202 and body.get("status") == "accepted"
    detail = f"stand-in event -> real GRC: {response.status_code} {body.get('status')}"
    if not ok:
        detail += f" {body.get('detail')}"
    return step(name, ok, detail, passed="STAND-IN")


def risk_step(client: TestClient, key: str, finding_id: str, incident_id: str) -> tuple[dict, list[dict]]:
    """Inherent risk must go up because of this finding and residual risk down because of this incident."""
    headers = {"X-TRIAD-Key": key, "X-TRIAD-User": "purple-runner", "X-TRIAD-Role": "admin"}
    response = client.get("/internal/v1/risks/history", headers=headers)
    if response.status_code != 200:
        return step("risk update", False, f"risk history answered {response.status_code}"), []
    changes = [c for c in response.json() if c["source_id"] in (finding_id, incident_id)]
    up = [c for c in changes if c["source_id"] == finding_id and c["field"] == "inherent" and c["after"] > c["before"]]
    down = [c for c in changes
            if c["source_id"] == incident_id and c["field"] == "residual" and c["after"] < c["before"]]
    seen = "; ".join(f"{c['risk_id']} {c['field']} {c['before']}->{c['after']}" for c in up + down) or "no change"
    ok = bool(up and down)
    detail = f"real risk engine, stand-in inputs: {seen}"
    if not ok:
        detail += f" (inherent up: {bool(up)}, residual down: {bool(down)})"
    return step("risk update", ok, detail), changes


def run_scenario(run_id: str) -> dict:
    """One full run against a fresh in-process GRC. The environment's API keys are restored afterwards."""
    before = {name: os.environ.get(name) for name in KEY_NAMES}
    keys = {name: fake_key(name) for name in KEY_NAMES}
    os.environ.update(keys)
    try:
        finding, incident = stand_in_payloads(run_id, datetime.now(UTC))
        asset, store = finding["target_asset"], MemoryStore()
        with TestClient(create_app(store=store)) as client:  # 'with' runs the startup
            started = time.perf_counter()
            response = client.get("/api/v1/assets/profile", params={"asset_id": asset})
            ms = (time.perf_counter() - started) * 1000
            body = response.json()
            errors = validate(body, "asset_profile_response.schema.json") if response.status_code == 200 else []
            found = [p["asset_id"] for p in body.get("profiles", [])]
            steps = [step("asset profile", response.status_code == 200 and not errors and found == [asset],
                          f"real GRC: {response.status_code}, {len(errors)} schema errors, {found}, {ms:.0f} ms")]
            steps.append(post(client, "finding", "/api/v1/findings", keys["RED_API_KEY"],
                              envelope(finding, "finding.verified", finding["verified_at"])))
            steps.append({"step": "alert", "status": "MISSING",
                          "detail": "no alert schema, Blue detection or GRC record exists yet"})
            steps.append(post(client, "incident contained", "/api/v1/incidents", keys["BLUE_API_KEY"],
                              envelope(incident, "incident.opened", incident["contained_at"])))
            saved = store.latest_incident(incident["incident_id"]) or {}
            action = saved.get("containment_action", "none")
            steps.append(step("containment", action != "none" and saved.get("residual_status") == "contained",
                              f"field in the stored incident: {action}; no action was run on any device",
                              passed="STAND-IN"))
            risk, changes = risk_step(client, keys["GRC_API_KEY"], finding["finding_id"], incident["incident_id"])
            steps.append(risk)
    finally:
        for name, value in before.items():
            os.environ.pop(name, None)
            if value is not None:
                os.environ[name] = value
    count = {status: sum(s["status"] == status for s in steps) for status in ("PASS", "FAIL", "STAND-IN", "MISSING")}
    if count["STAND-IN"] or count["MISSING"]:
        verdict = f"G-12 acceptance stays OPEN: {count['STAND-IN']} STAND-IN, {count['MISSING']} MISSING"
    else:
        verdict = "no STAND-IN or MISSING step"
    return {"run_id": run_id, "mode": "standalone", "created_at": utc_text(datetime.now(UTC)),
            "finding_id": finding["finding_id"], "incident_id": incident["incident_id"], "steps": steps,
            "risk_changes": changes, "counts": count, "result": f"{count['FAIL']} FAIL. {verdict}."}


def to_markdown(report: dict) -> str:
    lines = [f"# Purple run {report['run_id']} ({report['mode']})", "",
             f"- Created: {report['created_at']}",
             f"- Finding: {report['finding_id']}; incident: {report['incident_id']}",
             "- Real GRC code with a fresh in-memory store. Red and Blue are stand-ins (contract examples).",
             "", "| Step | Status | Detail |", "|---|---|---|"]
    lines += ["| " + " | ".join(str(s[k]).replace("|", "/") for k in ("step", "status", "detail")) + " |"
              for s in report["steps"]]
    return "\n".join([*lines, "", f"**Result:** {report['result']}", ""])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="purple_run", description="Purple scenario runner (G-12).")
    parser.add_argument("--mode", default=os.environ.get("TRIAD_MODE") or "standalone",
                        help="standalone (default, or TRIAD_MODE); integrated: use scripts/full_loop.py")
    parser.add_argument("--run-id", help="default: a new EXR-<date>-<6 hex>")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "docs" / "evidence" / "int",
                        help="folder for the JSON and Markdown evidence")
    args = parser.parse_args(argv)
    if args.mode != "standalone":
        print(f"purple_run: mode '{args.mode}' is not part of this script. With real Red and Blue: "
              "python scripts/full_loop.py", file=sys.stderr)
        return 2
    run_id = args.run_id or new_run_id()
    if not RUN_ID.fullmatch(run_id):
        parser.error(f"--run-id must look like EXR-20261217-ABC123, got {run_id!r}")

    report = run_scenario(run_id)
    print(f"purple_run: run_id={run_id} mode=standalone")
    for s in report["steps"]:
        print(f"  {s['status']:<8} {s['step']}: {s['detail']}")
    args.out.mkdir(parents=True, exist_ok=True)
    for suffix, text in (("json", json.dumps(report, indent=2) + "\n"), ("md", to_markdown(report))):
        path = args.out / f"purple_{run_id}.{suffix}"
        path.write_text(text, encoding="utf-8")
        print(f"evidence: {path}")
    print(report["result"])
    return 1 if report["counts"]["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
