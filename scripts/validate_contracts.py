#!/usr/bin/env python3
"""Validate TRIAD contract schemas and examples.

- Every schema must be a valid JSON Schema 2020-12 document.
- Every file in contracts/examples/valid/ must PASS.
- Every file in contracts/examples/invalid/ must FAIL.
- Envelope payloads are validated against the schema for their event_type.

Run:  python scripts/validate_contracts.py
Exit code 0 = all good, 1 = at least one problem.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "contracts" / "schemas"
EX_DIR = ROOT / "contracts" / "examples"
BASE = "https://triad.local/contracts/"

# Which payload schema applies to which envelope event_type
EVENT_PAYLOAD = {
    "asset_profile.published": "asset_profile_response.schema.json",
    "finding.verified": "finding.schema.json",
    "finding.updated": "finding.schema.json",
    "incident.opened": "incident.schema.json",
    "incident.updated": "incident.schema.json",
}
# Which schema applies to an example file, by filename prefix
PREFIX = {
    "asset_profiles": "asset_profile_response.schema.json",
    "finding": "finding.schema.json",
    "incident": "incident.schema.json",
    "envelope": "envelope.schema.json",
    "normalized_event": "normalized_event.schema.json",
    "trace": "trace.schema.json",
}


def load_registry() -> tuple[Registry, dict[str, dict]]:
    schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMA_DIR.glob("*.schema.json")}
    registry = Registry()
    for name, s in schemas.items():
        Draft202012Validator.check_schema(s)
        registry = registry.with_resource(BASE + name, Resource.from_contents(s))
    return registry, schemas


def errors_for(doc: dict, schema_name: str, registry: Registry, schemas: dict) -> list[str]:
    v = Draft202012Validator(schemas[schema_name], registry=registry, format_checker=FormatChecker())
    errs = [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in v.iter_errors(doc)]
    if schema_name == "envelope.schema.json" and not errs:
        payload_schema = EVENT_PAYLOAD.get(doc.get("event_type"))
        if payload_schema:
            errs += [f"payload: {m}" for m in errors_for(doc["payload"], payload_schema, registry, schemas)]
    return errs


def schema_for(path: Path) -> str | None:
    for prefix, schema in PREFIX.items():
        if path.name.startswith(prefix):
            return schema
    return None


def check_openapi() -> int:
    """contracts/openapi.json: every $ref to ./schemas/... must exist; required top-level parts present."""
    path = ROOT / "contracts" / "openapi.json"
    if not path.exists():
        print("FAIL openapi.json: missing")
        return 1
    doc = json.loads(path.read_text(encoding="utf-8"))
    problems = 0
    for key in ("openapi", "info", "paths", "components"):
        if key not in doc:
            print(f"FAIL openapi.json: no '{key}'")
            problems += 1
    for needed in ("/api/v1/assets/profile", "/api/v1/findings", "/api/v1/incidents"):
        if needed not in doc.get("paths", {}):
            print(f"FAIL openapi.json: path {needed} missing")
            problems += 1

    def walk(node):
        nonlocal problems
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str) and ref.startswith("./schemas/") and not (path.parent / ref[2:]).exists():
                print(f"FAIL openapi.json: $ref {ref} not found")
                problems += 1
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(doc)
    print(f"{'PASS' if not problems else 'FAIL'} openapi.json ({len(doc.get('paths', {}))} paths)")
    return problems


def main() -> int:
    try:
        registry, schemas = load_registry()
    except Exception as exc:  # invalid schema
        print(f"FAIL schema check: {exc}")
        return 1
    problems = 0
    for kind in ("valid", "invalid"):
        for path in sorted((EX_DIR / kind).glob("*.json")):
            schema = schema_for(path)
            if not schema:
                print(f"FAIL {kind}/{path.name}: no schema mapping for this filename prefix")
                problems += 1
                continue
            errs = errors_for(json.loads(path.read_text(encoding="utf-8")), schema, registry, schemas)
            ok = (not errs) if kind == "valid" else bool(errs)
            status = "PASS" if ok else "FAIL"
            detail = "" if kind == "valid" or not errs else f"  (rejected as expected: {errs[0][:90]})"
            if kind == "valid" and errs:
                detail = "\n      " + "\n      ".join(errs[:5])
            if kind == "invalid" and not errs:
                detail = "  (was ACCEPTED but should be rejected)"
            print(f"{status} {kind}/{path.name}{detail}")
            problems += 0 if ok else 1
    problems += check_openapi()
    print(f"\n{len(schemas)} schemas checked. Problems: {problems}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
