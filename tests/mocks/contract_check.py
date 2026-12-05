"""Shared helpers for the TRIAD mocks (G-02).

Loads the JSON Schemas and examples from contracts/ and validates documents.
mock_grc, mock_red and mock_blue all use this file, so validation lives in one place.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]  # repo root (also /app inside the Docker image)
SCHEMA_DIR = ROOT / "contracts" / "schemas"
EXAMPLE_DIR = ROOT / "contracts" / "examples"
BASE = "https://triad.local/contracts/"  # same base URI as scripts/validate_contracts.py

ENVELOPE = "envelope.schema.json"
FINDING = "finding.schema.json"
INCIDENT = "incident.schema.json"
SCHEMA_VERSION = "1.0.0"


@lru_cache(maxsize=1)
def _load() -> tuple[Registry, dict[str, dict]]:
    """Read every schema once and register it, so $ref between schemas works."""
    schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMA_DIR.glob("*.schema.json")}
    registry = Registry()
    for name, schema in schemas.items():
        registry = registry.with_resource(BASE + name, Resource.from_contents(schema))
    return registry, schemas


def validate(doc: object, schema_name: str) -> list[str]:
    """Return a list of readable errors. An empty list means the document is valid."""
    registry, schemas = _load()
    validator = Draft202012Validator(schemas[schema_name], registry=registry, format_checker=FormatChecker())
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in validator.iter_errors(doc)]


def load_example(kind: str, name: str) -> dict:
    """Load contracts/examples/<kind>/<name>.json, where kind is 'valid' or 'invalid'."""
    return json.loads((EXAMPLE_DIR / kind / f"{name}.json").read_text(encoding="utf-8"))


def utc_now(minutes_ago: int = 0) -> str:
    """UTC time in our format: ISO 8601 with milliseconds and Z (CONTRACTS.md rule 5)."""
    ts = datetime.now(UTC).timestamp() - minutes_ago * 60
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
