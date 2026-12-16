"""Validate documents against the frozen JSON Schemas in contracts/schemas (D-025).

Same approach as tests/mocks/contract_check.py (G-02): every schema is registered once, so a $ref from one
schema to another (for example asset_profile_response -> asset_profile) works.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

BASE = "https://triad.local/contracts/"  # the $id prefix used by every schema

# "format": "date-time" is only checked by jsonschema when an extra package is installed, which GRC does not have.
# So GRC checks it itself: a real date and time with a zone, e.g. 2026-12-15T10:02:03.120Z.
DATE_TIME = re.compile(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})")
FORMATS = FormatChecker()


@FORMATS.checks("date-time")
def is_date_time(value: object) -> bool:
    if not isinstance(value, str):
        return True  # "type" rules decide that
    if not DATE_TIME.fullmatch(value):
        return False
    try:
        datetime.fromisoformat(value.upper().replace("Z", "+00:00"))
    except ValueError:  # e.g. 30 February
        return False
    return True


def find_contracts_dir() -> Path:
    """contracts/ is at the repo root here, and at /app/contracts inside the Docker image."""
    for folder in Path(__file__).resolve().parents:
        if (folder / "contracts" / "schemas").is_dir():
            return folder / "contracts"
    raise FileNotFoundError("contracts/schemas not found above " + str(Path(__file__).parent))


@lru_cache(maxsize=1)
def _load() -> tuple[Registry, dict[str, dict]]:
    schema_dir = find_contracts_dir() / "schemas"
    schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in schema_dir.glob("*.schema.json")}
    registry = Registry()
    for name, schema in schemas.items():
        registry = registry.with_resource(BASE + name, Resource.from_contents(schema))
    return registry, schemas


def validate(doc: object, schema_name: str) -> list[str]:
    """Return readable errors, e.g. 'profiles/0/hostname: ...'. An empty list means valid."""
    registry, schemas = _load()
    validator = Draft202012Validator(schemas[schema_name], registry=registry, format_checker=FORMATS)
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in validator.iter_errors(doc)]
