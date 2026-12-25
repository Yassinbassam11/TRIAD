"""Check documents against contracts/schemas (D-025) and write times the contract way."""

import json
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

BASE = "https://triad.local/contracts/"
DATE_TIME = re.compile(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})")
FORMATS = FormatChecker()


@FORMATS.checks("date-time")
def is_date_time(value: object) -> bool:
    if not isinstance(value, str):
        return True                       # the "type" rule decides that
    try:
        return bool(DATE_TIME.fullmatch(value)) and bool(datetime.fromisoformat(value.upper().replace("Z", "+00:00")))
    except ValueError:                    # 30 February
        return False


@lru_cache(maxsize=1)
def _load() -> tuple[Registry, dict[str, dict]]:
    """contracts/ is next to services/ in the repo and at /app/contracts in the image."""
    folder = next(p / "contracts" / "schemas" for p in Path(__file__).resolve().parents
                  if (p / "contracts" / "schemas").is_dir())
    schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in folder.glob("*.schema.json")}
    registry = Registry().with_resources([(BASE + name, Resource.from_contents(s)) for name, s in schemas.items()])
    return registry, schemas


def errors_in(document: object, schema: str) -> list[str]:
    """Readable errors; an empty list means valid."""
    registry, schemas = _load()
    validator = Draft202012Validator(schemas[schema], registry=registry, format_checker=FORMATS)
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in validator.iter_errors(document)]


def utc(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
