"""Check one Fluent Bit HTTP batch and turn it into rows for blue.raw_events (H-05).

Fluent Bit's http output (format json) sends a JSON array of records and puts the record tag in a header.
Tag convention: `<source>.<host>`, for example `windows_security.dc01` or `opnsense.syslog`. The first part must be a
`source` value of contracts/schemas/normalized_event.schema.json, so the normalizer (H-06) knows which parser to use.
Nothing is parsed here: each record is stored as it arrived.
"""

import json
import re
from dataclasses import dataclass

# Same list as the `source` enum in normalized_event.schema.json.
SOURCES = {"fortigate", "opnsense", "suricata", "cisco_asa", "windows_security", "sysmon", "linux_auth",
           "linux_syslog", "auditd", "web_proxy", "other"}
TAG_PATTERN = re.compile(r"^[a-z0-9_]+\.[a-z0-9_.-]{1,63}$")
MAX_RECORDS = 5000           # per request; Fluent Bit sends one chunk (a few hundred records) at a time
MAX_BODY_BYTES = 5_000_000


class IngestError(ValueError):
    """The batch is rejected as a whole; the API answers 422 with this message."""


@dataclass(frozen=True)
class RawRow:
    tag: str
    source: str
    record: dict


def check_tag(tag: str | None) -> tuple[str, str]:
    """'Windows_Security.DC01' -> ('windows_security.dc01', 'windows_security')."""
    if not tag:
        raise IngestError("missing X-Fluent-Tag header")
    tag = tag.strip().lower()
    if not TAG_PATTERN.match(tag):
        raise IngestError(f"tag '{tag[:80]}' is not <source>.<host>")
    source = tag.split(".", 1)[0]
    if source not in SOURCES:
        raise IngestError(f"unknown source '{source}' (allowed: {', '.join(sorted(SOURCES))})")
    return tag, source


def parse_batch(tag_header: str | None, body: bytes) -> list[RawRow]:
    tag, source = check_tag(tag_header)
    if len(body) > MAX_BODY_BYTES:
        raise IngestError(f"body larger than {MAX_BODY_BYTES} bytes")
    try:
        data = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise IngestError(f"body is not JSON: {error}") from error
    records = data if isinstance(data, list) else [data]
    if not records:
        raise IngestError("empty batch")
    if len(records) > MAX_RECORDS:
        raise IngestError(f"more than {MAX_RECORDS} records in one batch")
    if not all(isinstance(r, dict) and r for r in records):
        raise IngestError("every record must be a non-empty JSON object")
    return [RawRow(tag=tag, source=source, record=r) for r in records]
