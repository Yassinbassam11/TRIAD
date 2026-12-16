"""Check events that Red and Blue POST to GRC (A-02). Rules: docs/integration/CONTRACTS.md sections 1-3.

- The body may be a TRIAD envelope or a bare handout payload (tolerant reader, rule 2).
  A bare payload is wrapped here with source_system 'external' and provenance 'deterministic'.
- The envelope and its payload must match the frozen schemas.
- Findings: exploit_status must be 'verified'; anything else is rejected (SRS M01-04).
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime

from grc.contracts import validate

SCHEMA_VERSION = "1.0.0"
FINDING_TYPES = ["finding.verified", "finding.updated"]
INCIDENT_TYPES = ["incident.opened", "incident.updated"]


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def wrap_bare(payload: dict, event_type: str) -> dict:
    """CONTRACTS.md rule 2: give a bare payload an envelope, so everything is stored the same way."""
    return {
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "schema_version": SCHEMA_VERSION,
        "exercise_run_id": payload.get("exercise_run_id"),
        "source_system": "external",
        "event_time": utc_now(),
        "provenance": "deterministic",
        "payload": payload,
    }


def check_event(body: object, event_types: list[str], payload_schema: str) -> tuple[dict | None, list[str]]:
    """Return (envelope, errors). An empty error list means the event can be stored."""
    if isinstance(body, dict) and "payload" in body:
        errors = validate(body, "envelope.schema.json")
        if body.get("event_type") not in event_types:
            errors.append(f"event_type: must be one of {event_types} on this endpoint")
        if not errors:
            errors = [f"payload/{e}" for e in validate(body["payload"], payload_schema)]
        outer, inner = body.get("exercise_run_id"), body.get("payload", {}).get("exercise_run_id")
        if not errors and outer is not None and outer != inner:
            # One event belongs to one exercise run: a mismatch would file it under the wrong run in the trace.
            errors = [f"exercise_run_id: envelope has '{outer}' but payload has '{inner}'; they must be equal"]
        envelope = body
    else:
        errors = validate(body, payload_schema)
        envelope = wrap_bare(body, event_types[0]) if not errors else None  # first type = the 'new' event
    return envelope, errors


def check_incident(body: object) -> tuple[dict | None, list[str]]:
    """Incidents from Blue (API-04, SRS M01-05): the schema already enforces UTC times, a real explanation
    (not only a confidence score) and approval rules, so no extra GRC rule is needed here."""
    return check_event(body, INCIDENT_TYPES, "incident.schema.json")


def check_finding(body: object) -> tuple[dict | None, list[str]]:
    envelope, errors = check_event(body, FINDING_TYPES, "finding.schema.json")
    if not errors and envelope["payload"]["exploit_status"] != "verified":
        errors = [f"payload/exploit_status: GRC accepts only 'verified' findings, got "
                  f"'{envelope['payload']['exploit_status']}' (SRS M01-04)"]
    return envelope, errors
