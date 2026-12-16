"""Where GRC keeps accepted events and rejected ones (dead-letter).

MemoryStore is used by the tests and on a laptop without Postgres. PostgresStore (pg_store.py) has the same
methods, so the API code does not change.
"""
from __future__ import annotations

# Event types that create a new object, and the payload field that names it.
CREATE_EVENTS = {"finding.verified": "finding_id", "incident.opened": "incident_id"}


class StoreUnavailable(RuntimeError):
    """The database cannot be reached. The API answers 503, so the sender keeps the event and retries later."""


def created_object_id(envelope: dict) -> str | None:
    """'finding:<id>' or 'incident:<id>' for a create event, else None (updates may repeat an ID)."""
    field = CREATE_EVENTS.get(envelope["event_type"])
    if field is None:
        return None
    return f"{field.removesuffix('_id')}:{envelope['payload'][field]}"


class MemoryStore:
    def __init__(self) -> None:
        self.accepted: dict[str, dict] = {}  # event_id -> envelope
        self.created_ids: set[str] = set()  # finding_ids and incident_ids already created
        self.dead_letter: list[dict] = []

    def create_tables(self) -> None:
        """Nothing to create in memory; here so both stores have the same methods."""

    def ping(self) -> None:
        """Memory is always reachable."""

    def save_event(self, envelope: dict) -> bool:
        """Store an accepted event. Return False for a duplicate (idempotency, CONTRACTS.md rule 4):
        the same event_id, or a second 'create' event for an ID we already have.
        An '.updated' event for a known ID is allowed: that is how Red and Blue update an object."""
        object_id = created_object_id(envelope)
        if envelope["event_id"] in self.accepted or object_id in self.created_ids:
            return False
        self.accepted[envelope["event_id"]] = envelope
        if object_id:
            self.created_ids.add(object_id)
        return True

    def latest_incident(self, incident_id: str) -> dict | None:
        """The payload of the newest event for this incident (opened or updated), by the producer's event_time,
        so a late retry of an older update does not win. Ties: the one received last."""
        events = [e for e in self.accepted.values()
                  if e["event_type"].startswith("incident.") and e["payload"]["incident_id"] == incident_id]
        if not events:
            return None
        return max(enumerate(events), key=lambda pair: (pair[1]["event_time"], pair[0]))[1]["payload"]

    def events(self) -> list[dict]:
        """Every accepted event in the order it arrived (dicts keep insertion order). Used to replay live risk."""
        return list(self.accepted.values())

    def save_dead_letter(self, path: str, errors: list[str], body: object) -> None:
        """Keep every rejected request with its reasons, so nothing is lost silently."""
        self.dead_letter.append({"path": path, "errors": errors, "body": body})
