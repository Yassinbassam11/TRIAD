"""Build one normalized_event (contracts/schemas/normalized_event.schema.json) and the small helpers every parser uses.

Rules:
- `event_id` is a hash of source, host and the raw line, so the same line always gets the same ID (H-08 uses it to
  drop duplicates) and explanations can cite it.
- Times are written as UTC with milliseconds and Z (CONVENTIONS.md, DEP-01). A time without a zone is UTC: every
  lab host runs in UTC (LAB_SETUP.md, P7).
- `labels` only ever holds the exercise run ID and attack stage, found in the raw line. ML never reads it (DEP-02).
"""

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone

RUN_ID = re.compile(r"\bEXR-[0-9]{8}-[A-Z0-9]{3,8}\b")
ATTACK_STAGE = re.compile(r"(?i)x-attack-stage[\"'=:\s]+(recon|exploit|verify|cleanup|chain-[0-9]+)\b")
STAGES = re.compile(r"(?i)recon|exploit|verify|cleanup|chain-[0-9]+")
EMPTY = {"", "-", "N/A", "null"}
# Extra fields the schema allows (additionalProperties: true) and the rules need. Proposed for the schema in Y-02.
# url, http_method, user_agent: web proxy requests (ECS url.original, http.request.method, user_agent.original).
EXTRA_FIELDS = {"dns_query", "rule_name", "stale_context", "url", "http_method", "user_agent"}


class Ignored:
    """A parser returns IGNORED for a line it recognised but that is not an event on purpose (for example a ModSecurity
    transaction below CRS's anomaly threshold). Unlike None (unknown format), it does not go to the dead letter."""

    def __repr__(self) -> str:
        return "IGNORED"


IGNORED = Ignored()


def utc_text(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_time(text: str) -> datetime:
    """ISO 8601 with or without zone, 'Z', or a space instead of 'T' (Sysmon UtcTime)."""
    return datetime.fromisoformat(text.strip().replace("Z", "+00:00"))


def clean(value) -> str | None:
    """Vendor placeholders ('-', '', '%%1833'-style codes stay) become None."""
    if value is None:
        return None
    text = str(value).strip()
    return None if text in EMPTY else text


def ip_or_none(value) -> str | None:
    """'::ffff:10.10.30.50' -> '10.10.30.50'; anything that is not an IP -> None."""
    text = clean(value)
    if text is None:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def port_or_none(value) -> int | None:
    text = clean(value)
    if text is None or not text.isdigit():
        return None
    port = int(text)
    return port if 0 < port <= 65535 else None


def json_line(record: dict) -> str:
    """raw_log for structured sources (Windows event records): the record as one JSON line, keys sorted."""
    return json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def labels_from(raw_log: str) -> dict:
    labels = {}
    if match := RUN_ID.search(raw_log):
        labels["exercise_run_id"] = match.group(0)
    if match := ATTACK_STAGE.search(raw_log):
        labels["attack_stage"] = match.group(1).lower()
    return labels


def labels_from_headers(run_id, stage) -> dict:
    """Labels from the two header values a parser already read (web proxy). Each value must be exactly a valid run
    ID or stage; text elsewhere in the request (a URL like ?x-attack-stage=recon) is never used."""
    labels = {}
    run_id, stage = clean(run_id), clean(stage)
    if run_id and RUN_ID.fullmatch(run_id):
        labels["exercise_run_id"] = run_id
    if stage and STAGES.fullmatch(stage):
        labels["attack_stage"] = stage.lower()
    return labels


def make_event(*, source: str, host_id: str, timestamp: datetime, raw_log: str, labels: dict | None = None,
               **fields) -> dict:
    digest = hashlib.sha256(f"{source}|{host_id}|{raw_log}".encode()).hexdigest()[:20]
    event = {
        "event_id": f"EVT-{digest}",
        "timestamp_utc": utc_text(timestamp),
        "source": source,
        "host_id": host_id,
        "asset_id": None,             # filled by enrichment from GRC API-01
        "criticality_tier": None,
        "src_ip": None, "dst_ip": None, "src_port": None, "dst_port": None,
        "user": None, "process": None, "event_code": None, "action": None, "mitre_hint": None,
        "raw_log": raw_log,
    }
    unknown = set(fields) - set(event) - EXTRA_FIELDS
    if unknown:
        raise ValueError(f"not a normalized_event field: {sorted(unknown)}")
    event.update(fields)
    labels = labels_from(raw_log) if labels is None else labels   # a parser that read the headers passes them
    if labels:
        event["labels"] = labels
    return event
