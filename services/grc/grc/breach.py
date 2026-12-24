"""Breach-notification clock and draft notices (A-08, SRS M12-03). Deterministic: fixed rules, no LLM.

Input: one incident payload, its asset (the register entry) and data/horusmart/breach_rules.yaml.
Output:
  - one clock per regulation that applies to the asset (GDPR Art. 33 and the Egyptian PDPL Art. 7: 72 h each);
  - one draft notice per such regulation, for its regulator. A notice is only a draft: a human (the DPO) fills the
    gaps and sends it.

Four honest limits:
  - A clock does not say a breach happened. Whether the incident is a personal-data breach is the DPO's decision.
  - The clock starts at the incident's detected_at (see breach_rules.yaml); the law may count from a later moment.
  - The PDPL rules come from an unofficial translation and its Executive Regulations were not read (see
    breach_rules.yaml). The PDPL's three-working-day notice to the data subject is shown as text (`follow_up`), not
    counted down: it starts at the report to the Center, which GRC does not record.
  - If a regulation has no `hours` in the rules file, its clock says so and never shows a time.
The time is passed in (`now`), so tests do not depend on the real clock.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from grc.contracts import find_contracts_dir

STATES = ("running", "due_soon", "overdue", "deadline_unknown", "not_applicable")
NOTICE_KINDS = ("nature", "contact", "effects", "measures", "documentation", "requested")
FALSE_POSITIVE = "false_positive"


def default_rules_path() -> Path:
    return find_contracts_dir().parent / "data" / "horusmart" / "breach_rules.yaml"


def load_rules(path: Path | None = None) -> dict:
    """Read the rules and refuse to start on a bad file (a wrong deadline must not pass silently)."""
    rules = yaml.safe_load((path or default_rules_path()).read_text(encoding="utf-8"))
    for key in ("start_field", "due_soon_hours", "personal_data_categories", "regulations"):
        if key not in rules:
            raise ValueError(f"breach_rules.yaml: missing '{key}'")
    for regulation in rules["regulations"]:
        for section in regulation.get("notice", []):
            if section.get("kind") not in NOTICE_KINDS or not section.get("clause") or not section.get("title"):
                raise ValueError(f"breach_rules.yaml: {regulation.get('id')}: bad notice section {section}")
        if regulation.get("notice") and not regulation.get("notice_contents"):
            raise ValueError(f"breach_rules.yaml: {regulation.get('id')}: a notice needs notice_contents")
        hours = regulation.get("hours")
        if hours is not None and (not isinstance(hours, int) or isinstance(hours, bool) or hours <= 0):
            raise ValueError(
                f"breach_rules.yaml: {regulation.get('id')}: hours must be a whole number above 0 or empty")
    return rules


@dataclass(frozen=True)
class Clock:
    regulation: str
    article: str | None
    recipient: str
    state: str                    # one of STATES
    starts_at: str | None
    deadline: str | None
    remaining_sec: int | None     # negative when overdue
    reason: str
    follow_up: str | None = None  # a duty that comes after the report, shown as text (not counted down)


@dataclass
class Notice:
    regulation: str
    recipient: str
    status: str                   # always "draft": a human approves and sends it
    sections: list[dict] = field(default_factory=list)   # {clause, title, text, needs_human}


def _parse(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp).astimezone(UTC)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def holds_personal_data(asset: dict, rules: dict) -> bool:
    return bool(set(asset.get("data_categories", [])) & set(rules["personal_data_categories"]))


def is_false_positive(incident: dict) -> bool:
    return FALSE_POSITIVE in (incident.get("status"), incident.get("residual_status"))


def build_clocks(incident: dict, asset: dict, rules: dict, now: str) -> list[Clock]:
    """One clock per regulation listed in the asset's applicable_standards that the rules file knows."""
    if is_false_positive(incident):
        return []  # no real attack, nothing to report
    applies = set(asset.get("applicable_standards", []))
    started = incident.get(rules["start_field"])
    clocks = []
    for regulation in rules["regulations"]:
        if regulation["id"] not in applies:
            continue
        follow_up = " ".join(regulation["follow_up"].split()) if regulation.get("follow_up") else None
        if not holds_personal_data(asset, rules):
            clocks.append(Clock(regulation["id"], regulation.get("article"), regulation["recipient"], "not_applicable",
                                None, None, None, "The asset holds no personal data, so this notice does not apply."))
            continue
        if not started:
            raise ValueError(f"incident {incident.get('incident_id')} has no {rules['start_field']}: no clock")
        if regulation.get("hours") is None:
            clocks.append(Clock(regulation["id"], regulation.get("article"), regulation["recipient"],
                                "deadline_unknown", started, None, None,
                                regulation.get("note", "The deadline is not known."), follow_up))
            continue
        deadline = _parse(started) + timedelta(hours=regulation["hours"])
        remaining = int((deadline - _parse(now)).total_seconds())
        if remaining < 0:
            state, why = "overdue", f"Deadline passed {-remaining // 60} min ago."
        elif remaining <= rules["due_soon_hours"] * 3600:
            state, why = "due_soon", f"Less than {rules['due_soon_hours']} h left."
        else:
            state, why = "running", f"{regulation['hours']} h from detection."
        clocks.append(Clock(regulation["id"], regulation.get("article"), regulation["recipient"], state,
                            _iso(_parse(started)), _iso(deadline), remaining, why, follow_up))
    return clocks


GAP = "[to fill in]"


def section_text(kind: str, incident: dict, asset: dict) -> tuple[str, bool]:
    """(text, needs_human). Facts GRC knows are filled in; every other fact is a visible gap."""
    action, contained = incident.get("containment_action"), incident.get("contained_at")
    if kind == "nature":
        return (f"Incident {incident['incident_id']} on {asset['name']} ({asset['asset_id']}), detected "
                f"{incident.get('detected_at', GAP)}, technique {incident.get('mitre_technique_id', GAP)}. "
                f"Data categories on the asset: {', '.join(asset.get('data_categories', []))}. "
                f"Causes, and the number of people and records affected: {GAP}"), True
    if kind == "contact":
        return f"Data protection officer: {GAP}", True
    if kind == "effects":
        return GAP, True
    if kind == "measures":
        if not action:
            return GAP, True
        return f"Containment: {action}" + (f" (verified {contained})." if contained else " (not verified yet)."), False
    if kind == "documentation":
        return (f"Incident record {incident['incident_id']}: detected {incident.get('detected_at', GAP)}, contained "
                f"{contained or 'not yet'}. The after-action review is a draft on the CISO page. "
                f"Corrective measures and their records: {GAP}"), True
    return f"Only if the regulator asks: {GAP}", True  # kind "requested"


def build_notices(incident: dict, asset: dict, rules: dict) -> list[Notice]:
    """One draft per regulation that applies to the asset and has a notice layout in the rules file. Clause numbers
    and short titles only: no regulation text is copied."""
    if is_false_positive(incident) or not holds_personal_data(asset, rules):
        return []
    notices = []
    for regulation in rules["regulations"]:
        if regulation["id"] not in asset.get("applicable_standards", []) or not regulation.get("notice"):
            continue
        sections = []
        for item in regulation["notice"]:
            text, needs_human = section_text(item["kind"], incident, asset)
            sections.append({"clause": f"{regulation['notice_contents']}{item['clause']}", "title": item["title"],
                             "text": text, "needs_human": needs_human})
        notices.append(Notice(regulation["id"], regulation["recipient"], "draft", sections))
    return notices
