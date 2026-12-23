"""Breach-notification clock and draft notice (A-08, SRS M12-03). Deterministic: fixed rules, no LLM.

Input: one incident payload, its asset (the register entry) and data/horusmart/breach_rules.yaml.
Output:
  - one clock per regulation that applies to the asset (GDPR 72 h; the Egyptian PDPL has no number yet);
  - a draft notice for the regulator. It is only a draft: a human (the DPO) fills the gaps and sends it.

Three honest limits:
  - A clock does not say a breach happened. Whether the incident is a personal-data breach is the DPO's decision.
  - The clock starts at the incident's detected_at (see breach_rules.yaml); the law may count from a later moment.
  - The PDPL deadline is not known. That clock says so and never shows a time.
The time is passed in (`now`), so tests do not depend on the real clock.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from grc.contracts import find_contracts_dir

STATES = ("running", "due_soon", "overdue", "deadline_unknown", "not_applicable")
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
        if not holds_personal_data(asset, rules):
            clocks.append(Clock(regulation["id"], regulation.get("article"), regulation["recipient"], "not_applicable",
                                None, None, None, "The asset holds no personal data, so this notice does not apply."))
            continue
        if not started:
            raise ValueError(f"incident {incident.get('incident_id')} has no {rules['start_field']}: no clock")
        if regulation.get("hours") is None:
            clocks.append(Clock(regulation["id"], regulation.get("article"), regulation["recipient"],
                                "deadline_unknown", started, None, None,
                                regulation.get("note", "The deadline is not known.")))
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
                            _iso(_parse(started)), _iso(deadline), remaining, why))
    return clocks


GAP = "[to fill in]"


def build_notice(incident: dict, asset: dict, rules: dict) -> Notice | None:
    """Draft for the regulation with a known article (GDPR). Facts come from the incident and the register;
    everything else is left as a visible gap for the DPO. Clause numbers only: no regulation text is copied."""
    regulation = next((r for r in rules["regulations"] if r["id"] == "GDPR"), None)
    if regulation is None or "GDPR" not in asset.get("applicable_standards", []):
        return None
    if is_false_positive(incident) or not holds_personal_data(asset, rules):
        return None
    contained = incident.get("contained_at")
    action = incident.get("containment_action")
    measures = f"Containment: {action}" + (f" (verified {contained})." if contained else " (not verified yet).") \
        if action else GAP
    sections = [
        {"clause": f"{regulation['notice_contents']}(a)", "title": "Nature of the breach",
         "text": f"Incident {incident['incident_id']} on {asset['name']} ({asset['asset_id']}), detected "
                 f"{incident.get('detected_at', GAP)}, technique {incident.get('mitre_technique_id', GAP)}. "
                 f"Data categories on the asset: {', '.join(asset.get('data_categories', []))}. "
                 f"Number of people and records affected: {GAP}",
         "needs_human": True},
        {"clause": f"{regulation['notice_contents']}(b)", "title": "Contact point",
         "text": f"Data protection officer: {GAP}", "needs_human": True},
        {"clause": f"{regulation['notice_contents']}(c)", "title": "Likely consequences",
         "text": GAP, "needs_human": True},
        {"clause": f"{regulation['notice_contents']}(d)", "title": "Measures taken or proposed",
         "text": measures, "needs_human": measures == GAP},
    ]
    return Notice("GDPR", regulation["recipient"], "draft", sections)
