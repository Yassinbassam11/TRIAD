"""CSIRT escalation matrix (A-08, SRS M12-03). Deterministic: fixed rules from data/horusmart/csirt.yaml.

Given an incident and its asset, say who must be told and within how many minutes of detection. The numbers are
GRC estimates the CISO can change in the file (same status as response_targets.yaml). Output is advice for people:
nothing here sends a message.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from grc.breach import holds_personal_data, is_false_positive
from grc.contracts import find_contracts_dir

ORDER = ("info", "low", "medium", "high", "critical")  # least to most serious (CONVENTIONS section 4)


def default_matrix_path() -> Path:
    return find_contracts_dir().parent / "data" / "horusmart" / "csirt.yaml"


def load_matrix(path: Path | None = None) -> dict:
    """Read the matrix. Every severity must have a row and every role named must be defined."""
    matrix = yaml.safe_load((path or default_matrix_path()).read_text(encoding="utf-8"))
    known = {r["id"] for r in matrix["roles"]}
    for level in ORDER:
        if level not in matrix["escalation"]:
            raise ValueError(f"csirt.yaml: no escalation row for severity '{level}'")
    for level, row in matrix["escalation"].items():
        for role, minutes in row.items():
            if role not in known:
                raise ValueError(f"csirt.yaml: {level}: unknown role '{role}'")
            if not isinstance(minutes, int) or isinstance(minutes, bool) or minutes <= 0:
                raise ValueError(f"csirt.yaml: {level}/{role}: minutes must be a whole number above 0")
    rules = matrix["rules"]
    if rules["tier1_minimum_severity"] not in ORDER or rules["personal_data_adds"] not in known:
        raise ValueError("csirt.yaml: rules name an unknown severity or role")
    return matrix


@dataclass(frozen=True)
class Step:
    role_id: str
    role: str
    duty: str
    within_min: int
    reason: str


@dataclass(frozen=True)
class Escalation:
    severity_used: str
    steps: list[Step]
    notes: list[str]


def escalate(incident: dict, asset: dict, matrix: dict, breach_rules: dict) -> Escalation:
    """Steps sorted by deadline. A false positive needs only the duty officer to close it."""
    roles = {r["id"]: r for r in matrix["roles"]}
    notes: list[str] = []

    def step(role_id: str, minutes: int, why: str) -> Step:
        return Step(role_id, roles[role_id]["name"], roles[role_id]["duty"], minutes, why)

    if is_false_positive(incident):
        return Escalation("info", [step("DUTY_OFFICER", matrix["escalation"]["info"]["DUTY_OFFICER"],
                                        "false positive: the duty officer closes it")], ["False positive."])
    severity = incident.get("severity")
    if severity not in ORDER:
        notes.append(f"Incident severity is '{severity}': treated as medium.")
        severity = "medium"
    floor = matrix["rules"]["tier1_minimum_severity"]
    if asset.get("criticality_tier") == 1 and ORDER.index(severity) < ORDER.index(floor):
        notes.append(f"Tier 1 asset: raised from {severity} to {floor}.")
        severity = floor
    row = dict(matrix["escalation"][severity])
    why = {role: f"{severity} incident" for role in row}
    if holds_personal_data(asset, breach_rules):
        extra = matrix["rules"]["personal_data_adds"]
        minutes = matrix["rules"]["personal_data_within_min"]
        if extra not in row or minutes < row[extra]:
            row[extra] = minutes
        why[extra] = "the asset holds personal data"
    steps = [step(role, minutes, why[role]) for role, minutes in row.items()]
    steps.sort(key=lambda s: (s.within_min, s.role_id))
    return Escalation(severity, steps, notes)
