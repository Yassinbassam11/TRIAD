"""HorusMart control catalog (A-04, SRS M09-01/M09-02): load data/horusmart/controls.yaml and refuse a bad one.

Controls are the hub of the mapping: each control lists the framework clauses it meets, so two clauses on the
same control are linked. These checks are deterministic. They do not judge whether a control really meets a
clause (that is the mapping step, with rationale and quotes); they make sure every ID and reference is well
formed, so the mapping never builds on a typo.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from grc.assets import default_register_path, load_register

CONTROL_ID = re.compile(r"^CTL-[A-Z]{2,3}-\d{2}$")
TYPES = ("preventive", "detective", "corrective")
STATUSES = ("implemented", "partial", "planned")  # only "implemented" fully meets a clause
MAX_DESCRIPTION = 200  # our own short words; a long text may be pasted from a standard (D-015)

# Clause ID format per framework. The names are the ones the asset register uses in applicable_standards.
CLAUSE_ID = {
    "ISO27001": re.compile(r"^A\.(5|6|7|8)\.(\d{1,2})$"),
    "NIST-SP-800-53": re.compile(r"^[A-Z]{2}-\d{1,2}(\(\d{1,2}\))?$"),
    "PCI-DSS": re.compile(r"^(\d{1,2})(\.\d{1,2}){1,3}$"),
    "GDPR": re.compile(r"^Art\. (\d{1,2})(\(\d\))?(\([a-z]\))?$"),
    "EG-PDPL": re.compile(r"^Art\. (\d{1,2})(\(\d\))?$"),
    "ISO42001": re.compile(r"^A\.\d{1,2}(\.\d{1,2}){1,2}$"),
}
# Highest control number in each ISO/IEC 27001:2022 Annex A theme (5 organisational ... 8 technological).
ISO27001_LAST = {"5": 37, "6": 8, "7": 14, "8": 34}
GDPR_ARTICLES = range(1, 100)  # Articles 1-99
PCI_DSS_REQUIREMENTS = range(1, 13)  # Requirements 1-12


class CatalogError(ValueError):
    """The control catalog breaks a rule; the message lists every problem."""


@dataclass(frozen=True)
class Control:
    control_id: str
    name: str
    description: str
    type: str
    owner: str
    status: str
    assets: tuple[str, ...]
    evidence: str
    refs: dict[str, tuple[str, ...]] = field(hash=False)
    general: bool = False  # a policy: supports every obligation, so alone it proves none (gaps.py)


def clause_problem(framework: str, clause: str) -> str | None:
    """Why this clause ID is not valid for this framework, or None when it is fine."""
    match = CLAUSE_ID[framework].match(clause)
    if not match:
        return f"{framework} clause {clause!r} has the wrong format"
    if framework == "ISO27001":
        theme, last = match.group(1), ISO27001_LAST[match.group(1)]
        if int(match.group(2)) not in range(1, last + 1):
            return f"ISO27001 clause {clause} does not exist (theme A.{theme} ends at {last})"
    if framework == "GDPR" and int(match.group(1)) not in GDPR_ARTICLES:
        return f"GDPR clause {clause}: there is no article {match.group(1)}"
    if framework == "PCI-DSS" and int(match.group(1)) not in PCI_DSS_REQUIREMENTS:
        return f"PCI-DSS clause {clause}: there is no requirement {match.group(1)}"
    return None


def check_control(raw: dict, asset_ids: set[str]) -> list[str]:
    cid = raw.get("control_id", "?")
    problems = []
    if not CONTROL_ID.match(str(cid)):
        problems.append(f"control_id {cid!r} must look like CTL-ACC-01")
    for key in ("name", "owner", "evidence"):
        if not str(raw.get(key) or "").strip():
            problems.append(f"{key} is empty")
    description = str(raw.get("description") or "")
    if not 20 <= len(description) <= MAX_DESCRIPTION:
        problems.append(f"description must be 20-{MAX_DESCRIPTION} characters, our own words (has {len(description)})")
    if raw.get("type") not in TYPES:
        problems.append(f"type {raw.get('type')!r} must be one of {', '.join(TYPES)}")
    if raw.get("status") not in STATUSES:
        problems.append(f"status {raw.get('status')!r} must be one of {', '.join(STATUSES)}")
    if not isinstance(raw.get("general", False), bool):
        problems.append("general must be true or false")
    assets = raw.get("assets") or []
    if not assets:
        problems.append("assets is empty: say which assets the control protects")
    problems += [f"asset {a} is not in the asset register" for a in assets if a not in asset_ids]
    if len(set(assets)) != len(assets):
        problems.append("an asset is listed twice")
    refs = raw.get("refs") or {}
    if not refs:
        problems.append("refs is empty: a control must meet at least one framework clause")
    for framework, clauses in refs.items():
        if framework not in CLAUSE_ID:
            problems.append(f"unknown framework {framework!r} (known: {', '.join(CLAUSE_ID)})")
            continue
        if not clauses:
            problems.append(f"{framework} has no clauses: remove it or add one")
        problems += [p for c in clauses if (p := clause_problem(framework, str(c)))]
        if len(set(clauses)) != len(clauses):
            problems.append(f"{framework}: a clause is listed twice")
    return [f"{cid}: {p}" for p in problems]


def load_controls(path: Path | None = None, register: dict | None = None) -> list[Control]:
    """Read controls.yaml and check every control. All problems are reported at once, like the asset register."""
    path = path or default_register_path().parent / "controls.yaml"
    register = register or load_register()
    asset_ids = {a["asset_id"] for a in register["assets"]}
    raw_controls = yaml.safe_load(path.read_text(encoding="utf-8"))["controls"]
    problems = [p for raw in raw_controls for p in check_control(raw, asset_ids)]
    ids = [raw.get("control_id") for raw in raw_controls]
    problems += [f"{cid}: control_id is used twice" for cid in sorted({i for i in ids if ids.count(i) > 1})]
    if problems:
        raise CatalogError("; ".join(problems))
    return [Control(r["control_id"], r["name"], r["description"], r["type"], r["owner"], r["status"],
                    tuple(r["assets"]), r["evidence"], {f: tuple(str(c) for c in cs) for f, cs in r["refs"].items()},
                    r.get("general", False))
            for r in raw_controls]
