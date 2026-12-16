"""Three-tier policy hierarchy (A-09 part 2, SRS M08-03): Executive Policy -> Control Standard -> SOP.

Built from data/horusmart/policy.yaml (our wording) and the control catalog (controls.yaml), with a fixed template:
    POL-ISMS-01            the executive policy: purpose, scope, commitments, one principle per domain
    STD-<domain>           one control standard per domain (ACC, CRY, ...): its principle and its controls
    SOP-<domain>-<nn>      one procedure per control (SOP-ACC-01 for CTL-ACC-01): who, where, steps, evidence
Each item names its parent, so any SOP can be traced up to the policy and down to framework clauses. The
output is a draft until the CISO approves the policy (approved_by / approved_on in policy.yaml).

    python -m grc.governance.policies           write docs/grc/POLICY_HIERARCHY.md
    python -m grc.governance.policies --check   exit 1 if that file is out of date
"""
from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

from grc.contracts import find_contracts_dir
from grc.mapping.controls import Control, load_controls

OUTPUT = Path("docs") / "grc" / "POLICY_HIERARCHY.md"


class PolicyError(ValueError):
    """policy.yaml and the control catalog do not fit together; the message lists every problem."""


@dataclass(frozen=True)
class Standard:
    std_id: str
    parent: str            # the policy ID
    domain: str
    title: str
    principle: str
    control_ids: tuple[str, ...]


@dataclass(frozen=True)
class Sop:
    sop_id: str
    parent: str            # the standard ID
    control: Control
    steps: tuple[str, ...]


@dataclass(frozen=True)
class Hierarchy:
    policy: dict
    standards: tuple[Standard, ...]
    sops: tuple[Sop, ...]

    @property
    def draft(self) -> bool:
        return not self.policy.get("approved_by")


def repo_root() -> Path:
    return find_contracts_dir().parent


def domain_of(control: Control) -> str:
    return control.control_id.split("-")[1]  # CTL-ACC-01 -> ACC


def sop_steps(control: Control, std_id: str, policy_owner: str) -> tuple[str, ...]:
    """The fixed SOP template. Every line comes from the control; nothing is made up per SOP."""
    steps = [f"{control.owner} runs the control: {control.description}",
             f"Apply it to: {', '.join(control.assets)}.",
             f"Keep the evidence: {control.evidence}",
             f"Report any failure or exception to the {policy_owner}, quoting {std_id}; "
             "if it affects security, open an incident."]
    if control.status != "implemented":
        steps.append(f"Status is {control.status}: finish the control before relying on this procedure.")
    return tuple(steps)


def check_policy(policy: dict, controls: list[Control]) -> list[str]:
    problems = [f"{key} is empty" for key in ("policy_id", "title", "version", "owner", "purpose", "scope")
                if not str(policy.get(key) or "").strip()]
    if not policy.get("commitments"):
        problems.append("commitments is empty")
    if bool(policy.get("approved_by")) != bool(policy.get("approved_on")):
        problems.append("approved_by and approved_on must both be set, or both be empty")
    domains = policy.get("domains") or {}
    used = {domain_of(c) for c in controls}
    problems += [f"domain {d} has controls but no title/principle in policy.yaml" for d in sorted(used - set(domains))]
    problems += [f"domain {d} is in policy.yaml but no control belongs to it" for d in sorted(set(domains) - used)]
    for d, entry in domains.items():
        problems += [f"domain {d}: {key} is empty" for key in ("title", "principle")
                     if not str((entry or {}).get(key) or "").strip()]
    return problems


def build_hierarchy(policy: dict, controls: list[Control]) -> Hierarchy:
    problems = check_policy(policy, controls)
    if problems:
        raise PolicyError("; ".join(problems))
    standards, sops = [], []
    for domain, entry in policy["domains"].items():  # the order in policy.yaml is the document order
        std_id = f"STD-{domain}"
        members = [c for c in controls if domain_of(c) == domain]
        standards.append(Standard(std_id, policy["policy_id"], domain, entry["title"], entry["principle"],
                                  tuple(c.control_id for c in members)))
        sops += [Sop(c.control_id.replace("CTL-", "SOP-", 1), std_id, c, sop_steps(c, std_id, policy["owner"]))
                 for c in members]
    return Hierarchy(policy, tuple(standards), tuple(sops))


def trace(hierarchy: Hierarchy, sop_id: str) -> list[str]:
    """SOP up to the policy, then the framework clauses it serves: e.g. SOP-ACC-01, CTL-ACC-01, STD-ACC, POL-ISMS-01,
    ISO27001 A.8.5, ..."""
    sop = next(s for s in hierarchy.sops if s.sop_id == sop_id)
    clauses = [f"{fw} {c}" for fw, cs in sop.control.refs.items() for c in cs]
    return [sop.sop_id, sop.control.control_id, sop.parent, hierarchy.policy["policy_id"], *clauses]


def render(h: Hierarchy) -> str:
    p = h.policy
    status = "DRAFT, not approved yet" if h.draft else f"approved by {p['approved_by']} on {p['approved_on']}"
    lines = ["<!-- Generated by python -m grc.governance.policies from data/horusmart/policy.yaml and "
             "data/horusmart/controls.yaml. Do not edit by hand. -->", "",
             f"# {p['policy_id']}: {p['title']}", "",
             f"Version {p['version']}. Owner: {p['owner']}. Status: **{status}**. "
             f"Review every {p['review_every_months']} months. SYNTHETIC (HorusMart lab company).", "",
             "## 1. Executive policy", "", f"**Purpose.** {p['purpose']}", "", f"**Scope.** {p['scope']}", "",
             "**Commitments.**", ""]
    lines += [f"- {c}" for c in p["commitments"]]
    lines += ["", "**Principles.** Each principle is detailed by a control standard below.", ""]
    lines += [f"- **{s.title}** ({s.std_id}): {s.principle}" for s in h.standards]
    lines += ["", "## 2. Control standards", ""]
    by_id = {sop.control.control_id: sop for sop in h.sops}
    for s in h.standards:
        lines += [f"### {s.std_id}: {s.title}", "", f"Parent: {s.parent}. {s.principle}", "",
                  "| Control | Requirement | Status | Procedure |", "|---|---|---|---|"]
        lines += [f"| {cid} | {by_id[cid].control.description} | {by_id[cid].control.status} | {by_id[cid].sop_id} |"
                  for cid in s.control_ids]
        lines.append("")
    lines += ["## 3. Standard operating procedures", ""]
    for sop in h.sops:
        c = sop.control
        lines += [f"### {sop.sop_id}: {c.name}", "",
                  f"Parent: {sop.parent}. Control: {c.control_id}. Owner: {c.owner}.", ""]
        lines += [f"{n}. {step}" for n, step in enumerate(sop.steps, 1)]
        lines += ["", "Serves: " + "; ".join(f"{fw} {', '.join(cs)}" for fw, cs in c.refs.items()), ""]
    return "\n".join(lines)


def load_hierarchy() -> Hierarchy:
    policy = yaml.safe_load((repo_root() / "data" / "horusmart" / "policy.yaml").read_text(encoding="utf-8"))
    return build_hierarchy(policy, load_controls())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the HorusMart policy hierarchy document.")
    parser.add_argument("--check", action="store_true", help="only check that the document is up to date")
    args = parser.parse_args(argv)
    path = repo_root() / OUTPUT
    text = render(load_hierarchy())
    if args.check:
        current = path.read_text(encoding="utf-8") if path.exists() else ""
        if current != text:
            print(f"{OUTPUT} is out of date: run python -m grc.governance.policies")
            return 1
        print(f"{OUTPUT} is up to date.")
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
