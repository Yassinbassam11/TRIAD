"""Policy-to-Proof, step 1: a test request for one control (A-12, PROPOSAL-A5). Deterministic: no LLM.

A control in the catalog (A-04) says what the company does; a test plan (data/horusmart/control_tests.yaml) says
how Red can try to break it. A test request joins the two for one asset. It starts as "proposed": it is a plan,
not an action, and Red runs it only after a human approves it (CONVENTIONS.md section 5).

Rules (GRC ESTIMATE, Ahmed, 2026-12-15):
  - the asset must be one the control covers AND one the test plan names;
  - a "planned" control is not tested: there is nothing in place yet, so it fails by definition (A-04 gap).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from grc.assets import default_register_path
from grc.mapping.controls import Control

CWE = re.compile(r"^CWE-\d{1,4}$")
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")


class ProofError(ValueError):
    """A test plan or a request breaks a rule; the message says which."""


@dataclass(frozen=True)
class TestPlan:
    __test__ = False            # a data class, not a pytest test class
    control_id: str
    assets: tuple[str, ...]
    cwe_ids: tuple[str, ...]
    mitre_technique_id: str
    attempt: str
    pass_when: str


@dataclass(frozen=True)
class TestRequest:
    __test__ = False            # a data class, not a pytest test class
    request_id: str             # PTP-<control>-<asset>: one open request per control and asset
    control_id: str
    control_name: str
    asset_id: str
    cwe_ids: tuple[str, ...]
    mitre_technique_id: str
    attempt: str                # what Red tries
    pass_when: str              # what result proves the control
    reason: str                 # why this test was proposed
    status: str = "proposed"    # proposed -> approved (a human) -> results come from Red and Blue (step 2)
    provenance: str = "deterministic"


def load_plans(controls: list[Control], path: Path | None = None) -> dict[str, TestPlan]:
    """control_id -> plan. Refuses unknown controls, assets the control does not cover, and bad IDs."""
    raw = yaml.safe_load((path or default_register_path().parent / "control_tests.yaml").read_text(encoding="utf-8"))
    by_id = {c.control_id: c for c in controls}
    plans, problems = {}, []
    for p in raw.get("plans") or []:
        cid = p.get("control_id")
        control = by_id.get(cid)
        if control is None:
            problems.append(f"{cid}: not in the control catalog")
            continue
        if cid in plans:
            problems.append(f"{cid}: has two test plans")
        outside = sorted(set(p.get("assets") or []) - set(control.assets))
        if not p.get("assets") or outside:
            problems.append(f"{cid}: assets must be some of the control's assets; not covered: {outside}")
        if not p.get("cwe_ids") or not all(CWE.match(str(c)) for c in p["cwe_ids"]):
            problems.append(f"{cid}: cwe_ids must look like CWE-639")
        if not TECHNIQUE.match(str(p.get("mitre_technique_id"))):
            problems.append(f"{cid}: mitre_technique_id must look like T1190")
        for key in ("attempt", "pass_when"):
            if not str(p.get(key) or "").strip():
                problems.append(f"{cid}: {key} is empty")
        plans[cid] = TestPlan(cid, tuple(p.get("assets") or ()), tuple(p.get("cwe_ids") or ()),
                              str(p.get("mitre_technique_id")), str(p.get("attempt", "")), str(p.get("pass_when", "")))
    if problems:
        raise ProofError("; ".join(problems))
    return plans


def build_request(control: Control, plan: TestPlan, asset_id: str) -> TestRequest:
    """The proposed test for one control on one asset, or ProofError saying why it cannot be tested."""
    if plan.control_id != control.control_id:
        raise ProofError(f"test plan {plan.control_id} is not for {control.control_id}")
    if control.status == "planned":
        raise ProofError(f"{control.control_id} is only planned: nothing to test yet, it is a gap (A-04)")
    if asset_id not in control.assets or asset_id not in plan.assets:
        raise ProofError(f"{control.control_id} has no test plan for {asset_id}")
    reason = (f"{control.control_id} is {control.status} on {asset_id}; "
              f"a {', '.join(plan.cwe_ids)} attack ({plan.mitre_technique_id}) shows whether it holds")
    return TestRequest(f"PTP-{control.control_id}-{asset_id}", control.control_id, control.name, asset_id,
                       plan.cwe_ids, plan.mitre_technique_id, plan.attempt, plan.pass_when, reason)
