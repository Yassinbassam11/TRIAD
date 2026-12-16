"""Policy-to-Proof, step 1: a test request for one control (A-12, PROPOSAL-A5). Deterministic: no LLM.

A control in the catalog (A-04) says what the company does; a test plan (data/horusmart/control_tests.yaml) says
how Red can try to break it. A test request joins the two for one asset. It starts as "proposed": it is a plan,
not an action, and Red runs it only after a human approves it (CONVENTIONS.md section 5).

Rules (GRC ESTIMATE, Ahmed, 2026-12-15):
  - the asset must be one the control covers AND one the test plan names;
  - a "planned" control is not tested: there is nothing in place yet, so it fails by definition (A-04 gap).

Step 2, proof status: proof_status() reads the stored Red and Blue events that match a request (same asset, a CWE
of the plan for findings, the plan's technique for incidents) and walks them in time order:
  - Red finding "verified"                                 -> failed: the attack worked, the control did not hold
  - Blue incident "remediated" after a failure             -> fixed, waiting for retest
  - Blue virtual_patch_validation poc_blocked=true for one
    of those verified findings (Blue replayed Red's PoC)   -> proven, by Blue's replay
  - ... poc_blocked=false                                  -> failed: the fix did not stop the PoC
  - Red finding "rejected" (the PoC no longer works) when
    not failing                                            -> proven, by Red's retest
A "rejected" finding while still failing (no fix since the verified attack) proves nothing, so it stays failed.
Unverified and inconclusive findings, and other incident outcomes, change nothing. On the same millisecond a
verified attack comes first and a retest last, so a retest must be strictly after the fix (as in A-06).
Every step that changed the status is listed with its evidence, so a person can check each one.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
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


@dataclass(frozen=True)
class Step:
    at: str
    status: str                 # the status after this event
    what: str                   # what happened, in words
    source_id: str              # finding_id or incident_id
    evidence_refs: tuple[str, ...]


@dataclass(frozen=True)
class Proof:
    request_id: str
    control_id: str
    asset_id: str
    status: str                 # not_tested | failed | fixed_waiting_retest | proven
    reason: str
    steps: list[Step] = field(default_factory=list)
    provenance: str = "deterministic"


ORDER = {"verified": 0, "rejected": 1, "fix": 2, "replay": 2}   # same millisecond: attack first, retest before fix


def moment(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def newest(envelopes: list[dict], kind: str, key: str) -> list[dict]:
    """The newest stored version (by event_time) of each finding or incident."""
    found: dict[str, dict] = {}
    of_kind = [e for e in envelopes if e["event_type"].split(".")[0] == kind]
    for e in sorted(of_kind, key=lambda e: moment(e["event_time"])):
        found[e["payload"][key]] = e
    return list(found.values())


def happenings(request: TestRequest, envelopes: list[dict]) -> list[tuple[str, str, dict]]:
    """(time, kind, payload) for every event that can move the proof status, oldest first."""
    out = []
    for e in newest(envelopes, "finding", "finding_id"):
        f = e["payload"]
        if f["target_asset"] == request.asset_id and f["cwe_id"] in request.cwe_ids \
                and f["exploit_status"] in ("verified", "rejected"):
            out.append((f.get("verified_at") or f.get("discovered_at") or e["event_time"], f["exploit_status"], f))
    for e in newest(envelopes, "incident", "incident_id"):
        i = e["payload"]
        if i["target_asset"] != request.asset_id or i["mitre_technique_id"] != request.mitre_technique_id:
            continue
        done = i.get("recovered_at") or i.get("contained_at") or e["event_time"]
        if i["residual_status"] == "remediated":
            out.append((done, "fix", i))
        if (i.get("virtual_patch_validation") or {}).get("poc_blocked") is not None:
            out.append((done, "replay", i))
    return sorted(out, key=lambda h: (moment(h[0]), ORDER[h[1]]))


def proof_status(request: TestRequest, envelopes: list[dict]) -> Proof:
    """Walk the matching Red and Blue events in time order and give the control's proof status with its steps."""
    status, reason, steps, failed_by = "not_tested", "no matching Red finding or Blue result yet", [], set()
    for at, kind, p in happenings(request, envelopes):
        before = status
        if kind == "verified":
            status, failed_by = "failed", failed_by | {p["finding_id"]}
            what = f"Red's {p['cwe_id']} attack {p['finding_id']} worked: the control did not hold"
            refs = tuple(p.get("evidence_refs") or ())
        elif kind == "rejected":
            if status != "failed":
                status = "proven"
            what = (f"Red's retest {p['finding_id']} was rejected: the attack no longer works" if status == "proven"
                    else f"Red's attempt {p['finding_id']} was rejected, but nothing was fixed since the attack")
            refs = tuple(p.get("evidence_refs") or ())
        elif kind == "fix":
            if status == "failed":
                status = "fixed_waiting_retest"
            what, refs = f"Blue incident {p['incident_id']} reports remediated", ()
        else:  # replay: Blue replayed one of Red's PoCs against its fix
            check = p["virtual_patch_validation"]
            if check.get("finding_id") not in failed_by:
                continue                                        # a replay of some other finding proves nothing here
            blocked = check["poc_blocked"]
            status = "proven" if blocked else "failed"
            what = (f"Blue replayed Red's PoC {check['finding_id']}: "
                    f"{'blocked' if blocked else 'NOT blocked, the fix did not hold'} ({p['incident_id']})")
            refs = tuple(check.get("evidence_refs") or ())
        source = p.get("finding_id") if kind in ("verified", "rejected") else p["incident_id"]
        steps.append(Step(at, status, what, source, refs))
        if status != before or kind == "verified":
            reason = what
    return Proof(request.request_id, request.control_id, request.asset_id, status, reason, steps)
