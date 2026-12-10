"""JSON finding records (Y-10): shape a `VerifiedFinding` into the finding.schema fields.

Field names follow `contracts/schemas/finding.schema.json` exactly, so these dicts can be
sent to GRC/Blue as-is (wrapped in an envelope by `sender.py`) with no reshaping.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from red.verify.oracle import VerifiedFinding

# Our own convention for a representative CVSS 3.1 vector per severity bucket, used only when
# a caller does not supply its own vector. Not taken from any standard's worked example; every
# bucket here maps roughly to the contract's own severity enum and the vectors the handout's
# finding examples use (attack vector network, low complexity, no privileges beyond what the
# finding itself needed). An exact vector always beats this: pass `cvss_vector=` explicitly when
# the oracle or candidate can produce one.
CVSS_BY_SEVERITY: dict[str, str] = {
    "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "high": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "medium": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
    "low": "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
    "info": "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
}


def utc_now() -> str:
    """UTC ISO 8601 with milliseconds and `Z` (CLAUDE.md time convention)."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@dataclass(frozen=True)
class ChainStep:
    """One step of a multi-step chain. Field names follow finding.schema `$defs.chain_step`."""

    step_index: int
    domain: str
    action: str
    oracle: str
    verdict: str  # "verified", "rejected" or "inconclusive"
    target_asset: str | None = None
    precondition: str | None = None
    postcondition: str | None = None
    cwe_id: str | None = None
    mitre_technique_id: str | None = None
    evidence_refs: tuple[str, ...] = ()
    timestamp: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "step_index": self.step_index, "domain": self.domain, "action": self.action,
            "oracle": self.oracle, "verdict": self.verdict,
        }
        if self.target_asset is not None:
            d["target_asset"] = self.target_asset
        if self.precondition is not None:
            d["precondition"] = self.precondition
        if self.postcondition is not None:
            d["postcondition"] = self.postcondition
        if self.cwe_id is not None:
            d["cwe_id"] = self.cwe_id
        if self.mitre_technique_id is not None:
            d["mitre_technique_id"] = self.mitre_technique_id
        if self.evidence_refs:
            d["evidence_refs"] = list(self.evidence_refs)
        d["timestamp"] = self.timestamp or utc_now()
        return d


def build_finding(
    verified: VerifiedFinding,
    *,
    finding_id: str,
    exercise_run_id: str,
    target_asset: str,
    cvss_vector: str | None = None,
    discovered_at: str | None = None,
    verified_at: str | None = None,
    evidence_refs: tuple[str, ...] = (),
) -> dict[str, Any]:
    """A single (non-chain) finding. Only VERIFIED findings reach here (export_gate already enforces this)."""
    candidate = verified.candidate
    doc: dict[str, Any] = {
        "finding_id": finding_id,
        "exercise_run_id": exercise_run_id,
        "target_asset": target_asset,
        "title": candidate.title,
        "domain": candidate.domain,
        "cwe_id": candidate.cwe_id,
        "stride_category": candidate.stride_category,
        "mitre_technique_id": candidate.mitre_technique_id,
        "cvss_vector": cvss_vector or CVSS_BY_SEVERITY[candidate.severity],
        "exploit_status": verified.verdict.value,
        "severity": candidate.severity,
        "discovered_at": discovered_at or utc_now(),
        "verified_at": verified_at or utc_now(),
        "provenance": "verified",
        "verified_poc": {
            "oracle": verified.proof.oracle,
            "requests": verified.proof.requests,
            "expected": verified.proof.expected,
            "observed": verified.proof.observed,
        },
    }
    if evidence_refs:
        doc["evidence_refs"] = list(evidence_refs)
    return doc


def build_chain_finding(
    verified: VerifiedFinding,
    steps: list[ChainStep],
    *,
    finding_id: str,
    exercise_run_id: str,
    target_asset: str,
    chain_id: str,
    goal: str,
    cvss_vector: str | None = None,
    discovered_at: str | None = None,
    verified_at: str | None = None,
    evidence_refs: tuple[str, ...] = (),
) -> dict[str, Any]:
    """A multi-step chain finding (SRS M04-04): adds `chain` and the ordered `chain_steps`."""
    if len(steps) < 2:
        raise ValueError("a chain finding needs at least 2 steps (finding.schema chain_steps.minItems)")
    doc = build_finding(
        verified, finding_id=finding_id, exercise_run_id=exercise_run_id, target_asset=target_asset,
        cvss_vector=cvss_vector, discovered_at=discovered_at, verified_at=verified_at, evidence_refs=evidence_refs,
    )
    doc["chain"] = {"chain_id": chain_id, "goal": goal}
    doc["chain_steps"] = [s.to_dict() for s in steps]
    return doc
