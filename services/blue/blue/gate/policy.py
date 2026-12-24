"""Policy gate: decide auto / approval / deny for one proposed containment action (O-05, SRS M07-02 and M07-03).

Checks run in this order and the first one that matches decides:

1. The SOAR guard (soar/base.py `check`): never-block list, GRC protected assets, lab networks only,
   plain account names. Refused -> deny. The never-block list therefore always wins.
2. No valid explanation (M06-03) -> deny. Nobody, human or machine, acts on a bare score.
3. Asset context is stale (GRC down, H-08) -> approval.
4. Any action other than block_ip -> approval (isolate_host and disable_account are never automatic).
5. Victim asset tier unknown, Tier 1 or Tier 2 -> approval.
6. The IP to block is not in the auto-block allowlist (GATE_AUTO_BLOCK_SOURCES) -> approval.
7. Confidence below GATE_MIN_CONFIDENCE_BLOCK_IP -> approval.
8. Otherwise auto: block_ip that expires by itself after BLOCK_TTL_MINUTES.

Confidence = the higher of the rule's fixed confidence (O-03) and the ML score (G-04). LLM triage (O-04) is not an
input on purpose: the triage text can explain a detection, but it can never make an action automatic.
"""

import ipaddress
import logging
import os
import uuid
from dataclasses import dataclass, field

from blue.gate.explanation import BadExplanation
from blue.gate.explanation import check as check_explanation
from blue.soar.base import BLOCK_TTL_MINUTES, KINDS, Action, Adapter, Denied
from blue.soar.base import check as soar_guard

log = logging.getLogger("blue.gate")

AUTO, APPROVAL, DENY = "auto", "approval", "deny"   # incident.schema.json gate.decision values
AUTO_TIERS = frozenset({3, 4})


class _GuardOnly(Adapter):
    """Lets the gate ask the SOAR guard about an action without a device. It can never run anything."""

    name = "policy-gate"
    kinds = KINDS

    def execute(self, action: Action) -> str:
        raise NotImplementedError("the gate never executes actions")

    def verify(self, action: Action) -> bool:
        raise NotImplementedError("the gate never executes actions")

    def rollback(self, action: Action) -> str:
        raise NotImplementedError("the gate never executes actions")


@dataclass(frozen=True)
class GateConfig:
    auto_block_sources: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()   # empty = nothing is auto
    min_confidence_block_ip: float = 0.80

    @classmethod
    def from_env(cls) -> "GateConfig":
        sources = [s.strip() for s in os.environ.get("GATE_AUTO_BLOCK_SOURCES", "").split(",") if s.strip()]
        return cls(
            auto_block_sources=tuple(ipaddress.ip_network(s) for s in sources),
            min_confidence_block_ip=float(os.environ.get("GATE_MIN_CONFIDENCE_BLOCK_IP", "0.80")),
        )


@dataclass(frozen=True)
class Proposal:
    """One proposed action from a detection. `target` is what the action hits: for block_ip the attacker IP,
    for isolate_host the victim host IP, for disable_account the account name."""

    kind: str
    target: str
    asset_id: str | None              # victim asset (normalized_event.asset_id)
    asset_tier: int | None            # victim tier from GRC (normalized_event.criticality_tier)
    stale_context: bool               # asset profile was cached or expired (H-08)
    rule_confidence: float            # fixed per rule (O-03)
    ml_score: float | None            # G-04 model score, None if no model ran
    explanation: dict | None
    incident_id: str | None = None


@dataclass(frozen=True)
class Decision:
    decision: str                     # auto, approval or deny
    reason: str
    confidence: float
    proposal: Proposal
    decision_id: str = field(default_factory=lambda: f"DEC-{uuid.uuid4().hex[:12]}")

    def gate_field(self) -> dict:
        """The incident's `gate` object (incident.schema.json)."""
        gate = {"decision": self.decision, "reason": self.reason, "stale_context": self.proposal.stale_context}
        if self.proposal.asset_tier is not None:
            gate["asset_tier"] = self.proposal.asset_tier
        return gate

    def approval_field(self) -> dict:
        """The incident's `approval` object while a human has not answered yet."""
        if self.decision != APPROVAL:
            return {"required": False}
        return {"required": True, "decision": "pending", "decision_id": self.decision_id,
                "proposed_action": self.proposal.kind}

    def to_action(self, approved_by: str | None = None) -> Action:
        """The SOAR action to run: right away for auto, or after a human approved it."""
        if self.decision == DENY:
            raise Denied(f"gate denied this action: {self.reason}")
        if self.decision == APPROVAL and not approved_by:
            raise Denied("this action waits for a human approval")
        return Action(
            kind=self.proposal.kind,
            target=self.proposal.target,
            reason=f"{self.decision_id}: {self.reason}",
            requested_by=approved_by or "policy-gate",
            incident_id=self.proposal.incident_id,
            ttl_minutes=BLOCK_TTL_MINUTES if self.proposal.kind == "block_ip" else None,
        )


def decide(proposal: Proposal, config: GateConfig, extra_protected: set[str] = frozenset()) -> Decision:
    """Pure function: no network, no database. `extra_protected` = GRC protected assets (protected_from_profiles)."""
    confidence = max(proposal.rule_confidence, proposal.ml_score or 0.0)
    decision, reason = _decide(proposal, config, extra_protected, confidence)
    result = Decision(decision, reason, confidence, proposal)
    log.info("gate %s %s %s on %s (asset %s tier %s, confidence %.2f): %s", result.decision_id, decision,
             proposal.kind, proposal.target, proposal.asset_id, proposal.asset_tier, confidence, reason)
    return result


def _decide(proposal: Proposal, config: GateConfig, extra_protected: set[str], confidence: float) -> tuple[str, str]:
    probe = Action(proposal.kind, proposal.target, reason="gate check", requested_by="policy-gate")
    try:
        soar_guard(probe, _GuardOnly(), extra_protected)
    except Denied as refused:
        return DENY, str(refused)
    if not 0.0 <= proposal.rule_confidence <= 1.0 or not 0.0 <= (proposal.ml_score or 0.0) <= 1.0:
        return DENY, "confidence values must be between 0 and 1"
    if proposal.explanation is None:
        return DENY, "no explanation (M06-03)"
    try:
        check_explanation(proposal.explanation)
    except BadExplanation as bad:
        return DENY, f"explanation does not meet the contract: {bad}"

    if proposal.stale_context:
        return APPROVAL, "asset context is stale (GRC unreachable or profile expired)"
    if proposal.kind != "block_ip":
        return APPROVAL, f"{proposal.kind} is never automatic"
    if proposal.asset_tier not in AUTO_TIERS:
        return APPROVAL, f"asset tier {proposal.asset_tier} needs a human (only Tier 3/4 can be automatic)"
    if not _in_networks(proposal.target, config.auto_block_sources):   # for block_ip the target is the source
        return APPROVAL, f"{proposal.target} is not in the auto-block allowlist"
    if confidence < config.min_confidence_block_ip:
        return APPROVAL, f"confidence {confidence:.2f} is below {config.min_confidence_block_ip:.2f}"
    return AUTO, f"Tier {proposal.asset_tier}, confidence {confidence:.2f}, block expires in {BLOCK_TTL_MINUTES} min"


def _in_networks(ip: str | None, networks: tuple) -> bool:
    try:
        address = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    return any(address in network for network in networks)
