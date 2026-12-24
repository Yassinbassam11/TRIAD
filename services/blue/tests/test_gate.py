"""O-05: policy gate decisions and the explanation object (acceptance cases of the task card first)."""

import ipaddress
import json
from dataclasses import replace
from pathlib import Path

import pytest
from blue.gate import explanation
from blue.gate.policy import APPROVAL, AUTO, DENY, GateConfig, Proposal, decide
from blue.soar.base import BLOCK_TTL_MINUTES, Denied, protected_from_profiles
from jsonschema import Draft202012Validator

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
INCIDENT = json.loads((ROOT / "contracts/schemas/incident.schema.json").read_text(encoding="utf-8"))
CONFIG = GateConfig(auto_block_sources=(ipaddress.ip_network("10.10.30.0/24"),), min_confidence_block_ip=0.80)
ATTACKER = "10.10.30.50"

EXPLANATION = explanation.build(
    summary="Password spraying against 12 accounts from 10.10.30.50 in 2 minutes",
    evidence_event_ids=["EVT-0001", "EVT-0002"],
    rule_id="WIN-SPRAY-001",
)
# Tier 4 victim, attacker on the attack segment, high confidence: the one case that may be automatic.
AUTO_CASE = Proposal(kind="block_ip", target=ATTACKER, asset_id="AST-TEST", asset_tier=4,
                     stale_context=False, rule_confidence=0.85, ml_score=None, explanation=EXPLANATION)


def test_tier4_high_confidence_is_auto():
    result = decide(AUTO_CASE, CONFIG)
    assert result.decision == AUTO
    action = result.to_action()
    assert action.requested_by == "policy-gate" and action.ttl_minutes == BLOCK_TTL_MINUTES


def test_tier1_waits_for_approval_and_runs_only_after_it():
    result = decide(replace(AUTO_CASE, asset_tier=1), CONFIG)
    assert result.decision == APPROVAL
    assert result.approval_field() == {"required": True, "decision": "pending", "decision_id": result.decision_id,
                                       "proposed_action": "block_ip"}
    with pytest.raises(Denied):
        result.to_action()
    assert result.to_action(approved_by="soc.analyst1").requested_by == "soc.analyst1"


def test_never_block_asset_is_denied_even_with_full_confidence():
    result = decide(replace(AUTO_CASE, target="10.10.20.10", rule_confidence=1.0), CONFIG)   # DC01
    assert result.decision == DENY and "never-block" in result.reason
    with pytest.raises(Denied):
        result.to_action(approved_by="soc.analyst1")   # a human cannot override a deny either


def test_grc_protected_asset_is_denied():
    profiles = [{"hostname": "app-x", "ip_or_url": "10.10.30.77", "protected": True}]
    result = decide(replace(AUTO_CASE, target="10.10.30.77"), CONFIG,
                    protected_from_profiles(profiles))
    assert result.decision == DENY


@pytest.mark.parametrize("change, reason_part", [
    ({"asset_tier": 2}, "tier 2"),
    ({"asset_tier": None}, "tier None"),
    ({"stale_context": True}, "stale"),
    ({"rule_confidence": 0.79}, "below"),
    ({"target": "10.10.20.30"}, "allowlist"),   # internal host, not attack segment
    ({"kind": "isolate_host", "target": "10.10.20.30", "rule_confidence": 1.0}, "never automatic"),
    ({"kind": "disable_account", "target": "HORUSMART\\helpdesk01"}, "never automatic"),
])
def test_everything_else_waits_for_a_human(change, reason_part):
    result = decide(replace(AUTO_CASE, **change), CONFIG)
    assert result.decision == APPROVAL and reason_part in result.reason


def test_ml_score_can_raise_confidence():
    assert decide(replace(AUTO_CASE, rule_confidence=0.6, ml_score=0.9), CONFIG).decision == AUTO


def test_empty_allowlist_means_nothing_is_automatic():
    assert decide(AUTO_CASE, GateConfig()).decision == APPROVAL


@pytest.mark.parametrize("change", [
    {"explanation": None},
    {"explanation": {"summary": "score only", "model_confidence": 0.99}},   # a bare score is not an explanation
    {"kind": "disable_account", "target": "krbtgt"},                         # never-disable account
    {"target": "10.10.99.10"},                   # services host: lab-mgmt, not a target
    {"target": "8.8.8.8"},                                                   # outside the lab
    {"rule_confidence": 1.5},
])
def test_bad_or_unsafe_proposals_are_denied(change):
    assert decide(replace(AUTO_CASE, **change), CONFIG).decision == DENY


def test_gate_and_approval_fields_match_the_incident_contract():
    for proposal in (AUTO_CASE, replace(AUTO_CASE, asset_tier=1), replace(AUTO_CASE, target="10.10.20.10")):
        result = decide(proposal, CONFIG)
        Draft202012Validator(INCIDENT["properties"]["gate"]).validate(result.gate_field())
        Draft202012Validator(INCIDENT["properties"]["approval"]).validate(result.approval_field())


def test_explanation_needs_evidence_and_a_reason():
    with pytest.raises(explanation.BadExplanation):
        explanation.build(summary="Something looked odd here", evidence_event_ids=[], rule_id="R-1")
    with pytest.raises(explanation.BadExplanation):
        explanation.build(summary="No rule, no features, no indicators", evidence_event_ids=["EVT-1"])


def test_config_from_env(monkeypatch):
    monkeypatch.setenv("GATE_AUTO_BLOCK_SOURCES", "10.10.30.0/24")
    monkeypatch.setenv("GATE_MIN_CONFIDENCE_BLOCK_IP", "0.9")
    config = GateConfig.from_env()
    assert config.auto_block_sources == (ipaddress.ip_network("10.10.30.0/24"),)
    assert config.min_confidence_block_ip == 0.9
