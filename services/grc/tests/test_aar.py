"""Tests for the after-action review (A-08, SRS M12-04). Incidents are variations of the contract's example."""
from __future__ import annotations

import json

import pytest
import yaml
from grc.aar import AarError, AarNotReady, build_aar, load_slas, load_targets
from grc.assets import load_register
from grc.contracts import find_contracts_dir

REGISTER = load_register()
TARGETS = load_targets()
SLAS = load_slas()
EXAMPLE = json.loads((find_contracts_dir() / "examples" / "valid" / "incident.json").read_text(encoding="utf-8"))


def incident(**changes) -> dict:
    return {**EXAMPLE, **changes}  # AST-MOBILE-API: Tier 2, RTO 240 min, covered by SLA-HOSTING (120 min)


def verdicts(aar) -> dict[str, str]:
    return {f"{c.metric} vs {c.against}": c.verdict for c in aar.checks}


@pytest.mark.unit
def test_example_incident_meets_detection_and_containment_and_is_not_recovered_yet():
    aar = build_aar(EXAMPLE, REGISTER, TARGETS, SLAS)
    assert (aar.asset_id, aar.tier, aar.status, aar.provenance) == ("AST-MOBILE-API", 2, "draft", "deterministic")
    assert verdicts(aar) == {"MTTD vs GRC target, Tier 2": "met", "MTTC vs GRC target, Tier 2": "met",
                             "MTTR vs RTO": "not_yet", "MTTR vs SLA-HOSTING restore time": "not_yet"}
    assert [label for label, _ in aar.timeline] == ["first attack event", "detected", "containment verified"]
    assert aar.suggestions == []


@pytest.mark.unit
def test_everything_late_gives_one_suggestion_per_reason():
    late = incident(mttd_sec=11 * 60, mttc_sec=31 * 60, mttr_sec=241 * 60, recovered_at="2026-12-15T14:03:00.000Z")
    aar = build_aar(late, REGISTER, TARGETS, SLAS)
    assert set(verdicts(aar).values()) == {"missed"}
    assert [s.reason for s in aar.suggestions] == [
        "MTTD was above the GRC target for this tier", "MTTC was above the GRC target for this tier",
        "MTTR was above the asset's RTO", "MTTR was above the SLA-HOSTING restore time"]
    assert aar.suggestions[0].text == "Review detection coverage for T1190 on AST-MOBILE-API"
    assert aar.timeline[-1][0] == "recovered"


@pytest.mark.unit
def test_exactly_on_target_is_met():
    aar = build_aar(incident(mttd_sec=10 * 60, mttc_sec=30 * 60, mttr_sec=120 * 60), REGISTER, TARGETS, SLAS)
    assert set(verdicts(aar).values()) == {"met"}


@pytest.mark.unit
def test_sla_between_rto_and_restore_time():
    # 3 hours: inside the 240 min RTO, outside the 120 min SLA restore time
    aar = build_aar(incident(mttr_sec=180 * 60), REGISTER, TARGETS, SLAS)
    assert verdicts(aar)["MTTR vs RTO"] == "met"
    assert verdicts(aar)["MTTR vs SLA-HOSTING restore time"] == "missed"
    assert [s.text for s in aar.suggestions] == [
        "Raise the SLA-HOSTING breach with the provider and claim the service credit"]


@pytest.mark.unit
@pytest.mark.parametrize("action,residual,status,expected", [
    ("block_ip", "failed_containment", "contained", ["Fix or replace the containment playbook (block_ip) for T1190"]),
    ("none", "open", "closed", ["Add a containment playbook for T1190"]),       # closed without any containment
    ("none", "failed_containment", "contained", ["Fix or replace the containment playbook (none) for T1190",
                                                 "Add a containment playbook for T1190"]),
])
def test_containment_rules(action, residual, status, expected):
    aar = build_aar(incident(containment_action=action, residual_status=residual, status=status),
                    REGISTER, TARGETS, SLAS)
    assert [s.text for s in aar.suggestions] == expected


@pytest.mark.unit
@pytest.mark.parametrize("field", ["residual_status", "status"])
def test_false_positive_has_no_checks_and_one_tuning_suggestion(field):
    """Hamza's case 1 on #87: no real attack, so a late detection is not a coverage gap."""
    aar = build_aar(incident(**{field: "false_positive"}, mttd_sec=3600, containment_action="none"),
                    REGISTER, TARGETS, SLAS)
    assert aar.checks == []
    assert [(s.text, s.reason.split(":")[0]) for s in aar.suggestions] == [
        ("Tune the detection rule that fired (WEB-BOLA-001)", "Blue marked it a false positive")]
    assert aar.status == "draft" and aar.timeline                                # still a draft, timeline kept


@pytest.mark.unit
@pytest.mark.parametrize("status", ["open", "triaged", "contained"])
def test_no_aar_while_the_incident_is_still_open(status):
    """Hamza's case 2 on #87: Blue may simply not have acted yet."""
    with pytest.raises(AarNotReady, match="still open"):
        build_aar(incident(status=status, residual_status="open", containment_action="none"), REGISTER, TARGETS, SLAS)


@pytest.mark.unit
@pytest.mark.parametrize("status,residual", [("recovered", "open"), ("closed", "open"), ("triaged", "monitoring")])
def test_finished_or_with_an_outcome_gets_an_aar(status, residual):
    assert build_aar(incident(status=status, residual_status=residual), REGISTER, TARGETS, SLAS).checks


@pytest.mark.unit
def test_tier_decides_the_target():
    # AST-DC01 is Tier 1 (MTTD target 5 min) and no SLA covers it: 6 minutes is missed there, met on Tier 2
    dc = build_aar(incident(target_asset="AST-DC01", mttd_sec=6 * 60), REGISTER, TARGETS, SLAS)
    assert (dc.tier, verdicts(dc)["MTTD vs GRC target, Tier 1"]) == (1, "missed")
    assert not any(c.basis == "sla" for c in dc.checks)
    mobile = build_aar(incident(mttd_sec=6 * 60), REGISTER, TARGETS, SLAS)
    assert verdicts(mobile)["MTTD vs GRC target, Tier 2"] == "met"


@pytest.mark.unit
def test_unknown_asset_is_an_error():
    with pytest.raises(AarError, match="AST-GHOST is not in the asset register"):
        build_aar(incident(target_asset="AST-GHOST"), REGISTER, TARGETS, SLAS)


@pytest.mark.unit
@pytest.mark.parametrize("tiers,problem", [
    ({1: {"mttd_minutes": 5, "mttc_minutes": 15}}, "tier 2: needs"),
    ({t: {"mttd_minutes": 20, "mttc_minutes": 10} for t in (1, 2, 3, 4)}, "must not be larger"),
    ({t: {"mttd_minutes": 0, "mttc_minutes": 10} for t in (1, 2, 3, 4)}, "positive"),
])
def test_bad_targets_file_is_refused(tmp_path, tiers, problem):
    path = tmp_path / "targets.yaml"
    path.write_text(yaml.safe_dump({"tiers": tiers}), encoding="utf-8")
    with pytest.raises(AarError, match=problem):
        load_targets(path)


# --- IP block: mttr_sec is when the block ended, not a recovery (Omar on #181) ----------------------------------------

def block(mttr_sec, decision="auto", **changes) -> dict:
    return incident(gate={**EXAMPLE["gate"], "decision": decision}, containment_action="block_ip", mttr_sec=mttr_sec,
                    **changes)


@pytest.mark.unit
@pytest.mark.parametrize("decision", ["auto", "approval"])
def test_the_end_of_a_block_is_not_the_repair_time_whoever_approved_it(decision):
    """A 30 minute timer would read as 'MTTR 30 min, met' against a 240 min RTO and a 120 min SLA: not a recovery."""
    aar = build_aar(block(30 * 60, decision, status="recovered", residual_status="monitoring"), REGISTER, TARGETS, SLAS)
    assert verdicts(aar)["MTTR vs RTO"] == "not_yet" and verdicts(aar)["MTTR vs SLA-HOSTING restore time"] == "not_yet"
    assert all(c.value_minutes is None for c in aar.checks if c.metric == "MTTR")
    assert aar.notes == ["MTTR is not measured: the attack was contained with an IP block, and Blue's mttr_sec "
                         "(30.0 min) says when the block ended, not when the service recovered."]


@pytest.mark.unit
def test_a_long_block_does_not_make_a_false_miss_either():
    """A 6 hour block would read as missed against the RTO and give 'review the recovery plan' for no reason."""
    aar = build_aar(block(6 * 3600), REGISTER, TARGETS, SLAS)
    assert {c.verdict for c in aar.checks if c.metric == "MTTR"} == {"not_yet"}
    assert not any("recovery plan" in s.text or "provider" in s.text for s in aar.suggestions)


@pytest.mark.unit
def test_detection_and_containment_are_still_checked_for_a_block():
    aar = build_aar(block(30 * 60, mttd_sec=11 * 60, mttc_sec=31 * 60), REGISTER, TARGETS, SLAS)
    assert verdicts(aar)["MTTD vs GRC target, Tier 2"] == "missed"
    assert verdicts(aar)["MTTC vs GRC target, Tier 2"] == "missed"
    assert "Review detection coverage for T1190 on AST-MOBILE-API" in [s.text for s in aar.suggestions]


@pytest.mark.unit
def test_a_block_without_an_mttr_has_no_note_because_nothing_was_ignored():
    aar = build_aar(block(None), REGISTER, TARGETS, SLAS)
    assert aar.notes == [] and {c.verdict for c in aar.checks if c.metric == "MTTR"} == {"not_yet"}


@pytest.mark.unit
@pytest.mark.parametrize("action", ["virtual_patch", "disable_account", "isolate_host", "none"])
def test_other_containments_keep_the_reported_repair_time(action):
    aar = build_aar(incident(containment_action=action, mttr_sec=241 * 60, status="recovered",
                             recovered_at="2026-12-15T14:03:00.000Z"), REGISTER, TARGETS, SLAS)
    assert verdicts(aar)["MTTR vs RTO"] == "missed" and aar.notes == []


@pytest.mark.unit
def test_a_patch_after_a_failed_automatic_block_keeps_its_repair_time():
    """Blue then sends gate 'auto' (the failed block) with containment 'virtual_patch': the patch did the work."""
    aar = build_aar(incident(gate={**EXAMPLE["gate"], "decision": "auto"}, mttr_sec=60 * 60, status="recovered"),
                    REGISTER, TARGETS, SLAS)
    assert verdicts(aar)["MTTR vs RTO"] == "met" and aar.notes == []


@pytest.mark.unit
@pytest.mark.parametrize("action,verdict", [("block_ip", "not_yet"), ("virtual_patch", "missed")])
def test_the_rule_is_the_same_for_a_peer_that_sends_no_gate(action, verdict):
    """The gate is optional in the contract, containment_action is not."""
    sent = incident(containment_action=action, mttr_sec=241 * 60)
    aar = build_aar({k: v for k, v in sent.items() if k != "gate"}, REGISTER, TARGETS, SLAS)
    assert verdicts(aar)["MTTR vs RTO"] == verdict
