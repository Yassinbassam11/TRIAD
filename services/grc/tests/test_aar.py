"""Tests for the after-action review (A-08, SRS M12-04). Incidents are variations of the contract's example."""
from __future__ import annotations

import json

import pytest
import yaml
from grc.aar import AarError, build_aar, load_slas, load_targets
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
@pytest.mark.parametrize("action,residual,expected", [
    ("block_ip", "failed_containment", ["Fix or replace the containment playbook (block_ip) for T1190"]),
    ("none", "open", ["Add a containment playbook for T1190"]),
    ("none", "failed_containment", ["Fix or replace the containment playbook (none) for T1190",
                                    "Add a containment playbook for T1190"]),
    ("none", "false_positive", []),
])
def test_containment_rules(action, residual, expected):
    aar = build_aar(incident(containment_action=action, residual_status=residual), REGISTER, TARGETS, SLAS)
    assert [s.text for s in aar.suggestions] == expected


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
