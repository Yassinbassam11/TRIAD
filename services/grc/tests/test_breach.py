"""Breach-notification clock, draft notice and CSIRT matrix (A-08, SRS M12-03). Times are passed in, never read."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from grc.assets import load_register
from grc.breach import build_clocks, build_notice, default_rules_path, load_rules
from grc.contracts import find_contracts_dir
from grc.csirt import ORDER, default_matrix_path, escalate, load_matrix

pytestmark = pytest.mark.unit
RULES = load_rules()
MATRIX = load_matrix()
ASSETS = {a["asset_id"]: a for a in load_register()["assets"]}
EXAMPLE = json.loads((find_contracts_dir() / "examples" / "valid" / "incident.json").read_text(encoding="utf-8"))
DETECTED = "2026-12-15T10:02:50.320Z"          # the example incident
DEADLINE = "2026-12-18T10:02:50.320Z"          # 72 h later


def incident(**changes) -> dict:
    return {**EXAMPLE, **changes}


def clocks(now: str, asset_id: str = "AST-MOBILE-API", **changes) -> dict:
    return {c.regulation: c for c in build_clocks(incident(**changes), ASSETS[asset_id], RULES, now)}


# --- the clock ---------------------------------------------------------------------------------------------------

def test_gdpr_deadline_is_72_hours_after_detection():
    gdpr = clocks("2026-12-15T10:02:50.320Z")["GDPR"]
    assert (gdpr.starts_at, gdpr.deadline, gdpr.state) == (DETECTED, DEADLINE, "running")
    assert gdpr.remaining_sec == 72 * 3600 and gdpr.article == "Art. 33"


def test_the_countdown_goes_down_with_time():
    assert clocks("2026-12-16T10:02:50.320Z")["GDPR"].remaining_sec == 48 * 3600


def test_due_soon_starts_12_hours_before_the_deadline():
    assert clocks("2026-12-17T22:02:50.320Z")["GDPR"].state == "due_soon"       # exactly 12 h left
    assert clocks("2026-12-17T22:02:49.320Z")["GDPR"].state == "running"        # 12 h and 1 s left


def test_overdue_after_the_deadline_with_negative_time():
    assert clocks(DEADLINE)["GDPR"].state == "due_soon"                          # at the deadline: still on time
    late = clocks("2026-12-18T10:04:50.320Z")["GDPR"]
    assert (late.state, late.remaining_sec) == ("overdue", -120) and "2 min ago" in late.reason


def test_pdpl_has_no_deadline_and_the_clock_says_so():
    pdpl = clocks("2026-12-15T11:00:00.000Z")["EG-PDPL"]
    assert (pdpl.state, pdpl.deadline, pdpl.remaining_sec) == ("deadline_unknown", None, None)
    assert "waits for the official PDPL text" in pdpl.reason and pdpl.starts_at == DETECTED


def test_no_clock_for_a_regulation_the_asset_does_not_list():
    assert clocks("2026-12-15T11:00:00.000Z", "AST-WAF-PROXY") == {}              # PCI and ISO only, no GDPR


def test_asset_without_personal_data_gets_not_applicable():
    asset = ASSETS["AST-MOBILE-API"] | {"data_categories": ["internal"]}
    result = build_clocks(incident(), asset, RULES, DETECTED)
    assert {c.state for c in result} == {"not_applicable"} and result[0].deadline is None


@pytest.mark.parametrize("field", ["status", "residual_status"])
def test_false_positive_has_no_clock_and_no_notice(field):
    false_alarm = incident(**{field: "false_positive"})
    assert build_clocks(false_alarm, ASSETS["AST-MOBILE-API"], RULES, DETECTED) == []
    assert build_notice(false_alarm, ASSETS["AST-MOBILE-API"], RULES) is None


def test_incident_without_a_start_time_is_an_error_not_a_guess():
    broken = {k: v for k, v in EXAMPLE.items() if k != "detected_at"}
    with pytest.raises(ValueError, match="no detected_at"):
        build_clocks(broken, ASSETS["AST-MOBILE-API"], RULES, DETECTED)


def test_time_zone_offsets_are_converted_not_ignored():
    shifted = incident(detected_at="2026-12-15T12:02:50.320+02:00")               # the same moment as DETECTED
    gdpr = {c.regulation: c for c in build_clocks(shifted, ASSETS["AST-MOBILE-API"], RULES, DETECTED)}["GDPR"]
    assert gdpr.deadline == DEADLINE


# --- the rules file ----------------------------------------------------------------------------------------------

def test_rules_file_has_gdpr_72_and_pdpl_empty():
    hours = {r["id"]: r["hours"] for r in RULES["regulations"]}
    assert hours == {"GDPR": 72, "EG-PDPL": None}


@pytest.mark.parametrize("bad", [0, -1, 72.5, True, "72"])
def test_bad_hours_stop_the_load(tmp_path: Path, bad):
    rules = yaml.safe_load(default_rules_path().read_text(encoding="utf-8"))
    rules["regulations"][0]["hours"] = bad
    path = tmp_path / "rules.yaml"
    path.write_text(yaml.safe_dump(rules), encoding="utf-8")
    with pytest.raises(ValueError, match="hours"):
        load_rules(path)


def test_missing_key_stops_the_load(tmp_path: Path):
    path = tmp_path / "rules.yaml"
    path.write_text("start_field: detected_at\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing"):
        load_rules(path)


# --- the draft notice --------------------------------------------------------------------------------------------

def test_notice_is_a_draft_with_the_known_facts_and_visible_gaps():
    notice = build_notice(EXAMPLE, ASSETS["AST-MOBILE-API"], RULES)
    assert (notice.regulation, notice.status, notice.recipient) == ("GDPR", "draft", "supervisory authority")
    assert [s["clause"] for s in notice.sections] == [f"Art. 33(3)({x})" for x in "abcd"]
    nature, contact, consequences, measures = notice.sections
    assert "INC-EXR-20261215-001-01" in nature["text"] and "customer_pii, location" in nature["text"]
    assert DETECTED in nature["text"] and "T1190" in nature["text"]
    assert "[to fill in]" in contact["text"] and consequences["text"] == "[to fill in]"
    assert "virtual_patch" in measures["text"] and "2026-12-15T10:04:25.320Z" in measures["text"]
    assert [s["needs_human"] for s in notice.sections] == [True, True, True, False]


def test_notice_without_containment_leaves_the_measures_for_a_human():
    open_incident = {k: v for k, v in EXAMPLE.items() if k not in ("containment_action", "contained_at")}
    measures = build_notice(open_incident, ASSETS["AST-MOBILE-API"], RULES).sections[3]
    assert measures["text"] == "[to fill in]" and measures["needs_human"] is True


def test_notice_says_not_verified_when_containment_has_no_time():
    unverified = {k: v for k, v in EXAMPLE.items() if k != "contained_at"}
    assert "not verified yet" in build_notice(unverified, ASSETS["AST-MOBILE-API"], RULES).sections[3]["text"]


def test_no_notice_without_personal_data_or_gdpr():
    assert build_notice(EXAMPLE, ASSETS["AST-MOBILE-API"] | {"data_categories": ["internal"]}, RULES) is None
    assert build_notice(EXAMPLE, ASSETS["AST-WAF-PROXY"], RULES) is None


def test_notice_copies_no_regulation_text():
    text = json.dumps([s["text"] for s in build_notice(EXAMPLE, ASSETS["AST-MOBILE-API"], RULES).sections])
    assert "without undue delay" not in text and "supervisory authority" not in text    # D-015: clause numbers only


# --- the CSIRT matrix --------------------------------------------------------------------------------------------

def steps(asset_id: str, **changes) -> dict[str, int]:
    return {s.role_id: s.within_min for s in escalate(incident(**changes), ASSETS[asset_id], MATRIX, RULES).steps}


def test_high_incident_on_a_personal_data_asset_adds_the_dpo():
    result = escalate(EXAMPLE, ASSETS["AST-MOBILE-API"], MATRIX, RULES)
    assert result.severity_used == "high"
    assert {s.role_id: s.within_min for s in result.steps} == {
        "DUTY_OFFICER": 10, "CSIRT_LEAD": 20, "DPO": 60, "CISO": 60, "ASSET_OWNER": 120}
    assert [s.within_min for s in result.steps] == sorted(s.within_min for s in result.steps)
    assert next(s for s in result.steps if s.role_id == "DPO").reason == "the asset holds personal data"


def test_no_dpo_on_an_asset_without_personal_data():
    assert "DPO" not in steps("AST-WAF-PROXY")


def test_the_dpo_is_never_slower_than_the_matrix_row():
    assert steps("AST-MOBILE-API", severity="critical")["DPO"] == 60            # personal-data rule: 60 min
    fast_matrix = {**MATRIX, "escalation": {**MATRIX["escalation"], "high": {**MATRIX["escalation"]["high"], "DPO": 5}}}
    result = escalate(EXAMPLE, ASSETS["AST-MOBILE-API"], fast_matrix, RULES)
    assert {s.role_id: s.within_min for s in result.steps}["DPO"] == 5          # the faster number wins


def test_tier_1_asset_is_raised_to_high():
    result = escalate(incident(severity="low", target_asset="AST-WAF-PROXY"), ASSETS["AST-WAF-PROXY"], MATRIX, RULES)
    assert result.severity_used == "high" and "Tier 1 asset: raised from low to high." in result.notes[0]


def test_tier_1_asset_already_at_high_gets_no_raise_note():
    result = escalate(incident(severity="high", target_asset="AST-WAF-PROXY"), ASSETS["AST-WAF-PROXY"], MATRIX, RULES)
    assert result.severity_used == "high" and result.notes == []


def test_tier_2_asset_is_not_raised():
    assert escalate(incident(severity="low"), ASSETS["AST-MOBILE-API"], MATRIX, RULES).severity_used == "low"


def test_critical_stays_critical_on_tier_1():
    assert escalate(incident(severity="critical"), ASSETS["AST-SHOP-WEB"], MATRIX, RULES).severity_used == "critical"


def test_missing_severity_is_treated_as_medium_and_says_so():
    result = escalate({k: v for k, v in EXAMPLE.items() if k != "severity"}, ASSETS["AST-MOBILE-API"], MATRIX, RULES)
    assert result.severity_used == "medium" and "treated as medium" in result.notes[0]


def test_false_positive_needs_only_the_duty_officer():
    result = escalate(incident(status="false_positive"), ASSETS["AST-MOBILE-API"], MATRIX, RULES)
    assert [s.role_id for s in result.steps] == ["DUTY_OFFICER"]


def test_every_severity_has_a_row_and_serious_means_faster():
    for level in ORDER:
        assert MATRIX["escalation"][level]["DUTY_OFFICER"] > 0
    times = [MATRIX["escalation"][level]["DUTY_OFFICER"] for level in ORDER]
    assert times == sorted(times, reverse=True)                                  # more serious = fewer minutes


@pytest.mark.parametrize("change,message", [
    (lambda m: m["escalation"].pop("low"), "no escalation row for severity 'low'"),
    (lambda m: m["escalation"]["low"].update(NOBODY=5), "unknown role 'NOBODY'"),
    (lambda m: m["escalation"]["low"].update(CSIRT_LEAD=0), "minutes must be a whole number above 0"),
    (lambda m: m["escalation"]["low"].update(CSIRT_LEAD=True), "minutes must be a whole number above 0"),
    (lambda m: m["rules"].update(personal_data_adds="NOBODY"), "unknown severity or role"),
])
def test_bad_matrix_stops_the_load(tmp_path: Path, change, message):
    matrix = yaml.safe_load(default_matrix_path().read_text(encoding="utf-8"))
    change(matrix)
    path = tmp_path / "csirt.yaml"
    path.write_text(yaml.safe_dump(matrix), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_matrix(path)
