"""H-06: Windows Security and Sysmon records -> normalized_event, on Omar's real DC01 exports (H-03)."""

import json
from pathlib import Path

import pytest
from blue.normalize.event import ip_or_none, labels_from, make_event, parse_time, utc_text
from blue.normalize.pipeline import normalize
from jsonschema import Draft202012Validator

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
SCHEMA = json.loads((ROOT / "contracts/schemas/normalized_event.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)


def fixture(name: str) -> list[dict]:
    lines = (ROOT / "tests/fixtures/windows" / name).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


SECURITY = fixture("DC01_h03-verify_security.jsonl")
SYSMON = fixture("DC01_h03-verify_sysmon.jsonl")


def by_record_id(records: list[dict], source: str) -> dict[int, dict]:
    return {r["record_id"]: normalize(source, "dc01", r) for r in records}


def test_every_fixture_record_is_a_valid_normalized_event():
    events = [normalize("windows_security", "dc01", r) for r in SECURITY]
    events += [normalize("sysmon", "dc01", r) for r in SYSMON]
    assert len(events) == 353 and None not in events
    for event in events:
        errors = [e.message for e in VALIDATOR.iter_errors(event)]
        assert errors == [], (event["event_code"], errors)
    assert len({e["event_id"] for e in events}) == 353   # one ID per record


def test_kerberos_service_ticket():
    event = by_record_id(SECURITY, "windows_security")[4353]   # klist get MSSQLSvc/... (svc_sql)
    assert event["action"] == "kerberos_service_ticket"
    assert event["event_code"] == "4769"
    assert event["user"] == "Administrator"
    assert event["host_id"] == "DC01"
    assert event["src_ip"] == "::1"
    assert event["mitre_hint"] is None              # AES ticket (0x12): not the RC4 Kerberoasting pattern
    assert event["timestamp_utc"] == "2026-12-07T11:55:34.786Z"


def test_rc4_service_ticket_gets_kerberoasting_hint():
    record = next(r for r in SECURITY if r["event_id"] == 4769)
    record = {**record, "data": {**record["data"], "TicketEncryptionType": "0x17"}}
    assert normalize("windows_security", "dc01", record)["mitre_hint"] == "T1558.003"


def test_failed_kerberos_preauth():
    event = next(normalize("windows_security", "dc01", r) for r in SECURITY if r["event_id"] == 4771)
    assert event["action"] == "kerberos_preauth_failure"
    assert event["user"] == "helpdesk01"
    assert event["mitre_hint"] == "T1110"


def test_process_creation_keeps_command_line():
    event = by_record_id(SECURITY, "windows_security")[4351]
    assert event["action"] == "process_start"
    assert event["process"].endswith("klist.exe\" get MSSQLSvc/lnx-app01.horusmart.lab:1433")


def test_sysmon_process_and_dns():
    events = [normalize("sysmon", "dc01", r) for r in SYSMON]
    process = next(e for e in events if e["event_code"] == "1")
    assert process["source"] == "sysmon" and process["action"] == "process_start"
    assert process["user"] == "HORUSMART\\Administrator"
    assert {e["action"] for e in events} == {"process_start", "dns_query"}


def test_sysmon_22_fills_dns_query_like_unbound():
    """Ganna's G-03 features read dns_query; Sysmon 22 (DNS on Windows) must fill it, in the Unbound form."""
    events = [normalize("sysmon", "dc01", r) for r in SYSMON]
    dns = [e for e in events if e["event_code"] == "22"]
    assert dns and all(e["dns_query"] and not e["dns_query"].endswith(".") for e in dns)
    assert "DC01.horusmart.lab" in {e["dns_query"] for e in dns}           # real DC01 export, 7 Dec
    assert all(e.get("dns_query") is None for e in events if e["event_code"] != "22")
    trailing = {**SYSMON[0], "event_id": 22, "data": {"UtcTime": "2026-12-07 11:54:44.655", "QueryName": "x.lab."}}
    assert normalize("sysmon", "dc01", trailing)["dns_query"] == "x.lab"


def test_unknown_shape_is_not_guessed():
    assert normalize("windows_security", "dc01", {"Message": "some other agent format"}) is None
    assert normalize("web_proxy", "proxy", {"log": "not parsed yet"}) is None


@pytest.mark.parametrize("value, expected", [
    ("::ffff:10.10.30.50", "10.10.30.50"), ("10.10.20.10", "10.10.20.10"), ("-", None), ("DC01", None)])
def test_ip_or_none(value, expected):
    assert ip_or_none(value) == expected


def test_times_are_utc_with_z():
    assert utc_text(parse_time("2026-12-07 11:56:09.727")) == "2026-12-07T11:56:09.727Z"      # no zone = UTC
    assert utc_text(parse_time("2026-12-07T13:56:09+02:00")) == "2026-12-07T11:56:09.000Z"


def test_labels_hold_only_run_id_and_stage():
    raw = 'GET /api x-exercise-run-id="EXR-20261215-AB1" X-Attack-Stage: exploit'
    assert labels_from(raw) == {"exercise_run_id": "EXR-20261215-AB1", "attack_stage": "exploit"}
    event = make_event(source="web_proxy", host_id="proxy", timestamp=parse_time("2026-12-15T10:00:00Z"), raw_log=raw)
    assert VALIDATOR.is_valid(event)
    assert set(event["labels"]) <= {"exercise_run_id", "attack_stage"}    # DEP-02: nothing else


def test_make_event_refuses_unknown_fields():
    with pytest.raises(ValueError):
        make_event(source="sysmon", host_id="DC01", timestamp=parse_time("2026-12-07T00:00:00Z"), raw_log="x",
                   auth_burst_rate=14)
