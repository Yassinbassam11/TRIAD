"""H-06: Windows Security and Sysmon records -> normalized_event, on Omar's real DC01 exports (H-03)."""

import json
from pathlib import Path

import pytest
from blue.normalize.event import ip_or_none, labels_from, make_event, parse_time, utc_text
from blue.normalize.pipeline import normalize
from blue.normalize.windows import SYSMON_CHANNEL, SYSMON_INSERTS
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


# ---- the live agent on DC01 (Fluent Bit winevtlog input, format captured in the lab on 24 Dec 2026)

def as_agent(record: dict) -> dict:
    """An export record in the shape the agent sends it: values without names, and Sysmon's names in the message."""
    time = parse_time(record["@timestamp"])
    message = "".join(f"{name}: {value}\r\n" for name, value in record["data"].items())
    return {"Channel": record["channel"], "EventID": record["event_id"], "Computer": record["computer"],
            "EventRecordID": record["record_id"], "TimeCreated": time.strftime("%Y-%m-%d %H:%M:%S +0000"),
            "Message": "Header:\r\n" + message, "StringInserts": list(record["data"].values())}


@pytest.mark.parametrize(("name", "source"), [("DC01_h03-verify_security.jsonl", "windows_security"),
                                             ("DC01_h03-verify_sysmon.jsonl", "sysmon")])
def test_live_agent_record_gives_the_same_event_as_the_export(name, source):
    records = [r for r in fixture(name) if r.get("data")]
    assert records
    own = ("event_id", "raw_log", "timestamp_utc")       # these three depend on the format itself
    for record in records:
        exported, live = normalize(source, "dc01", record), normalize(source, "dc01", as_agent(record))
        assert live is not None, record["event_id"]
        assert {k: v for k, v in live.items() if k not in own} == {k: v for k, v in exported.items() if k not in own}
        assert live["timestamp_utc"][:19] == exported["timestamp_utc"][:19]


def agent_security(code: int, values: list) -> dict:
    return {"Channel": "Security", "EventID": code, "Computer": "DC01.horusmart.lab", "EventRecordID": 1,
            "TimeCreated": "2026-12-24 17:32:07 +0000", "Message": "", "StringInserts": values}


def test_live_failed_logon_has_what_the_spraying_rule_needs():
    values = ["S-1-0-0", "-", "-", "0x0", "S-1-0-0", "helpdesk01", "HORUSMART", "0xc000006d", "%%2313", "0xc000006a",
              3, "NtLmSsp ", "NTLM", "RUNNER", "-", "-", 0, "0x0", "-", "10.10.30.50", "50123"]
    event = normalize("windows_security", "dc01", agent_security(4625, values))
    assert (event["action"], event["user"], event["src_ip"], event["src_port"], event["host_id"]) == (
        "logon_failure", "helpdesk01", "10.10.30.50", 50123, "DC01")
    assert event["timestamp_utc"] == "2026-12-24T17:32:07.000Z"


def test_live_rc4_ticket_gets_the_kerberoasting_hint():
    values = ["helpdesk01@HORUSMART.LAB", "HORUSMART.LAB", "svc_sql", "S-1-5-21-1-2-3-1110", "0x40810000", "0x17",
              "::ffff:10.10.30.50", "50124", "0x0", "{00000000-0000-0000-0000-000000000000}", "-"]
    event = normalize("windows_security", "dc01", agent_security(4769, values))
    assert (event["action"], event["mitre_hint"], event["user"], event["src_ip"]) == (
        "kerberos_service_ticket", "T1558.003", "helpdesk01", "10.10.30.50")


def test_live_record_with_missing_fields_is_not_guessed():
    assert normalize("windows_security", "dc01", agent_security(4625, ["S-1-0-0", "-"])) is None
    assert normalize("windows_security", "dc01", {**agent_security(4624, []), "StringInserts": "text"}) is None
    sysmon = {**agent_security(1, []), "Channel": "Microsoft-Windows-Sysmon/Operational"}
    assert normalize("sysmon", "dc01", sysmon) is None


def agent_sysmon(code: int, **changed) -> dict:
    """A live Sysmon record: every field "-" except the given ones, in the message and in StringInserts."""
    data = {**dict.fromkeys(SYSMON_INSERTS[code], "-"), "UtcTime": "2026-12-24 17:32:06.123", **changed}
    message = "Header:\r\n" + "".join(f"{name}: {value}\r\n" for name, value in data.items())
    return {**agent_security(code, list(data.values())), "Channel": SYSMON_CHANNEL, "Message": message}


@pytest.mark.parametrize("line_break", ["\r\n", "\n"])
def test_a_line_break_in_a_command_cannot_forge_another_field(line_break):
    """Review of PR #211 (Ahmed): the text after the line break used to become the event's user."""
    command = f"cmd.exe /c rem{line_break}User: HORUSMART\\backup_admin"
    event = normalize("sysmon", "dc01", agent_sysmon(1, CommandLine=command, User="HORUSMART\\helpdesk01"))
    assert event["user"] == "HORUSMART\\helpdesk01"
    assert event["process"] == command                # the whole command is kept, nothing is cut off


def test_a_line_break_cannot_forge_addresses_or_the_registry_key():
    run_key = "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x"
    forged = f"x\r\nDestinationIp: 10.10.20.10\r\nTargetObject: {run_key}"
    event = normalize("sysmon", "dc01", agent_sysmon(3, Image=forged, SourceIp="10.10.20.30", SourcePort="50000",
                                                     DestinationIp="10.10.99.10", DestinationPort="8090"))
    assert (event["src_ip"], event["src_port"], event["dst_ip"], event["dst_port"]) == (
        "10.10.20.30", 50000, "10.10.99.10", 8090)
    event = normalize("sysmon", "dc01", agent_sysmon(13, Image=forged, TargetObject="HKLM\\System\\harmless"))
    assert event["mitre_hint"] is None


def test_live_sysmon_record_in_another_layout_is_not_guessed():
    record = agent_sysmon(1)
    for values in (record["StringInserts"][:-1], [*record["StringInserts"], "new field"],
                   ["shifted", *record["StringInserts"][:-1]]):
        assert normalize("sysmon", "dc01", {**record, "StringInserts": values}) is None


def test_live_sysmon_event_without_a_known_layout_is_kept_without_fields():
    record = {**agent_security(5, ["-", "2026-12-24 17:32:06.123"]), "Channel": SYSMON_CHANNEL,
              "Message": "Process terminated:\r\nUser: HORUSMART\\backup_admin\r\n"}
    event = normalize("sysmon", "dc01", record)
    assert (event["event_code"], event["action"], event["user"]) == ("5", None, None)
    assert event["timestamp_utc"] == "2026-12-24T17:32:07.000Z"


def test_live_unknown_event_id_is_kept_without_fields():
    event = normalize("windows_security", "dc01", agent_security(5156, ["a", "b"]))
    assert (event["event_code"], event["action"], event["user"]) == ("5156", None, None)
