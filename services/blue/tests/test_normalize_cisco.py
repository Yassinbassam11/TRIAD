"""H-04 / H-06: Cisco ASA syslog -> normalized_event (simulated: no Cisco device in the lab, D-008).

The sample lines in tests/fixtures/cisco_asa/asa_syslog.txt were written by the team in the formats of Cisco's ASA
syslog message guide, with lab addresses. Replace them with real lines if an ASAv ever sends to the aggregator.
"""

import json
from pathlib import Path

import pytest
from blue.normalize.pipeline import normalize
from jsonschema import Draft202012Validator

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
VALIDATOR = Draft202012Validator(
    json.loads((ROOT / "contracts/schemas/normalized_event.schema.json").read_text(encoding="utf-8")))
SAMPLES = (ROOT / "tests/fixtures/cisco_asa/asa_syslog.txt").read_text(encoding="utf-8").splitlines()


def sample(text: str) -> str:
    """The one sample line that contains `text`."""
    [line] = [line for line in SAMPLES if text in line]
    return line


def run(line: str) -> dict:
    event = normalize("cisco_asa", "syslog", {"message": line, "collected_at": "2026-12-14T19:30:00Z"})
    assert event is not None
    assert [e.message for e in VALIDATOR.iter_errors(event)] == []
    assert event["source"] == "cisco_asa"
    return event


def picked(event: dict, *keys: str) -> tuple:
    return tuple(event.get(k) for k in keys)


NET = ("action", "src_ip", "src_port", "dst_ip", "dst_port")


def test_every_sample_line_is_a_valid_event():
    assert len(SAMPLES) == 13
    for line in SAMPLES:
        run(line)


def test_header_device_time_and_message_id():
    e = run(sample("Deny tcp"))
    assert e["host_id"] == "ASA-LAB"
    assert e["timestamp_utc"] == "2026-12-14T19:20:03.000Z"   # legacy time, no zone = UTC
    assert e["event_code"] == "106023"
    assert e["raw_log"] == sample("Deny tcp")


def test_rfc5424_timestamp():
    assert run(sample("%ASA-6-605004"))["timestamp_utc"] == "2026-12-14T19:20:06.000Z"


def test_no_timestamp_or_device_id_uses_collected_at_and_default_name():
    e = run(sample("connection 4713"))
    assert (e["host_id"], e["timestamp_utc"]) == ("ASA", "2026-12-14T19:30:00.000Z")


def test_acl_deny_with_ports_and_acl_name():
    e = run(sample("Deny tcp"))
    assert picked(e, *NET) == ("deny", "10.10.30.50", 40000, "10.10.20.10", 445)
    assert e["rule_name"] == "OUTSIDE_IN"


def test_icmp_deny_has_no_ports():
    assert picked(run(sample("Deny icmp")), *NET) == ("deny", "10.10.30.50", None, "10.10.20.10", None)


def test_inbound_tcp_denied():
    assert picked(run(sample("%ASA-2-106001")), *NET) == ("deny", "10.10.30.50", 40001, "10.10.10.20", 22)


def test_access_list_permitted_and_denied():
    assert picked(run(sample("permitted tcp")), *NET, "rule_name") == (
        "allow", "10.10.30.50", 40002, "10.10.10.20", 443, "OUTSIDE_IN")
    assert picked(run(sample("denied udp")), *NET) == ("deny", "10.10.30.50", 40003, "10.10.20.10", 161)


def test_built_connection_direction_decides_who_started_it():
    # inbound: the outside host opened the connection
    built = sample("Built inbound TCP connection 4711")
    assert picked(run(built), *NET) == ("allow", "10.10.30.50", 51234, "10.10.10.20", 80)
    # outbound: the inside host opened it, although the ASA prints the outside side first
    assert picked(run(sample("%ASA-6-302015")), *NET) == ("allow", "10.10.20.10", 60000, "10.10.30.1", 53)


def test_management_logins():
    assert picked(run(sample("%ASA-6-605004")), "action", "user", "src_ip", "dst_ip") == (
        "logon_failure", "admin", "10.10.30.50", "10.10.30.2")
    assert picked(run(sample("%ASA-6-605005")), "action", "user", "src_ip") == (
        "logon_success", "triad-soar", "10.10.99.10")


def test_aaa_rejected():
    assert picked(run(sample("%ASA-6-113015")), "action", "user", "src_ip", "rule_name") == (
        "logon_failure", "jdoe", "10.10.30.50", "Invalid password")


def test_threat_detection():
    assert picked(run(sample("%ASA-4-733100")), "action", "rule_name") == ("threat_detected", "Scanning")


def test_other_message_ids_keep_only_the_id():
    e = run(sample("%ASA-6-302014"))
    assert e["event_code"] == "302014"
    assert all(e.get(k) is None for k in NET)


def test_ftd_prefix_and_fqdn_device():
    line = sample("%ASA-2-106001").replace("ASA-LAB", "asa-lab.horusmart.lab").replace("%ASA-", "%FTD-")
    assert run(line)["host_id"] == "ASA-LAB"


@pytest.mark.parametrize("line", [
    "<166>Dec 14 2026 19:20:01 ASA-LAB : hello world",
    "<166>%ASA-6-30201: short id",
    "<189>date=2026-12-14 time=19:20:01 devname=FGT-LAB logid=0000000013",
    42,
])
def test_unknown_lines_are_not_guessed(line):
    assert normalize("cisco_asa", "syslog", {"message": line}) is None
