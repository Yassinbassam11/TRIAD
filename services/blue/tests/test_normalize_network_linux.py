"""H-06: firewall, IDS, DNS and Linux lines -> normalized_event.

Synthetic lines written in each product's log format (no real logs yet: the lab hosts come with H-03).
Replace or extend them with real lines once the lab sends logs (H-05).
"""

import json
from pathlib import Path

import pytest
from blue.normalize.linux import sockaddr
from blue.normalize.pipeline import normalize
from jsonschema import Draft202012Validator

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
VALIDATOR = Draft202012Validator(
    json.loads((ROOT / "contracts/schemas/normalized_event.schema.json").read_text(encoding="utf-8")))

FILTERLOG = ('<134>1 2026-12-08T10:00:00.120Z opnsense.horusmart.lab filterlog 4321 - [meta sequenceId="1"] '
             "96,,,b7e1,vtnet2,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,10.10.30.50,10.10.20.10,51234,445,0,S,1,,64240,,mss")
SURICATA = ('<33>1 2026-12-08T10:00:01.000Z opnsense.horusmart.lab suricata 999 - [meta sequenceId="2"] '
            "[1:9000001:1] TRIAD TEST synthetic alert [Classification: Misc activity] [Priority: 3] "
            "{TCP} 10.10.30.50:40000 -> 10.10.20.30:22")
UNBOUND = ('<30>1 2026-12-08T10:00:02.000Z opnsense.horusmart.lab unbound 77 - [meta sequenceId="3"] '
           "[77:0] info: 10.10.20.10 aGVsbG8.tunnel.example. TXT IN")
FORTIGATE = ('<189>date=2026-12-08 time=10:00:03 devname="FGT-LAB" devid="FGVMEV0000000000" logid="0000000013" '
             'type="traffic" subtype="forward" level="notice" srcip=10.10.30.50 srcport=40001 dstip=10.10.10.20 '
             'dstport=80 action="deny" policyid=0 service="HTTP"')
AUTH_FAIL = ("2026-12-08T10:00:04.123456+00:00 lnx-app01 sshd[1201]: Failed password for invalid user admin "
             "from 10.10.30.50 port 51515 ssh2")
SUDO = ("2026-12-08T10:00:05.000000+00:00 lnx-app01 sudo:   webadm : TTY=pts/0 ; PWD=/home/webadm ; USER=root ; "
        "COMMAND=/usr/bin/id")
AUDIT_SYSCALL = ('type=SYSCALL msg=audit(1796724006.250:812): arch=c000003e syscall=42 success=no exit=-115 '
                 'a0=3 a1=7ffd a2=10 a3=0 items=0 ppid=1180 pid=1201 auid=1001 uid=1001 gid=1001 tty=pts0 ses=3 '
                 'comm="curl" exe="/usr/bin/curl" key="outbound"\x1dAUID="webadm" UID="webadm"')
AUDIT_SOCKADDR = "type=SOCKADDR msg=audit(1796724006.250:812): saddr=020001BB0A0A1E320000000000000000"


def run(source: str, host: str, key: str, line: str) -> dict:
    event = normalize(source, host, {key: line, "collected_at": "2026-12-08T10:00:09Z"})
    assert event is not None
    assert [e.message for e in VALIDATOR.iter_errors(event)] == []
    return event


def test_opnsense_filterlog_block():
    e = run("opnsense", "syslog", "message", FILTERLOG)
    assert (e["source"], e["host_id"], e["action"]) == ("opnsense", "OPNSENSE", "deny")
    assert (e["src_ip"], e["dst_ip"], e["src_port"], e["dst_port"]) == ("10.10.30.50", "10.10.20.10", 51234, 445)
    assert e["timestamp_utc"] == "2026-12-08T10:00:00.120Z"


def test_suricata_alert_from_the_opnsense_stream():
    e = run("opnsense", "syslog", "message", SURICATA)
    assert (e["source"], e["action"], e["event_code"]) == ("suricata", "ids_alert", "9000001")
    assert e["rule_name"] == "TRIAD TEST synthetic alert"
    assert (e["src_ip"], e["dst_ip"], e["dst_port"]) == ("10.10.30.50", "10.10.20.30", 22)


def test_unbound_dns_query():
    e = run("opnsense", "syslog", "message", UNBOUND)
    assert (e["action"], e["event_code"], e["src_ip"]) == ("dns_query", "TXT", "10.10.20.10")
    assert e["dns_query"] == "aGVsbG8.tunnel.example"


def test_fortigate_traffic_deny():
    e = run("fortigate", "syslog", "message", FORTIGATE)
    assert (e["host_id"], e["action"], e["event_code"]) == ("FGT-LAB", "deny", "0000000013")
    assert (e["src_ip"], e["dst_ip"], e["dst_port"]) == ("10.10.30.50", "10.10.10.20", 80)
    assert e["timestamp_utc"] == "2026-12-08T10:00:03.000Z"


def test_ssh_failed_password():
    e = run("linux_auth", "lnx-app01", "log", AUTH_FAIL)
    assert (e["host_id"], e["action"], e["user"], e["src_ip"]) == ("LNX-APP01", "logon_failure", "admin", "10.10.30.50")
    assert e["mitre_hint"] == "T1110"


def test_sudo_command():
    e = run("linux_auth", "lnx-app01", "log", SUDO)
    assert (e["action"], e["user"], e["process"]) == ("sudo_command", "webadm", "/usr/bin/id")


def test_auditd_outbound_connect_and_its_address():
    syscall = run("auditd", "lnx-app01", "log", AUDIT_SYSCALL)
    assert (syscall["action"], syscall["process"], syscall["user"]) == ("network_connect", "/usr/bin/curl", "webadm")
    assert syscall["timestamp_utc"] == "2026-12-08T10:00:06.250Z"
    address = run("auditd", "lnx-app01", "log", AUDIT_SOCKADDR)
    assert (address["dst_ip"], address["dst_port"]) == ("10.10.30.50", 443)


def test_sockaddr_ignores_unix_sockets():
    assert sockaddr("01002F72756E") == (None, None)
    assert sockaddr("zz") == (None, None)


@pytest.mark.parametrize("source, key, line", [
    ("opnsense", "message", "not syslog at all"),
    ("fortigate", "message", "<189>hello world"),
    ("linux_auth", "log", "Dec  8 10:00:00 lnx-app01 sshd[1]: old RFC 3164 format"),
    ("auditd", "log", "type=SYSCALL without msg"),
    ("opnsense", "message", 42),
])
def test_unknown_lines_are_not_guessed(source, key, line):
    assert normalize(source, "x", {key: line}) is None


# Real OPNsense lines of 20 Dec: the RFC5424 box was not ticked, so it sent the old BSD format.
BSD_HEAD = "<134>Dec 20 21:12:06 OPNsense.internal "


def bsd(text: str, collected_at: str = "2026-12-20T21:12:05.934256Z") -> dict:
    return normalize("opnsense", "syslog", {"message": text, "collected_at": collected_at})


def test_opnsense_bsd_format_is_read():
    e = bsd(BSD_HEAD + "filterlog[65905]: 9,,,02f4bab031b57d1e30553ce08e0ec131,vtnet4,match,block,in,4,0x0,,128,354,0,"
                       "none,17,udp,328,0.0.0.0,255.255.255.255,68,67,308")
    assert (e["host_id"], e["action"], e["dst_ip"], e["dst_port"]) == ("OPNSENSE", "deny", "255.255.255.255", 67)
    assert e["timestamp_utc"] == "2026-12-20T21:12:06.000Z"
    query = bsd("<30>Dec 20 21:29:44 OPNsense.internal unbound[11988]: [11988:0] info: 10.10.20.50 "
                "0000.krjesqkeebwgcyramv4gm2lmeb2gk43u.cdn-sync.horusmart.lab. TXT IN")
    assert (query["action"], query["src_ip"], query["event_code"]) == ("dns_query", "10.10.20.50", "TXT")
    arp = bsd("<6>Dec  9 21:29:44 OPNsense.internal kernel: arp: 10.10.20.30 moved from 00:50:00:00:05:00 to "
              "00:50:00:00:09:00 on vtnet1")
    assert (arp["action"], arp["timestamp_utc"]) == ("arp_change", "2026-12-09T21:29:44.000Z")


@pytest.mark.parametrize(("stamp", "collected_at", "expected"), [
    ("Dec 31 23:59:59", "2027-01-01T00:00:01.000Z", "2026-12-31T23:59:59.000Z"),     # arrived after midnight
    ("Jan  1 00:00:01", "2026-12-31T23:59:59.000Z", "2027-01-01T00:00:01.000Z"),     # its clock is 2 s ahead
    ("Feb 29 10:00:00", "2028-02-29T10:00:01.000Z", "2028-02-29T10:00:00.000Z"),
])
def test_bsd_year_comes_from_the_arrival_time(stamp, collected_at, expected):
    line = f"<30>{stamp} OPNsense.internal unbound[1]: [1:0] info: service stopped (unbound 1.26.3)."
    assert bsd(line, collected_at)["timestamp_utc"] == expected


def test_suricata_notice_is_not_an_alert_and_not_a_dead_letter():
    e = bsd("<173>Dec 20 21:42:22 OPNsense.internal suricata[65890]: [100101] <Notice> -- Signal Received.  "
            "Stopping engine.")
    assert (e["source"], e["process"], e.get("action")) == ("opnsense", "suricata", None)


# The O-02 runner frame (lab/attack_runner: syslog_packet + marker_line), as sent on 20 Dec (EXR-20261220-NET01).
MARKER = "<133>1 2026-12-20T21:28:35.400Z attack-runner triad-runner - - - triad_run start EXR-20261220-NET01 {when}"


@pytest.mark.parametrize("event, code", [("start", "run_start"), ("end", "run_end")])
def test_run_marker_becomes_an_other_event_timed_by_the_runner(event, code):
    line = MARKER.replace("start", event, 1).format(when="2026-12-20T21:28:36.345Z")
    e = normalize("opnsense", "syslog", {"message": line})          # port 5514 tags everything opnsense.syslog
    assert list(VALIDATOR.iter_errors(e)) == []
    assert (e["source"], e["action"], e["event_code"], e["host_id"]) == ("other", "run_marker", code, "ATTACK-RUNNER")
    assert e["timestamp_utc"] == "2026-12-20T21:28:36.345Z"         # the runner's clock, not the syslog header
    assert e["labels"] == {"exercise_run_id": "EXR-20261220-NET01"}


@pytest.mark.parametrize("text", [
    "triad_run pause EXR-20261220-NET01 2026-12-20T21:28:36.345Z",   # unknown event
    "triad_run start EXR-BAD 2026-12-20T21:28:36.345Z",              # not a run ID
    "triad_run start EXR-20261220-NET01 yesterday",                  # not a time
    "something else from the runner",
])
def test_other_runner_text_is_not_guessed(text):
    line = f"<133>1 2026-12-20T21:28:35.400Z attack-runner triad-runner - - - {text}"
    assert normalize("opnsense", "syslog", {"message": line}) is None


def test_markers_never_become_ml_windows():
    """G-03 drops source "other" (services/ml/ml/windows.py), so a marker is metadata only (detect/README.md)."""
    from ml.windows import make_windows

    e = normalize("opnsense", "syslog", {"message": MARKER.format(when="2026-12-20T21:28:36.345Z")})
    assert make_windows([e]) == []


# FreeBSD kernel ARP warning, as OPNsense sends it in RFC 5424 with application "kernel" (O-02 network scenario).
ARP_MOVED = ("<4>1 2026-12-20T21:29:01.512Z opnsense.horusmart.lab kernel - - - "
             "arp: 10.10.20.30 moved from 50:00:00:03:00:00 to 00:50:56:c0:00:02 on vtnet1")


def test_arp_moved_is_the_arp_spoofing_signal():
    e = normalize("opnsense", "syslog", {"message": ARP_MOVED})
    assert list(VALIDATOR.iter_errors(e)) == []
    assert (e["action"], e["event_code"], e["mitre_hint"]) == ("arp_change", "arp_moved", "T1557.002")
    assert (e["dst_ip"], e["host_id"], e["source"]) == ("10.10.20.30", "OPNSENSE", "opnsense")
    assert "00:50:56:c0:00:02" in e["raw_log"]                      # the new MAC (the attacker) stays visible


def test_other_kernel_lines_are_not_arp_signals():
    line = "<6>1 2026-12-20T21:29:01.512Z opnsense.horusmart.lab kernel - - - vtnet1: link state changed to UP"
    e = normalize("opnsense", "syslog", {"message": line})
    assert e["action"] is None and e["mitre_hint"] is None and e["process"] == "kernel"


def test_systemd_user_session_line_is_read():
    """Real line of LNX-APP01, 24 Dec: written each time SOAR logs in over SSH. The program name has brackets."""
    e = run("linux_auth", "lnx-app01", "log",
            "2026-12-24T17:55:38.017116+00:00 lnx-app01 (systemd): pam_unix(systemd-user:session): session opened "
            "for user triad-soar(uid=1002) by triad-soar(uid=0)")
    assert (e["process"], e["action"], e["host_id"]) == ("(systemd)", None, "LNX-APP01")
