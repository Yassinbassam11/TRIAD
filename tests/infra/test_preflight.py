"""Unit tests for the decision logic of scripts/preflight.py (H-02). No Docker needed."""

import importlib.util
import struct
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "preflight.py"
spec = importlib.util.spec_from_file_location("preflight", SCRIPT)
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("address, allowed", [
    ("127.0.0.1", True),
    ("::1", True),
    ("10.10.99.10", True),     # lab-mgmt: teammates on the lab switch
    ("0.0.0.0", False),        # all interfaces, incl. university Wi-Fi
    ("", False),               # Docker's empty HostIp also means all interfaces
    ("192.168.1.20", False),   # home / university network
    ("10.10.20.10", False),    # a lab segment, but not mgmt
])
def test_is_allowed_bind(address, allowed):
    assert preflight.is_allowed_bind(address) is allowed


def test_bad_bindings_reports_all_interfaces():
    container = {"HostConfig": {"PortBindings": {
        "5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": "5432"}],
        "8000/tcp": [{"HostIp": "", "HostPort": "8000"}],
    }}}
    assert preflight.bad_bindings(container) == ["0.0.0.0"]


def test_bad_bindings_without_published_ports():
    assert preflight.bad_bindings({"HostConfig": {"PortBindings": None}}) == []


@pytest.mark.parametrize("value, host", [
    ("https://10.10.99.1", "10.10.99.1"),
    ("https://10.10.99.2:8443/api/v2", "10.10.99.2"),
    ("10.10.20.30", "10.10.20.30"),
])
def test_host_of(value, host):
    assert preflight.host_of(value) == host


@pytest.mark.parametrize("address, inside", [
    ("10.10.20.10", True),
    ("10.10.99.2", True),
    ("10.10.40.5", False),
    ("8.8.8.8", False),
    ("fortigate.example.com", False),   # a name cannot be proven to be a lab address
])
def test_in_lab(address, inside):
    assert preflight.in_lab(address) is inside


def test_soar_hosts_outside_lab_fail(monkeypatch):
    for key in preflight.SOAR_HOST_SETTINGS:
        monkeypatch.delenv(key, raising=False)
    env = {"OPNSENSE_URL": "https://10.10.99.1", "WINRM_HOST": "192.168.1.5"}
    results = {name: state for state, name, _ in preflight.check_soar_hosts(env)}
    assert results["OPNSENSE_URL is a lab address"] == "PASS"
    assert results["WINRM_HOST is a lab address"] == "FAIL"
    assert results["FORTIGATE_URL is a lab address"] == "SKIP"


def test_role_problems_ok_when_each_role_has_only_its_schema():
    # Same format psql prints for ROLE_QUERY: boolean as text 'true' / 'false'.
    rows = [f"{role}:{schema}:{'true' if preflight.SERVICE_SCHEMAS[role] == schema else 'false'}"
            for role in preflight.SERVICE_SCHEMAS for schema in ("red", "blue", "grc")]
    assert preflight.role_problems(rows) == []


def test_role_problems_finds_cross_schema_access():
    rows = ["red_svc:red:true", "red_svc:blue:true", "blue_svc:blue:false"]
    assert preflight.role_problems(rows) == ["red_svc CAN use schema blue", "blue_svc cannot use schema blue"]


def test_parse_host_ports():
    assert preflight.parse_host_ports("10.0.0.1:443, uni.example.edu:80,") == [
        ("10.0.0.1", 443), ("uni.example.edu", 80)]
    assert preflight.parse_host_ports("") == []
    with pytest.raises(ValueError):
        preflight.parse_host_ports("10.0.0.1")


def test_read_env_file(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("# comment\nPLATFORM_BIND_IP=10.10.99.10\nEMPTY=\nQUOTED=\"x\"\n", encoding="utf-8")
    assert preflight.read_env_file(env_file) == {"PLATFORM_BIND_IP": "10.10.99.10", "EMPTY": "", "QUOTED": "x"}


def test_offline_check_skipped_outside_exercise():
    [(state, _, _)] = preflight.check_offline({}, exercise=False)
    assert state == "SKIP"


# ---------------------------------------------------------------- P4: Red allowlist (H-09)

SCOPE_SOURCE = '''
ALLOWED_NETWORKS: Final = (
    ip_network("127.0.0.1/32"),
    ip_network("10.10.10.0/24"),
    ip_network("10.10.20.0/24"),
    ip_network("172.30.0.0/24"),
)
PINNED_HOSTS: Final = MappingProxyType({"localhost": IPv4Address("127.0.0.1")})
'''


def test_red_allowlist_is_read_from_the_source():
    networks, pinned = preflight.red_allowlist(SCOPE_SOURCE)
    assert networks == preflight.APPROVED_RED_NETWORKS
    assert pinned == {"localhost": "127.0.0.1"}
    assert preflight.allowlist_problems(networks, pinned) == []


def test_real_red_scope_file_passes():
    state, _, detail = preflight.check_red_allowlist()
    assert state == "PASS", detail


@pytest.mark.parametrize("change, problem", [
    ('ip_network("10.10.20.0/24"),', 'ip_network("10.10.20.0/24"), ip_network("10.10.30.0/24"),'),  # Kali segment
    ('ip_network("172.30.0.0/24"),', 'ip_network("0.0.0.0/0"),'),
    ('ip_network("127.0.0.1/32"),', 'ip_network("127.0.0.0/8"),'),   # the wider form needs a decision first
])
def test_unapproved_network_fails(change, problem):
    networks, pinned = preflight.red_allowlist(SCOPE_SOURCE.replace(change, problem))
    assert any(p.startswith("NOT APPROVED") for p in preflight.allowlist_problems(networks, pinned))


def test_missing_network_and_extra_pinned_name_are_reported():
    extra = '"x.edu": IPv4Address("1.2.3.4"), "localhost"'
    source = SCOPE_SOURCE.replace('    ip_network("10.10.10.0/24"),\n', "").replace('"localhost"', extra)
    networks, pinned = preflight.red_allowlist(source)
    assert preflight.allowlist_problems(networks, pinned) == [
        "missing: 10.10.10.0/24", "pinned name NOT APPROVED: x.edu -> 1.2.3.4"]


# ---------------------------------------------------------------- P7: clock skew (H-09)

def ntp_reply(server_received: float, server_sent: float, mode: int = 4) -> bytes:
    def stamp(t: float) -> bytes:
        seconds = int(t)
        return struct.pack("!II", seconds + preflight.NTP_EPOCH_OFFSET, int((t - seconds) * 2**32))
    return bytes([0x20 | mode]) + bytes(31) + stamp(server_received) + stamp(server_sent)


def test_ntp_request_is_a_client_request():
    request = preflight.ntp_request()
    assert len(request) == 48 and request[0] & 0x07 == 3


@pytest.mark.parametrize("server_ahead", [0.0, 1.5, -3.0])
def test_ntp_offset(server_ahead):
    sent, received = 1_765_700_000.0, 1_765_700_000.2   # 0.2 s round trip, 0.1 s each way
    reply = ntp_reply(sent + 0.1 + server_ahead, sent + 0.1 + server_ahead)
    assert preflight.ntp_offset(reply, sent, received) == pytest.approx(server_ahead, abs=1e-3)


def test_ntp_offset_rejects_bad_replies():
    with pytest.raises(ValueError):
        preflight.ntp_offset(b"\x24" + bytes(10), 0, 0)
    with pytest.raises(ValueError):
        preflight.ntp_offset(ntp_reply(1.0, 1.0, mode=3), 0, 0)   # an echoed client packet


def test_clock_check_skipped_without_server(monkeypatch):
    monkeypatch.delenv("PREFLIGHT_NTP_SERVER", raising=False)
    assert preflight.check_clock({})[0] == "SKIP"


def test_clock_check_fails_when_no_server_answers(monkeypatch):
    monkeypatch.delenv("PREFLIGHT_NTP_SERVER", raising=False)
    state, _, detail = preflight.check_clock({"PREFLIGHT_NTP_SERVER": "127.0.0.1"})   # nothing on udp/123 here
    assert state == "FAIL" and "no valid NTP reply" in detail


@pytest.mark.parametrize("source", [
    # added after the list, so reading only the list would miss it
    SCOPE_SOURCE + 'ALLOWED_NETWORKS += (ip_network("0.0.0.0/0"),)\n',
    # built from a variable
    'EXTRA = ip_network("0.0.0.0/0")\n' + SCOPE_SOURCE.replace('ip_network("172.30.0.0/24"),',
                                                               'ip_network("172.30.0.0/24"), EXTRA,'),
    'WIDE = "0.0.0.0/0"\n' + SCOPE_SOURCE.replace('ip_network("172.30.0.0/24"),',
                                                   'ip_network("172.30.0.0/24"), ip_network(WIDE),'),
    SCOPE_SOURCE + 'ALLOWED_NETWORKS = ALLOWED_NETWORKS + MORE\n',
    SCOPE_SOURCE + 'PINNED_HOSTS = MappingProxyType(MORE)\n',
], ids=["augmented", "variable-element", "variable-argument", "concatenated", "pinned-from-a-variable"])
def test_an_allowlist_that_cannot_be_read_from_the_source_fails(source):
    networks, pinned = preflight.red_allowlist(source)
    assert any("NOT APPROVED" in p for p in preflight.allowlist_problems(networks, pinned))
