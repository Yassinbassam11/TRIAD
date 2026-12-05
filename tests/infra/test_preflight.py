"""Unit tests for the decision logic of scripts/preflight.py (H-02). No Docker needed."""

import importlib.util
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
