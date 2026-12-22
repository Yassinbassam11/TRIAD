"""Unit tests for scripts/lab/make_lab_certs.py (H-07). A real TLS handshake on 127.0.0.1, no lab needed."""

import datetime
import importlib.util
import ipaddress
import socket
import ssl
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("make_lab_certs", ROOT / "scripts" / "lab" / "make_lab_certs.py")
certs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(certs)

pytestmark = pytest.mark.unit

LAB = {"OPNSENSE_URL": "https://10.10.99.1", "FORTIGATE_URL": "https://10.10.99.2"}


@pytest.fixture(autouse=True)
def no_shell_env(monkeypatch):
    for name in ("OPNSENSE_URL", "FORTIGATE_URL", "SOAR_SECRETS_DIR"):
        monkeypatch.delenv(name, raising=False)


def handshake(tmp_path: Path, address: str, server_name: str) -> None:
    """Serve one TLS connection with a certificate for `address` and connect the way blue-soar does."""
    now = datetime.datetime.now(datetime.UTC)
    ca_key, ca_cert = certs.make_ca(now)
    key, cert = certs.make_server_cert(ca_key, ca_cert, "test", ipaddress.ip_address(address), now)
    (tmp_path / "ca.pem").write_bytes(certs.pem(ca_cert))
    (tmp_path / "srv.crt").write_bytes(certs.pem(cert) + certs.pem(ca_cert))
    (tmp_path / "srv.key").write_bytes(certs.key_pem(key))

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(tmp_path / "srv.crt", tmp_path / "srv.key")
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        try:
            with server_ctx.wrap_socket(conn, server_side=True):
                pass
        except (ssl.SSLError, OSError):
            pass  # the client refused the certificate

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client_ctx = ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))  # what httpx verify=<file> does
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with client_ctx.wrap_socket(raw, server_hostname=server_name):
                pass
    finally:
        thread.join(timeout=5)
        listener.close()


def test_certificate_for_the_address_passes_the_tls_check(tmp_path):
    handshake(tmp_path, "127.0.0.1", "127.0.0.1")


def test_certificate_for_another_address_fails_the_tls_check(tmp_path):
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(tmp_path, "127.0.0.2", "127.0.0.1")


def test_addresses_come_from_the_device_urls():
    addresses = certs.device_addresses(LAB)
    assert {name: str(ip) for name, ip in addresses.items()} == {
        "opnsense-mgmt": "10.10.99.1", "fortigate-mgmt": "10.10.99.2"}


@pytest.mark.parametrize("url", ["https://192.168.1.1", "https://10.10.20.10", "https://fortigate.local", ""])
def test_only_lab_mgmt_addresses_are_accepted(url):
    with pytest.raises(SystemExit):
        certs.device_addresses({**LAB, "FORTIGATE_URL": url})


def test_writes_chain_and_keys_but_never_the_ca_key(tmp_path):
    files = certs.write_all(tmp_path, certs.device_addresses(LAB))
    assert sorted(path.name for path in files) == sorted(path.name for path in tmp_path.iterdir())
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "fortigate-mgmt.crt", "fortigate-mgmt.key", "lab-ca.pem", "opnsense-mgmt.crt", "opnsense-mgmt.key"]
    assert (tmp_path / "lab-ca.pem").read_text().count("BEGIN CERTIFICATE") == 1
    assert (tmp_path / "fortigate-mgmt.crt").read_text().count("BEGIN CERTIFICATE") == 2  # device + CA


def test_existing_certificates_are_kept_without_force(tmp_path):
    certs.write_all(tmp_path, certs.device_addresses(LAB))
    before = (tmp_path / "lab-ca.pem").read_bytes()
    with pytest.raises(SystemExit):
        certs.write_all(tmp_path, certs.device_addresses(LAB))
    assert (tmp_path / "lab-ca.pem").read_bytes() == before
    certs.write_all(tmp_path, certs.device_addresses(LAB), force=True)
    assert (tmp_path / "lab-ca.pem").read_bytes() != before
