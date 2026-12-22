"""Lab certificates for the SOAR firewall APIs (H-07). Owner: Hamza.

blue-soar checks TLS against SOAR_CA_BUNDLE and never switches the check off. The self-signed certificates that
OPNsense and the FortiGate make for themselves do not name 10.10.99.1 / 10.10.99.2, so that check would fail. This
script makes a small lab CA, signs one web certificate per device for the address in OPNSENSE_URL and FORTIGATE_URL
(.env), and then drops the CA key, so the CA can never sign anything else.

    python scripts/lab/make_lab_certs.py            # files go to SOAR_SECRETS_DIR (default lab/soar/secrets)
    python scripts/lab/make_lab_certs.py --force    # make new ones (the old ones must then be imported again)

Output (git ignores lab/soar/secrets):
    lab-ca.pem                       the CA certificate only: SOAR_CA_BUNDLE=/run/soar/lab-ca.pem
    opnsense-mgmt.crt / .key         import on OPNsense: System > Trust > Certificates, then use it for the web GUI
    fortigate-mgmt.crt / .key        import on the FortiGate as "triad-mgmt" (lab/fortigate/README.md)
Delete the two .key files from the services host once they are imported.
"""

import argparse
import datetime
import ipaddress
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[2]
LAB_MGMT = ipaddress.ip_network("10.10.99.0/24")  # the devices' API addresses live on lab-mgmt (LAB_LINK.md)
DEVICES = {"opnsense-mgmt": "OPNSENSE_URL", "fortigate-mgmt": "FORTIGATE_URL"}
CA_DAYS = 90
CERT_DAYS = 60


def read_env_file(path: Path) -> dict[str, str]:
    """KEY=value lines of .env; comments and blank lines skipped."""
    values: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    return values


def device_addresses(env: dict[str, str]) -> dict[str, ipaddress.IPv4Address]:
    """Name -> address from the device URLs. Only lab-mgmt addresses are accepted (SOAR uses lab addresses only)."""
    addresses = {}
    for name, variable in DEVICES.items():
        url = os.environ.get(variable) or env.get(variable, "")
        host = urlsplit(url).hostname or ""
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise SystemExit(f"{variable}={url!r}: needs an https:// URL with a lab IP address") from None
        if address not in LAB_MGMT:
            raise SystemExit(f"{variable}: {address} is not on lab-mgmt {LAB_MGMT}")
        addresses[name] = address
    return addresses


def new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_ca(now: datetime.datetime) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = new_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TRIAD lab CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=CA_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def make_server_cert(ca_key: rsa.RSAPrivateKey, ca_cert: x509.Certificate, name: str,
                     address: ipaddress.IPv4Address, now: datetime.datetime) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """A web certificate that names the device by its IP address (the URL SOAR calls)."""
    key = new_key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=CERT_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(address)]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def key_pem(key: rsa.RSAPrivateKey) -> bytes:
    # Traditional unencrypted PEM: both OPNsense and the FortiGate import it.
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())


def write_all(out: Path, addresses: dict[str, ipaddress.IPv4Address], force: bool = False) -> list[Path]:
    """Writes lab-ca.pem and one .crt/.key pair per device. The CA key is never written."""
    files = [out / "lab-ca.pem"] + [out / f"{name}.{ext}" for name in addresses for ext in ("crt", "key")]
    existing = [path.name for path in files if path.exists()]
    if existing and not force:
        raise SystemExit(f"already there: {', '.join(existing)} (use --force to make new ones)")
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.UTC)
    ca_key, ca_cert = make_ca(now)
    (out / "lab-ca.pem").write_bytes(pem(ca_cert))
    for name, address in addresses.items():
        key, cert = make_server_cert(ca_key, ca_cert, name, address, now)
        (out / f"{name}.crt").write_bytes(pem(cert) + pem(ca_cert))  # full chain for the device
        key_file = out / f"{name}.key"
        key_file.write_bytes(key_pem(key))
        key_file.chmod(0o600)
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    parser.add_argument("--out", type=Path, help="default: SOAR_SECRETS_DIR from .env, else lab/soar/secrets")
    parser.add_argument("--force", action="store_true", help="replace certificates that already exist")
    args = parser.parse_args(argv)

    env = read_env_file(args.env_file)
    addresses = device_addresses(env)
    out = args.out or ROOT / (os.environ.get("SOAR_SECRETS_DIR") or env.get("SOAR_SECRETS_DIR") or "lab/soar/secrets")
    for path in write_all(out, addresses, force=args.force):
        print(f"wrote {path}")
    print(f"valid {CERT_DAYS} days. Import the .crt and .key on each device, then delete the .key files here.")
    print("In .env: SOAR_CA_BUNDLE=/run/soar/lab-ca.pem")
    return 0


if __name__ == "__main__":
    sys.exit(main())
