"""Lab isolation check (H-02; re-run on the final setup in H-09). Run before every lab session and demo.

    python scripts/preflight.py               # checks that must always pass
    python scripts/preflight.py --exercise    # also proves this host is offline (lab switch only)

Prints PASS / FAIL / SKIP for each check and exits with 1 if any check fails.
SKIP means the check does not apply on this host (for example, the Red targets run on another laptop).
Check list and lab address plan: docs/lab/LAB_SETUP.md sections 4 and 8.
"""

import argparse
import ipaddress
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "triad"

# Docker networks that must have no internet access.
INTERNAL_NETWORKS = [f"{PROJECT}_lab_targets"]
# Image used for the throwaway probe container (it has bash and timeout). Never pulled by this script.
PROBE_IMAGE = "pgvector/pgvector:pg16"

# Lab segments (LAB_SETUP.md section 4). SOAR adapters may only act on addresses inside them.
LAB_NETWORKS = [ipaddress.ip_network(n) for n in ("10.10.10.0/24", "10.10.20.0/24", "10.10.30.0/24", "10.10.99.0/24")]
# Platform ports may be published on this host only, or on the lab management segment.
MGMT_NETWORK = ipaddress.ip_network("10.10.99.0/24")
SOAR_HOST_SETTINGS = ["OPNSENSE_URL", "FORTIGATE_URL", "CISCO_ASA_HOST", "WINRM_HOST", "LINUX_SSH_HOST"]
# Public addresses that must be unreachable during an exercise. IPs, so a DNS failure cannot look like isolation.
INTERNET_PROBES = [("1.1.1.1", 443), ("8.8.8.8", 53)]
# D-004: each service role may use only its own schema.
SERVICE_SCHEMAS = {"red_svc": "red", "blue_svc": "blue", "grc_svc": "grc"}
# One row per (role, schema): 'red_svc:blue:false'. Must list the same roles and schemas as SERVICE_SCHEMAS.
ROLE_QUERY = ("SELECT r || ':' || s || ':' || has_schema_privilege(r, s, 'USAGE') "
              "FROM unnest(ARRAY['red_svc', 'blue_svc', 'grc_svc']) r, unnest(ARRAY['red', 'blue', 'grc']) s")

Result = tuple[str, str, str]  # (PASS | FAIL | SKIP, check name, detail)


# ---------------------------------------------------------------- helpers (pure, unit tested)

def read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip("\"'")
    return values


def setting(env: dict[str, str], name: str, default: str = "") -> str:
    """Same order as docker compose: shell environment first, then .env, then the default."""
    return os.environ.get(name) or env.get(name) or default


def verdict(ok: bool) -> str:
    return "PASS" if ok else "FAIL"


def host_of(value: str) -> str:
    """'https://10.10.99.1:443/api' -> '10.10.99.1'; a plain host is returned as it is."""
    if "://" in value:
        return urlparse(value).hostname or ""
    return value.strip()


def in_lab(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False  # a host name or nothing: we cannot prove it is a lab address
    return any(ip in network for network in LAB_NETWORKS)


def is_allowed_bind(address: str) -> bool:
    """Loopback or lab-mgmt. An empty HostIp in Docker means 0.0.0.0 (all interfaces)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_loopback or ip in MGMT_NETWORK


def bad_bindings(container: dict) -> list[str]:
    """Host addresses of a container's published ports that are not allowed."""
    port_bindings = container["HostConfig"].get("PortBindings") or {}
    host_ips = [b.get("HostIp", "") for bindings in port_bindings.values() for b in bindings or []]
    return [ip or "0.0.0.0" for ip in host_ips if not is_allowed_bind(ip)]  # noqa: S104 - reported, not bound


def role_problems(rows: list[str]) -> list[str]:
    """rows look like 'red_svc:blue:false' (role, schema, has USAGE). A role must use exactly its own schema."""
    problems = []
    for row in rows:
        role, schema, usage = row.split(":")
        should_have = SERVICE_SCHEMAS[role] == schema
        if (usage == "true") != should_have:  # Postgres writes a boolean as text 'true' / 'false'
            problems.append(f"{role} {'cannot' if should_have else 'CAN'} use schema {schema}")
    return problems


def parse_host_ports(value: str) -> list[tuple[str, int]]:
    """'10.0.0.1:443, example.edu:80' -> [('10.0.0.1', 443), ('example.edu', 80)]"""
    pairs = []
    for item in filter(None, (part.strip() for part in value.split(","))):
        host, _, port = item.rpartition(":")
        if not host or not port.isdigit():
            raise ValueError(f"PREFLIGHT_BLOCKED_HOSTS entry '{item}' is not host:port")
        pairs.append((host, int(port)))
    return pairs


# ---------------------------------------------------------------- checks

def run(command: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(command, cwd=ROOT, text=True, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=timeout)
    except (FileNotFoundError, subprocess.TimeoutExpired) as error:
        return subprocess.CompletedProcess(command, 127, "", str(error))


def check_env_not_tracked() -> Result:
    name = ".env is not tracked by git"
    out = run(["git", "ls-files", ".env"])
    if out.returncode != 0:
        return "SKIP", name, "not a git checkout"
    tracked = out.stdout.strip()
    return verdict(not tracked), name, "TRACKED - remove it with git rm --cached .env" if tracked else "not tracked"


def check_bind_setting(env: dict[str, str]) -> Result:
    value = setting(env, "PLATFORM_BIND_IP", "127.0.0.1")
    return verdict(is_allowed_bind(value)), "PLATFORM_BIND_IP is loopback or lab-mgmt (10.10.99.0/24)", value


def check_soar_hosts(env: dict[str, str]) -> list[Result]:
    results = []
    for key in SOAR_HOST_SETTINGS:
        value = setting(env, key)
        if not value:
            results.append(("SKIP", f"{key} is a lab address", "not set"))
        else:
            results.append((verdict(in_lab(host_of(value))), f"{key} is a lab address", value))
    return results


def project_containers() -> list[dict]:
    ids = run(["docker", "ps", "--quiet", "--filter", f"label=com.docker.compose.project={PROJECT}"]).stdout.split()
    return json.loads(run(["docker", "inspect", *ids]).stdout) if ids else []


def service_name(container: dict) -> str:
    return container["Config"]["Labels"].get("com.docker.compose.service", container["Name"].lstrip("/"))


def check_published_ports(containers: list[dict]) -> list[Result]:
    if not containers:
        return [("SKIP", "published ports", "no TRIAD containers running")]
    results = []
    for container in containers:
        bad = bad_bindings(container)
        results.append((verdict(not bad), f"ports of {service_name(container)} not on all interfaces",
                        ", ".join(bad) or "ok"))
    return results


def egress_probe(network: str) -> Result:
    name = f"a container on {network} cannot reach the internet"
    if run(["docker", "image", "inspect", PROBE_IMAGE]).returncode != 0:
        return "SKIP", name, f"probe image {PROBE_IMAGE} not downloaded (start the base stack once)"
    host, port = INTERNET_PROBES[0]
    out = run(["docker", "run", "--rm", "--pull", "never", "--network", network, "--entrypoint", "timeout",
               PROBE_IMAGE, "3", "bash", "-c", f"exec 3<>/dev/tcp/{host}/{port}"])
    if out.returncode == 0:
        return "FAIL", name, f"reached {host}:{port}"
    if out.returncode in (1, 124):  # 1 = connection refused/unreachable, 124 = timed out
        return "PASS", name, f"{host}:{port} blocked"
    return "FAIL", name, f"probe could not run (exit {out.returncode}): {out.stderr.strip()[:200]}"


def check_internal_networks() -> list[Result]:
    results = []
    for network in INTERNAL_NETWORKS:
        out = run(["docker", "network", "inspect", network])
        if out.returncode != 0:
            results.append(("SKIP", f"{network} is internal", "network not on this host"))
            continue
        internal = json.loads(out.stdout)[0]["Internal"]
        results.append((verdict(internal is True), f"{network} is internal", f"Internal={internal}"))
        results.append(egress_probe(network))
    return results


def check_database(env: dict[str, str], containers: list[dict]) -> list[Result]:
    postgres = next((c for c in containers if service_name(c) == "postgres"), None)
    if postgres is None:
        return [("SKIP", "database roles and pgvector", "postgres not running")]
    psql = ["docker", "exec", postgres["Id"], "psql", "-U", setting(env, "POSTGRES_USER", "triad"),
            "-d", setting(env, "POSTGRES_DB", "triad"), "-At", "-c"]

    out = run([*psql, ROLE_QUERY])
    if out.returncode != 0:
        role_result: Result = ("FAIL", "each service role uses only its own schema (D-004)", out.stderr.strip()[:200])
    else:
        problems = role_problems(out.stdout.split())
        role_result = (verdict(not problems), "each service role uses only its own schema (D-004)",
                       "; ".join(problems) or "red_svc, blue_svc, grc_svc ok")

    out = run([*psql, "SELECT extversion FROM pg_extension WHERE extname = 'vector'"])
    version = out.stdout.strip()
    vector_result = (verdict(bool(version)), "pgvector extension installed", version or out.stderr.strip()[:200])
    return [role_result, vector_result]


def can_connect(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
        return False


def check_offline(env: dict[str, str], exercise: bool) -> list[Result]:
    if not exercise:
        return [("SKIP", "this host is offline", "run with --exercise when connected to the lab switch only")]
    try:
        targets = INTERNET_PROBES + parse_host_ports(setting(env, "PREFLIGHT_BLOCKED_HOSTS"))
    except ValueError as error:
        return [("FAIL", "PREFLIGHT_BLOCKED_HOSTS", str(error))]
    results = []
    for host, port in targets:
        reached = can_connect(host, port)
        results.append((verdict(not reached), f"{host}:{port} is unreachable from this host",
                        "REACHED" if reached else "blocked"))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TRIAD lab isolation check (preflight).")
    parser.add_argument("--exercise", action="store_true",
                        help="also check that this host cannot reach the internet or the university network")
    args = parser.parse_args(argv)
    env = read_env_file(ROOT / ".env")

    results: list[Result] = [check_env_not_tracked(), check_bind_setting(env), *check_soar_hosts(env)]
    if run(["docker", "info"]).returncode == 0:
        containers = project_containers()
        results += [*check_internal_networks(), *check_published_ports(containers), *check_database(env, containers)]
    else:
        results.append(("SKIP", "Docker checks", "Docker is not installed or not running on this host"))
    results += check_offline(env, args.exercise)

    for state, name, detail in results:
        print(f"{state:<4}  {name}: {detail}")
    counts = {state: sum(r[0] == state for r in results) for state in ("PASS", "FAIL", "SKIP")}
    print(f"\n{counts['PASS']} passed, {counts['FAIL']} failed, {counts['SKIP']} skipped")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
