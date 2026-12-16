"""Lab isolation check (H-02; re-run on the final setup in H-09). Run before every lab session and demo.

    python scripts/preflight.py               # checks that must always pass
    python scripts/preflight.py --exercise    # also proves this host is offline (lab switch only)

Prints PASS / FAIL / SKIP for each check and exits with 1 if any check fails.
SKIP means the check does not apply on this host (for example, the Red targets run on another laptop).
Check list and lab address plan: docs/lab/LAB_SETUP.md sections 4 and 8; step-by-step setup: section 10.
"""

import argparse
import ast
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PROJECT = "triad"  # `name:` in docker-compose.yml; COMPOSE_PROJECT_NAME overrides it, as in docker compose

# Docker networks (without the project prefix) that must have no internet access.
INTERNAL_NETWORKS = ["lab_targets"]

# P4: the Red allowlist approved in CLAUDE.md (Y-03). preflight reads scope.py as text and compares.
RED_SCOPE_FILE = ROOT / "services" / "red" / "red" / "scope.py"
APPROVED_RED_NETWORKS = frozenset({"127.0.0.1/32", "10.10.10.0/24", "10.10.20.0/24", "172.30.0.0/24"})
APPROVED_RED_PINNED = {"localhost": "127.0.0.1"}

# P7: clocks of the lab hosts must agree, or timelines and MTTD/MTTC are wrong.
MAX_CLOCK_SKEW_S = 2.0
NTP_EPOCH_OFFSET = 2_208_988_800  # seconds from 1900-01-01 (NTP) to 1970-01-01 (Unix)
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


UNREADABLE = "a value that is not written out literally"


def literal_call(node: ast.AST) -> bool:
    """True for ip_network("...") or IPv4Address("..."): one call with one written-out string."""
    return (isinstance(node, ast.Call) and len(node.args) == 1 and not node.keywords
            and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str))


def readable(name: str, value: ast.AST | None) -> bool:
    """True when the whole value can be checked from the source: no variables, no joining of lists."""
    if name == "ALLOWED_NETWORKS":
        return isinstance(value, ast.Tuple) and all(literal_call(e) for e in value.elts)
    if not (isinstance(value, ast.Call) and len(value.args) == 1 and isinstance(value.args[0], ast.Dict)):
        return False
    d = value.args[0]
    return all(isinstance(k, ast.Constant) and literal_call(v) for k, v in zip(d.keys, d.values, strict=True))


def red_allowlist(source: str) -> tuple[set[str], dict[str, str]]:
    """Networks in ALLOWED_NETWORKS and names in PINNED_HOSTS of red/scope.py, read without importing it.

    A value that cannot be read this way (a variable, `+=`, two lists joined) is reported, never ignored."""
    networks: set[str] = set()
    pinned: dict[str, str] = {}
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.AnnAssign | ast.Assign | ast.AugAssign):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        names = {t.id for t in targets if isinstance(t, ast.Name)}
        for name in names & {"ALLOWED_NETWORKS", "PINNED_HOSTS"}:
            if isinstance(node, ast.AugAssign) or not readable(name, node.value):
                if name == "ALLOWED_NETWORKS":
                    networks.add(UNREADABLE)
                else:
                    pinned[name] = UNREADABLE
        if isinstance(node, ast.AugAssign):
            continue
        calls = [c for c in ast.walk(node) if isinstance(c, ast.Call) and c.args
                 and isinstance(c.args[0], ast.Constant) and isinstance(c.args[0].value, str)]
        if "ALLOWED_NETWORKS" in names:
            networks |= {str(ipaddress.ip_network(c.args[0].value)) for c in calls}
        if "PINNED_HOSTS" in names:
            for d in (d for d in ast.walk(node) if isinstance(d, ast.Dict)):
                for key, value in zip(d.keys, d.values, strict=True):
                    address = value.args[0].value if isinstance(value, ast.Call) and value.args else "?"
                    pinned[key.value if isinstance(key, ast.Constant) else "?"] = address
    return networks, pinned


def allowlist_problems(networks: set[str], pinned: dict[str, str]) -> list[str]:
    """Anything in the Red allowlist that is not approved, and anything approved that is missing."""
    problems = [f"NOT APPROVED: {n}" for n in sorted(networks - APPROVED_RED_NETWORKS)]
    problems += [f"missing: {n}" for n in sorted(APPROVED_RED_NETWORKS - networks)]
    problems += [f"pinned name NOT APPROVED: {name} -> {address}" for name, address in sorted(pinned.items())
                 if APPROVED_RED_PINNED.get(name) != address]
    return problems


def ntp_request() -> bytes:
    """48-byte SNTP client request: leap 0, version 4, mode 3 (client)."""
    return b"\x23" + bytes(47)


def ntp_offset(reply: bytes, sent: float, received: float) -> float:
    """Clock offset in seconds (server minus this host), RFC 4330 formula. sent/received are Unix times."""
    if len(reply) < 48:
        raise ValueError(f"NTP reply is {len(reply)} bytes, expected 48")
    if reply[0] & 0x07 != 4:
        raise ValueError("NTP reply is not in server mode")

    def unix(offset: int) -> float:
        seconds, fraction = struct.unpack("!II", reply[offset:offset + 8])
        return seconds - NTP_EPOCH_OFFSET + fraction / 2**32

    server_received, server_sent = unix(32), unix(40)
    return ((server_received - sent) + (server_sent - received)) / 2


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


def check_red_allowlist() -> Result:
    name = "Red allowlist holds only the approved lab ranges (P4)"
    if not RED_SCOPE_FILE.exists():
        return "SKIP", name, f"{RED_SCOPE_FILE.relative_to(ROOT)} not found"
    networks, pinned = red_allowlist(RED_SCOPE_FILE.read_text(encoding="utf-8"))
    problems = allowlist_problems(networks, pinned)
    return verdict(not problems), name, "; ".join(problems) or ", ".join(sorted(networks)) + " + localhost"


def check_clock(env: dict[str, str]) -> Result:
    name = f"clock within {MAX_CLOCK_SKEW_S:.0f} s of the lab NTP server (P7)"
    server = setting(env, "PREFLIGHT_NTP_SERVER")
    if not server:
        return "SKIP", name, "PREFLIGHT_NTP_SERVER not set (DC01 10.10.20.10 on the lab switch)"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sent = time.time()
            sock.sendto(ntp_request(), (server, 123))
            reply = sock.recv(512)
            received = time.time()
        offset = ntp_offset(reply, sent, received)
    except (OSError, ValueError) as error:
        return "FAIL", name, f"{server}: no valid NTP reply ({error})"
    return verdict(abs(offset) < MAX_CLOCK_SKEW_S), name, f"{server}: offset {offset:+.3f} s"


def project_containers(project: str) -> list[dict]:
    ids = run(["docker", "ps", "--quiet", "--filter", f"label=com.docker.compose.project={project}"]).stdout.split()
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


def check_internal_networks(project: str) -> list[Result]:
    results = []
    for network in (f"{project}_{name}" for name in INTERNAL_NETWORKS):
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
    project = setting(env, "COMPOSE_PROJECT_NAME", DEFAULT_PROJECT)

    results: list[Result] = [check_env_not_tracked(), check_bind_setting(env), *check_soar_hosts(env),
                             check_red_allowlist()]
    if run(["docker", "info"]).returncode == 0:
        containers = project_containers(project)
        results += [*check_internal_networks(project), *check_published_ports(containers),
                    *check_database(env, containers)]
    else:
        results.append(("SKIP", "Docker checks", "Docker is not installed or not running on this host"))
    results += [check_clock(env), *check_offline(env, args.exercise)]

    commit = run(["git", "rev-parse", "--short", "HEAD"]).stdout.strip() or "unknown"
    print(f"TRIAD preflight  {datetime.now(UTC):%Y-%m-%d %H:%M:%S} UTC  "
          f"commit {commit}  project {project}{'  --exercise' if args.exercise else ''}\n")
    for state, name, detail in results:
        print(f"{state:<4}  {name}: {detail}")
    counts = {state: sum(r[0] == state for r in results) for state in ("PASS", "FAIL", "SKIP")}
    print(f"\n{counts['PASS']} passed, {counts['FAIL']} failed, {counts['SKIP']} skipped")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
