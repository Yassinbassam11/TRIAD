"""Start, stop, reset and check the Red lab targets (Y-04).

    python scripts/lab/targets.py up | down | reset | status | pull-model
"""

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROJECT = "triad"
NETWORK = f"{PROJECT}_lab_targets"
SUBNET = "172.30.0.0/24"
COMPOSE = ["docker", "compose", "--profile", "targets"]

# Fixed addresses. Must match docker-compose.yml and docs/lab/LAB_SETUP.md section 4.
IPS = {
    "proxy": "172.30.0.10",
    "juice-shop": "172.30.0.20",
    "crapi-web": "172.30.0.30",
    "crapi-identity": "172.30.0.31",
    "crapi-community": "172.30.0.32",
    "crapi-workshop": "172.30.0.33",
    "postgresdb": "172.30.0.34",
    "mongodb": "172.30.0.35",
    "mailhog": "172.30.0.36",
    "crapi-gateway": "172.30.0.37",
    "assist-llm": "172.30.0.40",
    "ollama": "172.30.0.41",
    "oob-listener": "172.30.0.50",
}

HTTP_CHECKS = [
    ("Juice Shop", "http://127.0.0.1:8080/rest/admin/application-version"),
    ("crAPI web", "http://127.0.0.1:8081/"),
    ("crAPI identity", "http://127.0.0.1:8081/identity/health_check"),
    ("Chatbot + model", "http://127.0.0.1:8082/health"),
    ("OOB listener", "http://127.0.0.1:8088/health"),
]

# Run inside a target container. An IP is used so that a DNS failure cannot look like isolation.
EGRESS_PROBE = """
import socket
try:
    socket.create_connection(("1.1.1.1", 443), 3)
    print("REACHED")
except OSError:
    print("BLOCKED")
"""


def run(command: list[str], capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=ROOT, text=True, capture_output=capture, encoding="utf-8", errors="replace")


def must(command: list[str]) -> None:
    if run(command).returncode != 0:
        sys.exit(f"FAILED: {' '.join(command)}")


def setting(name: str, default: str) -> str:
    """Same precedence as compose: environment, then .env, then default."""
    if os.getenv(name):
        return os.environ[name]
    env_file = ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == name and value.strip():
                return value.strip()
    return default


def up() -> None:
    must([*COMPOSE, "up", "-d", "--build", "--wait", "--wait-timeout", "600"])
    print("Targets are up. Check them with: python scripts/lab/targets.py status")


def down() -> None:
    must([*COMPOSE, "stop"])


def reset() -> None:
    """Fresh targets. Never touches the platform database or the downloaded model."""
    must([*COMPOSE, "rm", "--stop", "--force", "--volumes"])
    must(["docker", "volume", "rm", "--force", f"{PROJECT}_crapi-pg", f"{PROJECT}_crapi-mongo"])
    up()


def pull_model() -> None:
    """The chatbot's Ollama has no internet, so a temporary container downloads into its volume."""
    model = setting("ASSIST_MODEL", "qwen2.5:1.5b")
    volume, name = f"{PROJECT}_ollama-models", "triad-model-pull"
    if run(["docker", "volume", "inspect", volume], capture=True).returncode != 0:
        must(["docker", "volume", "create", "--label", f"com.docker.compose.project={PROJECT}",
              "--label", "com.docker.compose.volume=ollama-models", volume])
    run(["docker", "rm", "--force", name], capture=True)
    must(["docker", "run", "-d", "--name", name, "-v", f"{volume}:/root/.ollama", "ollama/ollama:0.40.21"])
    try:
        for _ in range(30):
            if run(["docker", "exec", name, "ollama", "list"], capture=True).returncode == 0:
                break
            time.sleep(1)
        must(["docker", "exec", name, "ollama", "pull", model])
    finally:
        run(["docker", "rm", "--force", name], capture=True)


def http_status(url: str, run_id: str) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # ignore system proxies
    request = urllib.request.Request(url, headers={"X-Exercise-Run-ID": run_id})  # noqa: S310 - fixed local URLs
    try:
        with opener.open(request, timeout=10) as response:
            return str(response.status)
    except urllib.error.HTTPError as error:
        return str(error.code)
    except OSError as error:
        return str(error)


def containers() -> dict[str, dict]:
    """`docker inspect` output of the target containers, by compose service name."""
    ids = run([*COMPOSE, "ps", "--all", "--quiet"], capture=True).stdout.split()
    if not ids:
        return {}
    inspected = json.loads(run(["docker", "inspect", *ids], capture=True).stdout)
    return {c["Config"]["Labels"]["com.docker.compose.service"]: c for c in inspected}


def container_checks(found: dict[str, dict]) -> list[tuple[str, bool, str]]:
    results = []
    for service, ip in IPS.items():
        container = found.get(service)
        if not container:
            results.append((f"container {service}", False, "not created"))
            continue
        state = container["State"]
        health = state.get("Health", {}).get("Status", "none")
        address = container["NetworkSettings"]["Networks"].get(NETWORK, {}).get("IPAddress", "")
        ok = state["Status"] == "running" and health == "healthy" and address == ip
        results.append((f"container {service}", ok, f"{state['Status']}/{health} ip={address or '-'} want={ip}"))

        # Only the proxy may be reachable from outside the lab network.
        networks = sorted(container["NetworkSettings"]["Networks"])
        bound = [b["HostIp"] for ports in (container["HostConfig"]["PortBindings"] or {}).values() for b in ports or []]
        if service == "proxy":
            ok = bool(bound) and set(bound) == {"127.0.0.1"}
            results.append(("proxy ports on 127.0.0.1 only", ok, ",".join(bound) or "none published"))
        elif networks != [NETWORK] or bound:
            results.append((f"isolation {service}", False, f"networks={networks} ports={bound}"))
    return results


def network_check() -> tuple[str, bool, str]:
    out = run(["docker", "network", "inspect", NETWORK], capture=True)
    if out.returncode != 0:
        return "lab network", False, "missing"
    network = json.loads(out.stdout)[0]
    subnets = [c.get("Subnet") for c in network["IPAM"]["Config"]]
    ok = network["Internal"] is True and subnets == [SUBNET]
    return "lab network internal + subnet", ok, f"internal={network['Internal']} subnet={subnets}"


def status() -> None:
    run_id = f"healthcheck-{int(time.time())}"
    results = [network_check(), *container_checks(containers())]

    for name, url in HTTP_CHECKS:
        code = http_status(url, run_id)
        results.append((f"HTTP {name}", code == "200", f"{url} -> {code}"))

    log = run([*COMPOSE, "exec", "-T", "proxy", "grep", "-c", run_id, "/var/log/modsecurity/audit/access.json"],
              capture=True)
    results.append(("proxy log has the run ID", log.returncode == 0, f"{run_id}: {log.stdout.strip() or 0} lines"))

    probe = run([*COMPOSE, "exec", "-T", "assist-llm", "python", "-c", EGRESS_PROBE], capture=True)
    answer = probe.stdout.strip() or probe.stderr.strip()
    results.append(("targets cannot reach the internet", answer == "BLOCKED", answer))

    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")
    failed = sum(not ok for _, ok, _ in results)
    print(f"\n{len(results) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


COMMANDS = {"up": up, "down": down, "reset": reset, "status": status, "pull-model": pull_model}


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__)
    if not (ROOT / ".env").exists():
        sys.exit("No .env file. Copy .env.example to .env first (compose needs POSTGRES_PASSWORD).")
    if run(["docker", "info"], capture=True).returncode != 0:
        sys.exit("Docker is not running. Start Docker Desktop first.")
    COMMANDS[sys.argv[1]]()


if __name__ == "__main__":
    main()
