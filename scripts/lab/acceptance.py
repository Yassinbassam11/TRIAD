"""Lab acceptance run for the cable meeting (H-03, H-05, H-07, H-08). Run on the services host.

    python scripts/lab/acceptance.py                  # cable plugged in, Omar at the EVE laptop
    python scripts/lab/acceptance.py --only L1,L6,S5  # some steps only
    python scripts/lab/acceptance.py --rehearse       # local Docker stack only: no lab, no prompts, SOAR dry-run

One command runs the LAB_LINK.md section 5 tests (L1-L8), the H-07 SOAR block -> check -> rollback tests (S1-S5),
the Fluent Bit cost on DC01 (P1) and the "real lines from every device" check (R1). It writes one evidence file in
docs/evidence/blue/ with every result, and a second file with sample raw lines per source.

- Automatic steps measure by themselves (ping, TCP, counts in Postgres, SOAR exit status, times).
- Steps that only a person can see (the attack-runner's ping stops, a logon fails) ask a y/n question. The answer is written down as
  the operator's answer, never as a measurement.
- SOAR runs `python -m blue.soar` inside the blue-soar container (#127), the same CLI as the H-07 lab steps; it has the
  SSH key, known_hosts and lab CA at /run/soar (lab/soar/README.md), which blue-api does not. Only the real run
  passes --execute; --rehearse never changes a device.
- Postgres is read with psql inside the postgres container, so no password is typed or printed.
"""

import argparse
import json
import platform
import re
import socket
import subprocess
import sys
import time
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from preflight import read_env_file, setting  # noqa: E402  (scripts/ is not a package)

EVIDENCE = ROOT / "docs" / "evidence" / "blue"
COMPOSE = ["docker", "compose"]
SOAR = [*COMPOSE, "exec", "-T", "blue-soar", "python", "-m", "blue.soar"]
# Rehearsal only: placeholder values so every adapter is built and the dry-run plan and guard run. They are not
# credentials, and nothing is contacted: a dry run never calls a device (blue.soar.runner).
REHEARSAL_ADAPTERS = ["OPNSENSE_API_KEY", "OPNSENSE_API_SECRET", "FORTIGATE_API_TOKEN", "WINRM_USERNAME",
                      "WINRM_PASSWORD", "LINUX_SSH_USERNAME", "LINUX_SSH_KEY_PATH"]
GATEWAY = "10.10.99.1"             # OPNsense on lab-mgmt (LAB_LINK.md)
SERVICES_HOST = "10.10.99.10"      # this laptop on lab-mgmt
DC01, LNX_APP01, ATTACKER_SRC = "10.10.20.10", "10.10.20.30", "10.10.30.50"
TEST_ACCOUNT = "helpdesk01"       # a normal user on DC01 (LAB_SETUP.md section 5), never an admin
# Network logon (no WS01 in the lab, and a normal user cannot log on to a DC interactively). Leaves 4768/4771 on DC01.
NET_LOGON = rf"net use \\DC01\IPC$ /user:HORUSMART\{TEST_ACCOUNT} *"
WAIT_SECONDS = 60                 # how long to wait for a log line to arrive
OUTAGE_WAIT_SECONDS = 180         # after the cable is back
SILENCE_OUTAGE_MINUTES = 4        # > 3 min heartbeat limit + 30 s check (#110), so the silence monitor must notice
RESUME_WAIT_SECONDS = 90          # pipeline_resumed / source_resumed after data is back (check every 30 s)
HEARTBEAT_HOSTS = ("DC01", "LNX-APP01")
SILENCE_EVENTS = ("SELECT event->>'event_code', host_id, coalesce(event->>'mitre_hint', '') FROM blue.events "
                  "WHERE source = 'other' AND timestamp_utc >= '{since}' ORDER BY timestamp_utc")
SOAR_LINE = re.compile(r"^(?P<id>ACT-\S+) (?P<status>\w+): (?P<detail>.*)$", re.MULTILINE)
R1_SUMMARY = ("SELECT r.source, count(DISTINCT r.id), count(DISTINCT e.event_id), count(DISTINCT d.id) "
              "FROM blue.raw_events r LEFT JOIN blue.events e ON e.raw_id = r.id "
              "LEFT JOIN blue.dead_letter d ON d.raw_id = r.id "
              "WHERE r.received_at >= '{since}' GROUP BY r.source ORDER BY r.source")
DC01_COST = ("$p=Get-Process fluent-bit; $c=$p.CPU; Start-Sleep 60; $p=Get-Process fluent-bit; "
             "'{0:N1}% CPU, {1:N0} MB RAM' -f (($p.CPU-$c)/60/$env:NUMBER_OF_PROCESSORS*100), ($p.WorkingSet64/1MB)")


# ---------------------------------------------------------------- results (pure, unit tested)

@dataclass
class Result:
    id: str
    title: str
    expected: str
    status: str = "SKIP"   # PASS | FAIL | SKIP | DRY (rehearsal: SOAR only planned, nothing proven on a device)
    detail: str = ""


@dataclass
class Run:
    rehearse: bool
    env: dict[str, str]
    ask: Callable[[str], bool | None]
    started: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    numbers: dict[str, str] = field(default_factory=dict)   # measured values for the report
    samples: list[str] = field(default_factory=list)        # raw lines per source (R1)


def parse_soar(output: str) -> tuple[str, str, str] | None:
    """Last 'ACT-... status: detail' line printed by `python -m blue.soar`."""
    found = list(SOAR_LINE.finditer(output))
    if not found:
        return None
    last = found[-1]
    return last["id"], last["status"], last["detail"].strip()


def parse_rows(output: str) -> list[list[str]]:
    """psql -At -F '\\t' output -> rows of text cells."""
    return [line.split("\t") for line in output.splitlines() if line.strip()]


def answer_result(result: Result, answer: bool | None, who: str) -> Result:
    """A person's y/n answer. None = no answer (rehearsal or skipped)."""
    if answer is None:
        result.status, result.detail = "SKIP", "no operator answer (rehearsal or skipped)"
    else:
        result.status = "PASS" if answer else "FAIL"
        result.detail = f"{who} answered {'yes' if answer else 'no'} (seen by a person, not measured)"
    return result


def select(steps: list, only: str | None) -> list:
    if not only:
        return steps
    wanted = {s.strip().upper() for s in only.split(",") if s.strip()}
    unknown = wanted - {s[0] for s in steps}
    if unknown:
        raise SystemExit(f"unknown step(s): {', '.join(sorted(unknown))}")
    return [s for s in steps if s[0] in wanted]


def judge_outage(events: list[list[str]]) -> tuple[bool, str]:
    """Cable out (#110 rules agreed with Omar): ONE pipeline_silent, then pipeline_resumed, no per-host silence."""
    found = [code for code, _, _ in events]
    per_host = [host for code, host, _ in events if code == "source_silent" and host in HEARTBEAT_HOSTS]
    if found.count("pipeline_silent") != 1 or per_host:
        ok = False
    else:
        ok = "pipeline_resumed" in found[found.index("pipeline_silent"):]   # came back after the outage
    return ok, f"silence events: {', '.join(f'{c} {h}' for c, h, _ in events) or 'none'}"


def judge_agent_stop(events: list[list[str]], host: str) -> tuple[bool, str]:
    """Agent stopped on one host: source_silent with T1562.006, then source_resumed, and no pipeline event."""
    codes = [(code, h, hint) for code, h, hint in events]
    silent = [i for i, (c, h, hint) in enumerate(codes) if c == "source_silent" and h == host and hint == "T1562.006"]
    resumed = [i for i, (c, h, _) in enumerate(codes) if c == "source_resumed" and h == host]
    ok = bool(silent and resumed and resumed[-1] > silent[0]) and not any(c.startswith("pipeline") for c, _, _ in codes)
    return ok, f"silence events: {', '.join(f'{c} {h}' for c, h, _ in codes) or 'none'}"


def render(run: Run, results: list[Result], commit: str) -> str:
    mode = "REHEARSAL on the local Docker stack (no lab, SOAR dry-run)" if run.rehearse else "lab run"
    counts = {s: sum(r.status == s for r in results) for s in ("PASS", "FAIL", "DRY", "SKIP")}
    lines = [
        f"# Lab acceptance run, {run.started:%Y-%m-%d %H:%M} UTC: {mode}",
        "",
        f"- Script: `scripts/lab/acceptance.py{' --rehearse' if run.rehearse else ''}`, commit `{commit}`.",
        f"- Host: services host ({platform.system()}). Result: {counts['PASS']} PASS, {counts['FAIL']} FAIL, "
        f"{counts['DRY']} DRY, {counts['SKIP']} SKIP.",
        "- PASS from a y/n question means a person saw it; the detail column says so.",
        "- DRY = the SOAR command only planned the action (rehearsal). It proves the CLI and settings, not the device.",
        "",
        "| Step | Test | Expected | Result | Detail |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        detail = r.detail.replace("|", "/").replace("\n", " ")[:300]
        lines.append(f"| {r.id} | {r.title} | {r.expected} | {r.status} | {detail} |")
    lines += ["", "## Measured numbers", ""]
    lines += [f"- {k}: {v}" for k, v in run.numbers.items()] or ["- none"]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- side effects

def sh(command: list[str], timeout: int = 120) -> tuple[int, str]:
    try:
        done = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, encoding="utf-8",  # noqa: S603
                              errors="replace", timeout=timeout)
        # Line ends only: a tab at the end is an empty last column of psql (pipeline_silent has no mitre_hint).
        return done.returncode, (done.stdout + done.stderr).strip("\r\n")
    except (FileNotFoundError, subprocess.TimeoutExpired) as error:
        return 127, str(error)


def sql(run: Run, query: str) -> list[list[str]]:
    user = setting(run.env, "POSTGRES_USER", "triad")
    db = setting(run.env, "POSTGRES_DB", "triad")
    code, out = sh([*COMPOSE, "exec", "-T", "postgres", "psql", "-U", user, "-d", db, "-At", "-F", "\t",
                    "-c", query], timeout=30)
    if code != 0:
        raise RuntimeError(f"psql failed: {out[:200]}")
    return parse_rows(out)


def count_raw(run: Run, source: str) -> int:
    return int(sql(run, f"SELECT count(*) FROM blue.raw_events WHERE source = '{source}'")[0][0])  # noqa: S608


def wait_for(check: Callable[[], bool], seconds: int) -> float | None:
    """Seconds until check() is true, or None after `seconds`."""
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        if check():
            return round(time.monotonic() - start, 1)
        time.sleep(2)
    return None


def has_text(run: Run, table: str, column: str, text: str) -> bool:
    # text is our own uuid hex, never user input, so it is safe inside the query
    return bool(sql(run, f"SELECT 1 FROM blue.{table} WHERE {column}::text LIKE '%{text}%' LIMIT 1"))  # noqa: S608


def ping(address: str) -> bool:
    count = ["-n", "1", "-w", "2000"] if platform.system() == "Windows" else ["-c", "1", "-W", "2"]
    return sh(["ping", *count, address], timeout=10)[0] == 0


def tcp(address: str, port: int) -> bool:
    try:
        with socket.create_connection((address, port), timeout=3):
            return True
    except OSError:
        return False


def stack_address(run: Run) -> str:
    """Where the local stack publishes its ports: 127.0.0.1, or 10.10.99.10 once .env is set for the lab."""
    return setting(run.env, "PLATFORM_BIND_IP") or "127.0.0.1"


def post_raw(run: Run, tag: str, line: str) -> None:
    """Rehearsal only: what the LNX-APP01 agent would send to /ingest/raw."""
    request = urllib.request.Request(  # noqa: S310 - this host only
        f"http://{stack_address(run)}:8090/ingest/raw", data=json.dumps([{"log": line}]).encode(),
        headers={"X-Ingest-Token": setting(run.env, "INGEST_TOKEN"), "X-Fluent-Tag": tag,
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10):  # noqa: S310
        pass


def syslog_line(text: str) -> str:
    return f"{datetime.now(timezone.utc).isoformat()} LNX-APP01 triad-test[1]: {text}"


def soar(run: Run, *args: str, execute: bool = False) -> tuple[int, str, tuple[str, str, str] | None, float]:
    """Run the H-07 CLI in the blue-soar container. Returns (exit, output, parsed last line, seconds)."""
    command = [*SOAR, *args, "--by", "acceptance-run", "--reason", "H-07 lab acceptance"]
    if run.rehearse:
        placeholders = [part for name in REHEARSAL_ADAPTERS for part in ("-e", f"{name}=rehearsal-placeholder")]
        command[3:3] = placeholders   # after `docker compose exec`
    elif execute:
        command.append("--execute")
    start = time.monotonic()
    code, out = sh(command)
    return code, out, parse_soar(out), round(time.monotonic() - start, 1)


def not_configured(out: str) -> bool:
    return "is not configured in .env" in out


# ---------------------------------------------------------------- steps

def l1(run: Run, r: Result) -> Result:
    if run.rehearse:
        r.detail = "no lab in a rehearsal"
        return r
    ok = ping(GATEWAY)
    r.status, r.detail = ("PASS" if ok else "FAIL"), f"ping {GATEWAY}: {'reply' if ok else 'no reply'}"
    return r


def l2(run: Run, r: Result) -> Result:
    return answer_result(r, run.ask("Omar: OPNsense > Interfaces > Diagnostics > Ping 10.10.99.10. Replies?"), "Omar")


def l3(run: Run, r: Result) -> Result:
    args = [] if run.rehearse else ["--exercise"]
    code, out = sh([sys.executable, str(ROOT / "scripts" / "preflight.py"), *args], timeout=300)
    summary = next((line for line in reversed(out.splitlines()) if "failed" in line.lower()), out[-200:])
    r.status, r.detail = ("PASS" if code == 0 else "FAIL"), f"preflight {' '.join(args)}: {summary}"
    offset = re.search(r"P7.*?(-?\d+(?:\.\d+)?) ?s", out)
    if offset:
        run.numbers["Clock offset DC01 vs services host (P7)"] = f"{offset[1]} s"
    return r


def l4(run: Run, r: Result) -> Result:
    before = count_raw(run, "opnsense")
    if run.rehearse:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:   # same line format as send_test_events.py
            udp.sendto((f"<134>1 {datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%S}.000Z opnsense.horusmart.lab "
                        "filterlog 1 - - 96,,,b7e1,vtnet2,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,"
                        "10.10.30.50,10.10.20.10,51234,445,0,S,1,,64240,,mss").encode(), (stack_address(run), 5514))
    elif run.ask(f"Omar: on LNX-APP01 run   ping -c1 {SERVICES_HOST}   (hits the logged LAN -> lab-mgmt block rule, "
                 "#96, so OPNsense writes a filterlog line). Done?") is None:
        return answer_result(r, None, "Omar")
    seconds = wait_for(lambda: count_raw(run, "opnsense") > before, WAIT_SECONDS)
    r.status = "PASS" if seconds is not None else "FAIL"
    r.detail = f"opnsense rows {before} -> {count_raw(run, 'opnsense')}" + (f" in {seconds} s" if seconds else "")
    return r


def l5(run: Run, r: Result) -> Result:
    marker = f"triad-link-test-{uuid.uuid4().hex[:12]}"
    if run.rehearse:
        post_raw(run, "linux_syslog.lnx-app01", syslog_line(marker))
    elif run.ask(f"Omar: on LNX-APP01 run   logger {marker}   Done?") is None:
        return answer_result(r, None, "Omar")
    to_raw = wait_for(lambda: has_text(run, "raw_events", "record", marker), WAIT_SECONDS)
    to_event = wait_for(lambda: has_text(run, "events", "event", marker), WAIT_SECONDS) if to_raw is not None else None
    host = sql(run, f"SELECT host_id FROM blue.events WHERE event::text LIKE '%{marker}%' LIMIT 1")  # noqa: S608
    ok = to_event is not None and host and host[0][0].upper() == "LNX-APP01"
    r.status = "PASS" if ok else "FAIL"
    r.detail = f"{marker}: raw after {to_raw} s, normalized after {to_event} more s, host_id {host[0][0] if host else '-'}"
    if ok:
        run.numbers["LNX-APP01 log line to blue.raw_events"] = f"{to_raw} s"
        run.numbers["blue.raw_events to normalized blue.events"] = f"{to_event} s"
    return r


def l6(run: Run, r: Result) -> Result:
    if run.rehearse:
        r.detail = "no lab in a rehearsal"
        return r
    paths = [(GATEWAY, 443), (DC01, 5985), (LNX_APP01, 22)]
    states = [f"{a}:{p} {'open' if tcp(a, p) else 'closed'}" for a, p in paths]
    r.status, r.detail = ("PASS" if all(s.endswith("open") for s in states) else "FAIL"), ", ".join(states)
    return r


def silence_events(run: Run, since: datetime) -> list[list[str]]:
    return sql(run, SILENCE_EVENTS.format(since=since.isoformat()))  # noqa: S608 - our own timestamp


def wait_for_code(run: Run, since: datetime, code: str, host: str) -> None:
    wait_for(lambda: any(c == code and h == host for c, h, _ in silence_events(run, since)), RESUME_WAIT_SECONDS)


def l7(run: Run, r: Result) -> Result:
    marker = f"triad-outage-{uuid.uuid4().hex[:12]}"
    since = datetime.now(timezone.utc)
    if run.rehearse:   # the outage is blue-api down; the aggregator must keep the line and resend it
        sh([*COMPOSE, "stop", "blue-api"])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto((f"<33>1 {datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%S}.000Z opnsense.horusmart.lab "
                        f"suricata 9 - - [1:9000001:1] TRIAD TEST {marker} [Classification: Misc activity] "
                        "[Priority: 3] {TCP} 10.10.30.50:40000 -> 10.10.20.30:22").encode(), (stack_address(run), 5514))
        time.sleep(20)
        sh([*COMPOSE, "start", "blue-api"])
    else:
        print("\nL7: unplug the cable now.")
        if run.ask(f"Omar: while unplugged, on LNX-APP01 run   logger {marker}   then wait {SILENCE_OUTAGE_MINUTES} "
                   "minutes and plug the cable back. Plugged back?") is None:
            return answer_result(r, None, "Omar")
    seconds = wait_for(lambda: has_text(run, "raw_events", "record", marker), OUTAGE_WAIT_SECONDS)
    delivered = seconds is not None
    r.detail = (f"line sent during the outage ({marker}) arrived {seconds} s after reconnect" if delivered
                else f"line sent during the outage ({marker}) not in blue.raw_events after {OUTAGE_WAIT_SECONDS} s")
    if delivered:
        run.numbers["Outage line delivered after reconnect"] = f"{seconds} s"
    if run.rehearse:   # 20 s outage: far below the silence limit, so only delivery is checked here
        r.status = "PASS" if delivered else "FAIL"
        r.detail += "; silence events not checked in a rehearsal (needs a 4 min outage)"
        return r
    wait_for_code(run, since, "pipeline_resumed", "PIPELINE")
    silence_ok, silence_detail = judge_outage(silence_events(run, since))
    r.status = "PASS" if delivered and silence_ok else "FAIL"
    r.detail += f"; {silence_detail} (expected one pipeline_silent, then pipeline_resumed, no per-host silence)"
    return r


def l9(run: Run, r: Result) -> Result:
    if run.rehearse:
        r.detail = "needs DC01"
        return r
    since = datetime.now(timezone.utc)
    if run.ask(f"Omar: on DC01 run   Stop-Service fluent-bit   wait {SILENCE_OUTAGE_MINUTES} minutes, then   "
               "Start-Service fluent-bit   Started again?") is None:
        return answer_result(r, None, "Omar")
    wait_for_code(run, since, "source_resumed", "DC01")
    ok, detail = judge_agent_stop(silence_events(run, since), "DC01")
    r.status = "PASS" if ok else "FAIL"
    r.detail = f"{detail} (expected source_silent DC01 T1562.006, then source_resumed DC01, no pipeline event)"
    return r


def l8(run: Run, r: Result) -> Result:
    return answer_result(r, run.ask("Omar: ipconfig on the EVE laptop. NO IPv4 address on the Ethernet adapter?"),
                         "Omar")


def contain(run: Run, r: Result, kind: str, target: str, adapter: str, seen: str, back: str,
            extra: tuple[str, ...] = (), during: tuple[str, Callable[[], bool]] | None = None) -> Result:
    """Shared S1-S4: block -> person checks -> rollback -> person checks. Rehearsal: dry-run plan only.

    `during` is a (label, check) pair measured while the block is still in place; a False check fails the step."""
    code, out, parsed, seconds = soar(run, kind, target, "--adapter", adapter, *extra, execute=True)
    if not_configured(out):
        r.detail = f"adapter {adapter} not configured in .env"
        return r
    if parsed is None:
        r.status, r.detail = "FAIL", f"no result line (exit {code}): {out[-200:]}"
        return r
    action_id, status, detail = parsed
    if run.rehearse:
        r.status = "DRY" if status == "dry_run" else "FAIL"
        r.detail = f"dry-run only, nothing sent: {status}: {detail}"
        return r
    if status != "contained":
        r.status, r.detail = "FAIL", f"{action_id} {status}: {detail}"
        return r
    run.numbers[f"{adapter} {kind}: command to verified on the device"] = f"{seconds} s (includes docker exec)"
    effect, held, measured = None, True, ""
    try:
        effect = run.ask(seen)
        if during:   # before the rollback, or it would prove nothing about the isolation
            held = during[1]()
            measured = f"; while isolated, {during[0]}: {held}"
    finally:   # Ctrl+C, a crash or any answer: never leave a device blocked or a host isolated
        print(f"    rolling back {action_id} ...", flush=True)
        _, _, undone, _ = soar(run, kind, target, "--adapter", adapter, "--rollback", "--action-id", action_id)
    restored = run.ask(back)
    rolled = undone is not None and undone[1] == "rolled_back"
    r.status = "PASS" if effect and restored and rolled and held else "FAIL"
    r.detail = (f"{action_id}: contained in {seconds} s; effect seen: {effect}; rollback: "
                f"{undone[1] if undone else 'no result'}; back to normal: {restored} (yes/no from a person){measured}")
    return r


def s1(run: Run, r: Result) -> Result:
    return contain(run, r, "block_ip", ATTACKER_SRC, "opnsense",
                   f"Omar: attack-runner ({ATTACKER_SRC}) pings {DC01} non-stop. Has the ping stopped?", "Omar: ping replies again?")


def s2(run: Run, r: Result) -> Result:
    """FortiGate is a virtual wire in front of the attack-runner (LAB_TOPOLOGY.md section 5, #94, D-034): its quarantine cuts the runner off."""
    return contain(run, r, "block_ip", ATTACKER_SRC, "fortigate",
                   f"Omar: attack-runner pings {DC01} non-stop. Has the ping stopped (FortiGate quarantine)?",
                   "Omar: ping replies again?", extra=("--ttl", "2"))


def s3(run: Run, r: Result) -> Result:
    return contain(run, r, "disable_account", TEST_ACCOUNT, "ad",
                   f"Omar: on DC01 run   {NET_LOGON}   (password of {TEST_ACCOUNT}). Does it FAIL?",
                   "Omar: run it again. Does it work now? (then   net use \\\\DC01\\IPC$ /delete)")


def s4(run: Run, r: Result) -> Result:
    return contain(run, r, "isolate_host", LNX_APP01, "linux",
                   f"Omar: from the attack-runner, ssh/ping {LNX_APP01}. Blocked?", "Omar: attack-runner reaches it again?",
                   during=(f"lab-mgmt reaches {LNX_APP01}:22", lambda: tcp(LNX_APP01, 22)))


def s5(run: Run, r: Result) -> Result:
    code, out, parsed, _ = soar(run, "block_ip", DC01, "--adapter", "opnsense", execute=True)
    if not_configured(out):
        r.detail = "adapter opnsense not configured in .env"
        return r
    denied = parsed is not None and parsed[1] == "denied" and code != 0
    r.status = "PASS" if denied else "FAIL"
    r.detail = f"{parsed[1]}: {parsed[2]}" if parsed else f"no result line (exit {code})"
    return r


def p1(run: Run, r: Result) -> Result:
    if run.rehearse:
        r.detail = "needs DC01"
        return r
    print(f"\nP1: during an attack run, Omar runs this on DC01 (PowerShell, 60 s):\n  {DC01_COST}")
    typed = input("Type the line it printed (empty = skip): ").strip()
    if typed:
        r.status, r.detail = "PASS", f"DC01 Fluent Bit: {typed} (typed by the operator from DC01)"
        run.numbers["Fluent Bit on DC01 during an attack run"] = typed
    return r


def r1(run: Run, r: Result) -> Result:
    since = run.started.isoformat()
    rows = sql(run, R1_SUMMARY.format(since=since))  # noqa: S608 - `since` is our own timestamp
    if not rows:
        r.status, r.detail = "FAIL", "no raw rows since the run started"
        return r
    for source, *_ in rows:
        for (record,) in sql(run, "SELECT record FROM blue.raw_events WHERE source = "  # noqa: S608
                             f"'{source}' AND received_at >= '{since}' ORDER BY id DESC LIMIT 2"):
            run.samples.append(f"{source}\t{record}")
    dead = [f"{s} {d}" for s, _, _, d in rows if d != "0"]
    r.status = "FAIL" if dead else "PASS"
    r.detail = "; ".join(f"{s}: raw {n}, normalized {e}, dead letters {d}" for s, n, e, d in rows)
    return r


STEPS = [   # (id, title, expected, function)
    ("L1", "ping OPNsense lab-mgmt", "reply", l1),
    ("L2", "OPNsense pings the services host", "reply", l2),
    ("L3", "preflight --exercise", "0 failed, P7 offset < 2 s", l3),
    ("L4", "OPNsense syslog reaches Postgres", "opnsense count grows", l4),
    ("L5", "LNX-APP01 agent line end to end", "raw and normalized, host_id LNX-APP01", l5),
    ("L6", "SOAR paths open", "443, 5985, 22 open", l6),
    ("L7", "cable out 4 min, line sent meanwhile", "line arrives; one pipeline_silent, then resumed (#110)", l7),
    ("L8", "EVE laptop has no IPv4 on Ethernet", "no address", l8),
    ("L9", "Fluent Bit stopped on DC01 for 4 min", "source_silent DC01 (T1562.006), then resumed (#110)", l9),
    ("S1", f"OPNsense block_ip {ATTACKER_SRC}", "ping stops; rollback brings it back", s1),
    ("S2", f"FortiGate block_ip {ATTACKER_SRC} (quarantine, ttl 2 min)", "attack-runner cut off; rollback restores", s2),
    ("S3", f"AD disable_account {TEST_ACCOUNT}", "logon fails; rollback, logon works", s3),
    ("S4", f"Linux isolate_host {LNX_APP01}", "only lab-mgmt reaches it; rollback", s4),
    ("S5", f"block_ip {DC01} (DC01) with --execute", "denied by the guard, nothing sent", s5),
    ("P1", "Fluent Bit CPU and RAM on DC01", "measured", p1),
    ("R1", "lines from every device this run parse", "0 dead letters", r1),
]


def ask_person(question: str) -> bool | None:
    while True:
        answer = input(f"\n{question} [y/n/s=skip] ").strip().lower()
        if answer in ("y", "n", "s"):
            return None if answer == "s" else answer == "y"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rehearse", action="store_true", help="local Docker stack only, no prompts, SOAR dry-run")
    parser.add_argument("--only", help="comma-separated step IDs, for example L1,L6,S5")
    args = parser.parse_args(argv)
    run = Run(rehearse=args.rehearse, env=read_env_file(ROOT / ".env"),
              ask=(lambda _q: None) if args.rehearse else ask_person)
    results = []
    for step_id, title, expected, function in select(STEPS, args.only):
        print(f"--- {step_id} {title}", flush=True)
        try:
            result = function(run, Result(step_id, title, expected))
        except Exception as error:  # noqa: BLE001 - one broken step must not stop the meeting
            result = Result(step_id, title, expected, "FAIL", f"error: {error}")
        print(f"    {result.status}: {result.detail}", flush=True)
        results.append(result)
    commit = sh(["git", "rev-parse", "--short", "HEAD"])[1] or "unknown"
    stem = f"{run.started:%Y-%m-%d}_lab-acceptance{'-rehearsal' if run.rehearse else ''}_services-host"
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    report = EVIDENCE / f"{stem}.md"
    report.write_text(render(run, results, commit), encoding="utf-8")
    if run.samples:
        (EVIDENCE / f"{stem}_lines.txt").write_text("\n".join(run.samples) + "\n", encoding="utf-8")
    print(f"\nWritten: {report.relative_to(ROOT)}")
    return 1 if any(r.status == "FAIL" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
