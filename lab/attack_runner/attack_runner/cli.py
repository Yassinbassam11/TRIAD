"""O-02 attack runner: one command per run, or a plan of many runs that goes on unattended.

    python -m attack_runner check
    python -m attack_runner run --scenario ad --kind attack
    python -m attack_runner run --scenario linux --kind benign --minutes 20
    python -m attack_runner loop --plan plan.example.yaml
    add --dry-run to print what would run, with no traffic, markers or records

Every run: start marker -> stages -> reset (attack runs) -> end marker -> runs.jsonl line -> 30 s gap.
The reset is inside the run because on Linux it uses the same sudo command as the attack and raises the same alerts.
A failed run is still recorded (status "aborted") so G-03 can drop it; Ctrl+C does the same and stops.
"""

import argparse
import getpass
import random
import socket
import subprocess
import sys
import time
from pathlib import Path

from .config import LabConfig, load_config
from .runlog import STAGE_GAP_S, MarkerSender, Run, append_run, make_run_id, next_number, sleep_until_quiet, utc_now
from .scenarios import ATTACKER_LEG, NEEDS, SCENARIOS, TARGET_HOSTS

REPO_ROOT = Path(__file__).resolve().parents[3]
PROMPTS = {
    "helpdesk_password": "helpdesk01 seasonal password (added to the spray list in memory): ",
    "staff_password": "password of the 10 staff users (benign AD logons): ",
    "linux_password": "appuser password on LNX-APP01: ",
}


def ask_secrets(jobs: list[tuple[str, str]]) -> dict:
    needed = sorted({name for job in jobs for name in NEEDS[job]})
    return {name: getpass.getpass(PROMPTS[name]) for name in needed}


def _wait_preferred(ip: str, alias: str, timeout: float = 15.0) -> None:
    """Block until `ip` on `alias` reaches AddressState Preferred (usable), or raise after `timeout`."""
    check = (f"(Get-NetIPAddress -InterfaceAlias '{alias}' -IPAddress {ip} "
             "-ErrorAction SilentlyContinue).AddressState")
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", check],  # noqa: S603, S607
                             capture_output=True, text=True).stdout.strip()
        if out == "Preferred":
            return
        time.sleep(1)
    raise RuntimeError(f"{ip} on {alias} did not become usable (last state: {out or 'absent'})")


def set_internal_leg(cfg: LabConfig, enabled: bool) -> None:
    """Give the lab-internal adapter its 10.10.20.50 address only during network runs, so AD/Linux traffic
    leaves from 10.10.30.50 through OPNsense (and the FortiGate) and never straight onto lab-internal.

    The adapter is left ENABLED the whole time: toggling the NIC driver (Enable/Disable-NetAdapter) while
    EVE-NG holds the vmnet busy deadlocks Windows NetCfg/PnP (seen 18 Dec). Adding/removing the IP is a light
    operation that does not. With no 10.10.20.x address there is no connected route for lab-internal, so
    AD/Linux keep using 10.10.0.0/16 -> 10.10.30.1; adding the address creates that route for the ARP stage.
    Needs an elevated shell. The adapter must already be enabled (one-time host setup)."""
    if not cfg.internal_adapter:
        return
    alias = cfg.internal_adapter
    remove = (f"Remove-NetIPAddress -InterfaceAlias '{alias}' -IPAddress {cfg.internal_ip} "
              "-Confirm:$false -ErrorAction SilentlyContinue")
    if enabled:
        # Disable duplicate-address detection first, or the freshly added IP sits Tentative for a few seconds
        # and scapy can neither send ARP from it nor resolve the targets (seen 18 Dec). With DadTransmits 0 the
        # address is Preferred immediately.
        cmd = (f"Set-NetIPInterface -InterfaceAlias '{alias}' -DadTransmits 0 -ErrorAction SilentlyContinue; "
               f"{remove}; New-NetIPAddress -InterfaceAlias '{alias}' -IPAddress {cfg.internal_ip} -PrefixLength 24")
    else:
        cmd = remove
    subprocess.run(["powershell", "-NoProfile", "-Command", cmd],  # noqa: S603, S607  (fixed command, cfg values)
                   check=True)
    if enabled:
        _wait_preferred(cfg.internal_ip, alias)
    else:
        time.sleep(2)


def one_run(cfg: LabConfig, scenario: str, kind: str, minutes: float | None, secrets: dict,
            markers: MarkerSender, runs_file: Path, dry_run: bool) -> str:
    module = SCENARIOS[scenario]
    number = next_number(runs_file, scenario, kind)
    run = Run(run_id=make_run_id(scenario, kind, number), kind=kind, scenario=scenario, variant=cfg.variant,
              attacker_ips=[getattr(cfg, ATTACKER_LEG[scenario])], target_hosts=TARGET_HOSTS[scenario],
              stage_gap=STAGE_GAP_S)
    if kind == "benign" and minutes is None:
        minutes = random.uniform(15, 30)  # noqa: S311  (Ganna: benign runs last 15-30 min)
    print(f"\n== {run.run_id} {kind} {scenario}" + (f" {minutes:.0f} min" if kind == "benign" else ""))
    if dry_run:
        return "dry-run"
    if scenario == "network":
        set_internal_leg(cfg, True)
    try:
        run.start_utc = utc_now()
        markers.send("start", run.run_id, run.start_utc)
        try:
            if kind == "attack":
                module.run_attack(cfg, run, secrets)
            else:
                module.run_benign(cfg, secrets, until=time.time() + minutes * 60)
            run.status = "completed"
        except KeyboardInterrupt:
            run.status, run.note = "aborted", "stopped by the operator"
            raise
        except Exception as err:  # noqa: BLE001  (a failed run is recorded, then the loop goes on)
            run.status, run.note = "failed", f"{type(err).__name__}: {err}"
            print(f"  FAILED: {run.note}")
        finally:
            if kind == "attack":                 # a benign run changes nothing, so there is nothing to undo
                try:
                    module.reset(cfg, secrets)
                    print("  reset done")
                except Exception as err:  # noqa: BLE001
                    print(f"  WARNING reset failed: {err}  -> fix by hand before the next {scenario} run")
            run.end_utc = utc_now()
            markers.send("end", run.run_id, run.end_utc)
            append_run(runs_file, run)
            print(f"  recorded {run.run_id} status={run.status}")
    finally:
        if scenario == "network":
            set_internal_leg(cfg, False)
    sleep_until_quiet(cfg.gap_seconds)
    return run.status


def check(cfg: LabConfig) -> int:
    """Quick reachability test before a loop: TCP 445 (DC01), 22 (LNX-APP01), 53/udp answer from the gateway."""
    ok = True
    for name, ip, port in (("DC01 smb", cfg.dc_ip, 445), ("DC01 ldap", cfg.dc_ip, 389),
                           ("LNX-APP01 ssh", cfg.linux_ip, 22)):
        try:
            with socket.create_connection((ip, port), timeout=5, source_address=(cfg.attack_ip, 0)):
                print(f"  OK   {name} {ip}:{port} from {cfg.attack_ip}")
        except OSError as err:
            ok = False
            print(f"  FAIL {name} {ip}:{port} from {cfg.attack_ip}: {err}")
    print(f"  markers go to {cfg.collector_ip}:{cfg.collector_port} (UDP: no answer expected, check the collector)")
    return 0 if ok else 1


def load_plan(path: str) -> list[dict]:
    import yaml

    steps = yaml.safe_load(Path(path).read_text(encoding="utf-8"))["runs"]
    for step in steps:
        if step["scenario"] not in SCENARIOS or step["kind"] not in ("attack", "benign"):
            raise ValueError(f"bad plan step: {step}")
    return steps


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="attack_runner", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", help="YAML settings (default: built-in lab values)")
    parser.add_argument("--no-markers", action="store_true", help="do not send syslog run markers")
    parser.add_argument("--dry-run", action="store_true")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    one = sub.add_parser("run")
    one.add_argument("--scenario", choices=sorted(SCENARIOS), required=True)
    one.add_argument("--kind", choices=["attack", "benign"], default="attack")
    one.add_argument("--minutes", type=float, help="benign run length (default 15-30, random)")
    many = sub.add_parser("loop")
    many.add_argument("--plan", required=True)
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    if args.cmd == "check":
        return check(cfg)
    if args.cmd == "run":
        steps = [{"scenario": args.scenario, "kind": args.kind, "count": 1, "minutes": args.minutes}]
    else:
        steps = load_plan(args.plan)
    jobs = [(s["scenario"], s["kind"]) for s in steps]
    secrets = {} if args.dry_run else ask_secrets(jobs)
    markers = MarkerSender(cfg.collector_ip, cfg.collector_port, cfg.attack_ip,
                           enabled=not (args.no_markers or args.dry_run))
    runs_file = Path(cfg.runs_file)
    if not runs_file.is_absolute():          # relative paths count from the repo root, wherever you start it
        runs_file = REPO_ROOT / runs_file
    results: dict[str, int] = {}
    try:
        for step in steps:
            for _ in range(int(step.get("count", 1))):
                status = one_run(cfg, step["scenario"], step["kind"], step.get("minutes"), secrets, markers,
                                 runs_file, args.dry_run)
                results[status] = results.get(status, 0) + 1
    except KeyboardInterrupt:
        print("\nStopped. The current run is recorded as aborted.")
        return 130
    finally:
        print(f"\nSummary: {results}  records: {runs_file}")
    return 0 if not results.get("failed") else 1


if __name__ == "__main__":
    sys.exit(main())
