#!/usr/bin/env python3
"""sahm (سهم, "arrow"): Red-team-only interactive console (REPL).

Thin shell only -- **no new attack logic lives here**. Every attack this console can run is one
of the existing checks already wired into `scripts/demo_menu.py` (`build_checks()`/`run_check()`,
imported unchanged) plus the five Juice Shop "verify" variants that already exist as
`scripts/_verify_*.py` one-off scripts (the same `red.domains.web.*` `run()` functions those
scripts call, wrapped here the same way `demo_menu.py` itself wraps its own entries, so they
show up as ordinary numbered menu choices with a verdict and a reason instead of three bare
print statements). Every request those checks make still goes through the hard-coded Red scope
guard (`red.scope.ScopeGuard`) exactly as it already does -- this file never touches `scope.py`.

Windows: works from a plain `cmd.exe` or PowerShell, from the repo root:

    python services/red/scripts/sahm.py

Needs the same setup as `demo_menu.py` (see docs/red/DEMO_MENU.md): the lab targets up for
anything beyond `banner`/`help`/`status`/`targets`/`allow`/`check`/`list`/`mode`/`brain`/`evade`.

Commands: see `help` inside the console, or docs/red/SAHM_CONSOLE.md.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path

import httpx

SCRIPT = Path(__file__).resolve()
SCRIPTS_DIR = SCRIPT.parent               # services/red/scripts
RED_DIR = SCRIPTS_DIR.parent              # services/red
REPO_ROOT = RED_DIR.parent.parent
for _path in (REPO_ROOT / "libs", RED_DIR, SCRIPTS_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import demo_menu  # noqa: E402  (scripts/demo_menu.py -- Y-13's own menu; this file adds no attack of its own)

NAME = "sahm"
PROMPT = f"{NAME}> "
GATE_LOGGER = demo_menu.GATE_LOGGER

# demo_menu's own numbers 1-11 are kept as-is (its "12" is "run all", which this console has as
# its own `run all` command instead, so it is left out of this dict). 12-16 are the five Juice
# Shop "verify" variants that otherwise only exist as scripts/_verify_*.py one-off scripts.
EXTRA_MENU = {
    "12": "SQLi, error-based (Juice Shop, verify variant)",
    "13": "SQLi, union-based (Juice Shop, verify variant)",
    "14": "SQLi, time-blind (Juice Shop, verify variant)",
    "15": "XSS, reflected (Juice Shop, verify variant)",
    "16": "XSS, DOM-based (Juice Shop, verify variant)",
}
# The one entry with a real, existing GRC-export path (scripts/export_chain_to_grc.py).
CHAIN_CHOICE = "8"


def menu() -> dict[str, str]:
    """Combined menu text: demo_menu's 1-11 plus the five extra Juice Shop variants."""
    base = {k: v for k, v in demo_menu.MENU.items() if k != demo_menu.RUN_ALL}
    return {**base, **EXTRA_MENU}


def build_extra_checks() -> dict[str, list[demo_menu.Check]]:
    """The five Juice Shop verify-variant checks, wrapped exactly as demo_menu.build_checks()
    wraps its own entries: same Check dataclass, same Lab, same run_check -- no new logic."""
    from red.domains.web import (
        sqli_error_based_juice_shop,
        sqli_time_blind_juice_shop,
        sqli_union_based_juice_shop,
        xss_dom_juice_shop,
        xss_reflected_juice_shop,
    )

    def with_http(fn):
        def go(lab):
            with lab.http() as http:
                return fn(http)
        return go

    def with_browser(fn):
        def go(lab):
            return asyncio.run(fn(lab.run_id, flows=lab.flows))
        return go

    return {
        "12": [demo_menu.Check(EXTRA_MENU["12"], False, with_http(sqli_error_based_juice_shop.run))],
        "13": [demo_menu.Check(EXTRA_MENU["13"], False, with_http(sqli_union_based_juice_shop.run))],
        "14": [demo_menu.Check(EXTRA_MENU["14"], False, with_http(sqli_time_blind_juice_shop.run))],
        "15": [demo_menu.Check(EXTRA_MENU["15"], False, with_browser(xss_reflected_juice_shop.run))],
        "16": [demo_menu.Check(EXTRA_MENU["16"], False, with_browser(xss_dom_juice_shop.run))],
    }


def build_all_checks() -> dict[str, list[demo_menu.Check]]:
    return {**demo_menu.build_checks(), **build_extra_checks()}


@dataclass
class State:
    mode: str = "standalone"  # "standalone" | "integrated"
    evade: bool = False       # session preference only; net/adaptive.py is not wired to any check
    last_results: list = field(default_factory=list)


def banner() -> str:
    scope_path = (RED_DIR / "red" / "scope.py").resolve()
    try:
        scope_path = scope_path.relative_to(REPO_ROOT)
    except ValueError:
        pass
    art = r"""
   _____  ___   __  ______  ___
  / ___/ /   | / / / / __ \/   |
  \__ \ / /| |/ /_/ / / / / /| |
 ___/ // ___ / __  / /_/ / ___ |
/____//_/  |_\/_/_/_____/_/  |_|
"""
    lines = [
        art,
        f"{NAME} -- TRIAD Red console (thin shell over existing Red code, Y-13 family)",
        "lab-only  allowlist-enforced  verify-before-report",
        f"allowlist: {scope_path}",
    ]
    return "\n".join(lines)


def ollama_status() -> tuple[bool, str]:
    """A quick reachability probe of LLM_BASE_URL -- never a full planner call (that can take
    up to LLM_TIMEOUT_S, and would need a real role/schema). Never prints any key."""
    base_url = os.environ.get("LLM_BASE_URL", "http://localhost:11434/v1").rstrip("/")
    try:
        resp = httpx.get(f"{base_url}/models", timeout=3.0)
        resp.raise_for_status()
    except httpx.HTTPError as err:
        return False, f"unreachable ({type(err).__name__})"
    return True, f"answers (HTTP {resp.status_code})"


def cmd_status(state: State) -> None:
    ok, detail = ollama_status()
    model = os.environ.get("LLM_MODEL_PLANNER", "") or "(LLM_MODEL_PLANNER not set)"
    provider = os.environ.get("LLM_PROVIDER", "ollama")
    base_url = os.environ.get("LLM_BASE_URL", "http://localhost:11434/v1")
    print(f"planner LLM ({provider} at {base_url}): {'UP' if ok else 'DOWN'} -- {detail}")
    print(f"current model : {model}")
    print(f"current mode  : {state.mode}")
    print(f"evasion       : {'on' if state.evade else 'off'} (built, not wired into any check -- see `evade`)")


def cmd_targets() -> None:
    from red import lab
    from red.scope import PINNED_HOSTS, ScopeGuard, ScopeViolation

    print("In-scope lab targets (services/red/red/lab.py):")
    for name in ("JUICE_SHOP", "CRAPI", "ASSIST_CHAT", "OOB_LISTENER", "OOB_LISTENER_INTERNAL"):
        url = getattr(lab, name, None)
        if url is None:
            continue
        try:
            ScopeGuard().check_url(url)
        except ScopeViolation:
            status = "NOT in scope guard allowlist"
        else:
            status = "in scope"
        print(f"  {name:<20} {url}   ({status})")
    if PINNED_HOSTS:
        print("  pinned hostnames also accepted by the scope guard: " + ", ".join(PINNED_HOSTS))


def cmd_allow() -> None:
    from red.scope import ALLOWED_NETWORKS, ALLOWED_SCHEMES, PINNED_HOSTS

    print("Active Red allowlist (services/red/red/scope.py -- hard-coded, never read from config):")
    print("  networks:")
    for net in ALLOWED_NETWORKS:
        print(f"    {net}")
    print("  pinned hosts:")
    for host, ip in PINNED_HOSTS.items():
        print(f"    {host} -> {ip}")
    print(f"  schemes: {', '.join(sorted(ALLOWED_SCHEMES))}")


def cmd_check(url: str) -> None:
    from red.scope import ScopeGuard, ScopeViolation

    if not url:
        print("usage: check <url>")
        return
    try:
        target = ScopeGuard().check_url(url)
    except ScopeViolation as violation:
        print(f"BLOCKED  {url}")
        print(f"  reason: {violation.reason}")
    else:
        print(f"ALLOWED  {url}")
        print(f"  resolves to: {target.host} -> {target.ip}")


def cmd_list() -> None:
    entries = [f"  {k:>2}) {v}" for k, v in menu().items()]
    print("\n".join(["sahm attack menu (numbers match `run <n>`; `run all` runs every one):", *entries]))


def _run_one(choice: str, checks: list[demo_menu.Check], state: State, gate: demo_menu.GateLog) -> list:
    print(f"\nRunning: {menu().get(choice, choice)} ...", flush=True)
    lab = demo_menu.Lab()
    results = []
    for check in checks:
        result = demo_menu.run_check(check, lab, gate)
        demo_menu.show(result)
        results.append(result)
    if choice == CHAIN_CHOICE:
        _maybe_send_chain_to_grc(state, lab)
    return results


def _maybe_send_chain_to_grc(state: State, lab: "demo_menu.Lab") -> None:
    """`mode integrated` only, and only for the one check with a real, existing GRC-export path:
    scripts/export_chain_to_grc.py. Calls its own `run()` unchanged -- it re-runs the chain and
    sends the resulting finding to GRC itself; nothing here builds or sends a finding."""
    if state.mode != "integrated":
        return
    print("\n[mode integrated] sending the 3-step chain finding to GRC via scripts/export_chain_to_grc.py ...")
    import export_chain_to_grc

    argv = ["--run-id", lab.run_id]
    code = export_chain_to_grc.run(argv)
    print(f"[mode integrated] export_chain_to_grc exited {code} (see output above)")


def cmd_run(arg: str, state: State) -> None:
    all_checks = build_all_checks()
    gate = demo_menu.GateLog()
    logger = logging.getLogger(GATE_LOGGER)
    logger.addHandler(gate)
    logger.setLevel(logging.INFO)
    try:
        if arg == "all":
            results = []
            for choice in sorted(all_checks, key=int):
                results.extend(_run_one(choice, all_checks[choice], state, gate))
            print("\n" + demo_menu.table(results))
            state.last_results = results
        elif arg in all_checks:
            state.last_results = _run_one(arg, all_checks[arg], state, gate)
        else:
            print(f"usage: run <n> | run all   (try `list` for the numbers; got {arg!r})")
    finally:
        logger.removeHandler(gate)


def cmd_mode(arg: str, state: State) -> None:
    if not arg:
        print(f"mode: {state.mode}")
        return
    if arg not in ("standalone", "integrated"):
        print("usage: mode [standalone|integrated]")
        return
    state.mode = arg
    note = " (run 8, the weak-JWT/chain entry, will also POST the chain finding to GRC)" if arg == "integrated" else ""
    print(f"mode: {state.mode}{note}")


def cmd_brain(arg: str) -> None:
    # red/planner/planner.py always asks the LLM (`Planner._ask_llm`); there is no rule-based
    # decision path to switch to anywhere in services/red. Said plainly instead of faking a toggle.
    print("brain: not supported. The Red planner (red/planner/planner.py) always asks the LLM for its "
          "next step and checks the answer against code-built lists; there is no separate rule-based "
          "mode in this codebase to switch to.")
    if arg:
        print(f"  (ignoring {arg!r} -- there is nothing to switch)")


def cmd_evade(arg: str, state: State) -> None:
    # red/net/adaptive.py's AdaptiveRequester is real, tested code, but no attack module in
    # red/domains/web imports it -- it never sits between a check and the scope-guarded
    # transport. Said plainly instead of pretending a flag here changes attack behaviour.
    if arg in ("on", "off"):
        state.evade = arg == "on"
    elif arg:
        print("usage: evade [on|off]")
        return
    print(f"evade: {'on' if state.evade else 'off'} (recorded here only)")
    print("  WAF/rate-limit evasion (red/net/adaptive.py, AdaptiveRequester, Y-12/E01-01) is built "
          "and unit-tested, but it is not wired into any attack path in services/red/red/domains/web. "
          "Setting this has no effect on any check `run` executes.")


def cmd_model(arg: str) -> None:
    if not arg:
        current = os.environ.get("LLM_MODEL_PLANNER", "")
        print(f"model: {current or '(not set)'}")
        return
    os.environ["LLM_MODEL_PLANNER"] = arg
    print(f"model: LLM_MODEL_PLANNER set to {arg!r} for this session")


HELP = """\
Commands:
  banner                 header, scope warning and the allowlist's file path
  help                   this text
  clear                  clear the screen
  exit                   leave
  status                 is the planner LLM reachable? current model, current mode, evasion
  targets                in-scope lab targets (read from red/lab.py)
  allow                  the active Red allowlist (read from red/scope.py)
  check <url>            run the scope guard on one URL: ALLOWED or BLOCKED + reason
  list                   the attack menu
  run <n>                run one attack by number, reusing demo_menu's run_check
  run all                run every attack, show the summary table
  model [name]           show, or set LLM_MODEL_PLANNER for this session
  mode [standalone|integrated]   show, or switch; integrated also sends the chain (8) to GRC
  brain [rule|llm]       planner decision mode -- reports that this is not supported (no toggle)
  evade [on|off]         WAF evasion -- reports that it is built but not wired (no real effect)
"""


def dispatch(line: str, state: State) -> bool:
    """Returns False to stop the REPL."""
    try:
        parts = shlex.split(line)
    except ValueError as err:
        print(f"cannot parse that line: {err}")
        return True
    if not parts:
        return True
    cmd, *rest = parts
    arg = " ".join(rest)
    if cmd in ("exit", "quit"):
        return False
    if cmd == "help":
        print(HELP)
    elif cmd == "banner":
        print(banner())
    elif cmd == "clear":
        os.system("cls" if os.name == "nt" else "clear")  # noqa: S605,S607
    elif cmd == "status":
        cmd_status(state)
    elif cmd == "targets":
        cmd_targets()
    elif cmd == "allow":
        cmd_allow()
    elif cmd == "check":
        cmd_check(arg)
    elif cmd == "list":
        cmd_list()
    elif cmd == "run":
        cmd_run(arg, state)
    elif cmd == "model":
        cmd_model(arg)
    elif cmd == "mode":
        cmd_mode(arg, state)
    elif cmd == "brain":
        cmd_brain(arg)
    elif cmd == "evade":
        cmd_evade(arg, state)
    else:
        print(f"not a command: {cmd!r}. Type `help`.")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--command", action="append", default=None, help=argparse.SUPPRESS)  # scripted/tests
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if os.name == "nt":
        os.system("")  # noqa: S605,S607  (turns on ANSI colours in the Windows console, same as demo_menu.py)
    state = State()
    print(banner())
    print("Type `help` for commands, `exit` to leave.")
    if args.command:
        for line in args.command:
            print(f"\n{PROMPT}{line}")
            if not dispatch(line, state):
                return 0
        return 0
    while True:
        try:
            line = input(PROMPT).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not dispatch(line, state):
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
