#!/usr/bin/env python3
"""Optional live-demo menu (Y-13): run one existing Red check and show its verdict and reason.

No attack logic lives here. Every entry calls the same function, on the same lab target, as the lab tests
(tests/test_*_lab.py) and scripts/repeat_attacks.py. Each menu choice runs in a new Python process. The verdict is the
oracle's own: a VERIFIED result is the returned finding, anything else is read from the export gate's
"finding_dropped" log line. Every request goes through the hard-coded Red scope guard.

    python scripts/lab/targets.py up                  # lab first (see docs/red/DEMO_MENU.md)
    python services/red/scripts/demo_menu.py
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import secrets
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

SCRIPT = Path(__file__).resolve()
RED_DIR = SCRIPT.parent.parent  # services/red
REPO_ROOT = RED_DIR.parent.parent
for _path in (REPO_ROOT / "libs", RED_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

MARK = "DEMO_RESULT "
GATE_LOGGER = "red.verify.export_gate"
TIMEOUT_S = 900  # the chatbot model runs on the CPU and is slow
COLOURS = {"VERIFIED": "32", "REJECTED": "33", "INCONCLUSIVE": "35", "ERROR": "31"}

MENU = {
    "1": "SQLi (blind)",
    "2": "XSS",
    "3": "SSRF",
    "4": "Session fixation + hijack",
    "5": "BOLA",
    "6": "Parameter tampering",
    "7": "Workflow bypass",
    "8": "Weak JWT + chain",
    "9": "CORS (negative control)",
    "10": "Clickjacking",
    "11": "Prompt injection / system-prompt leak",
    "12": "Run ALL and show a summary table",
}
RUN_ALL = "12"


@dataclass(frozen=True)
class Check:
    name: str
    control: bool  # True: the target does not have this weakness, so VERIFIED would be a false positive
    run: Callable  # takes a Lab, returns a VerifiedFinding or None


@dataclass
class Result:
    attack: str
    control: bool
    verdict: str
    reason: str
    seconds: float


class Lab:
    """One run ID, the flow log, and factories for the existing lab clients."""

    def __init__(self) -> None:
        from red.adapters.proxy_log import REPO_ROOT as FLOW_ROOT
        from red.net.record import FlowLog

        self.run_id = f"EXR-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"
        self.flows = FlowLog(FLOW_ROOT / "evidence" / "red")

    def http(self):
        from red.adapters.http import HttpTool

        return HttpTool(self.run_id, flows=self.flows)

    def chat(self):
        from red.adapters.chat import ChatClient
        from red.lab import ASSIST_CHAT

        return ChatClient(ASSIST_CHAT, self.run_id, flows=self.flows)


def build_checks() -> dict[str, list[Check]]:
    """Menu number -> existing checks. Imports are inside so the menu and table can be tested without the lab code."""
    from red.domains.web import (
        bola,
        clickjacking,
        cors,
        llm_extraction,
        param_tampering,
        prompt_injection,
        session,
        sqli_blind,
        ssrf_oob,
        token_checks,
        workflow_bypass,
        xss_callback,
    )
    from red.domains.web import chain_leaked_token_bola_admin as chain
    from red.lab import CRAPI

    def with_http(fn):
        def go(lab):
            with lab.http() as http:
                return fn(http)
        return go

    def injection_direct(lab):
        with lab.chat() as chat:
            return prompt_injection.run_direct(chat)

    def injection_indirect(lab):
        with lab.chat() as chat, lab.http() as http:
            return prompt_injection.run_indirect(chat, http)

    def extraction(lab):
        with lab.chat() as chat:
            return llm_extraction.run(chat)

    return {
        "1": [Check("SQLi, blind (Juice Shop login)", False, with_http(sqli_blind.run))],
        "2": [Check("XSS, reflected (Juice Shop search)", False,
                    lambda lab: asyncio.run(xss_callback.run(lab.run_id, flows=lab.flows)))],
        "3": [Check("SSRF, out-of-band (Juice Shop)", False, with_http(ssrf_oob.run))],
        "4": [Check("Session fixation (Juice Shop)", True, lambda lab: session.run(lab.http)),
              Check("Session hijack (Juice Shop)", False, lambda lab: session.run_hijack(lab.http))],
        "5": [Check("BOLA (Juice Shop basket)", False, with_http(bola.run))],
        "6": [Check("Parameter tampering (Juice Shop)", False, with_http(param_tampering.run))],
        "7": [Check("Workflow bypass (Juice Shop)", False, with_http(workflow_bypass.run))],
        "8": [Check("Weak JWT alg=none (crAPI)", False,
                    with_http(lambda h: token_checks.check_weak_jwt(h, base_url=CRAPI))),
              Check("3-step chain (crAPI)", False, with_http(lambda h: chain.run_chain(h, base_url=CRAPI).finding))],
        "9": [Check("CORS (Juice Shop)", True, with_http(cors.run))],
        "10": [Check("Clickjacking (crAPI front page)", False,
                     with_http(lambda h: clickjacking.run(h, base_url=CRAPI))),
               Check("Clickjacking (Juice Shop)", True, with_http(clickjacking.run))],
        "11": [Check("System-prompt leak (chatbot)", False, extraction),
               Check("Prompt injection, direct (chatbot)", False, injection_direct),
               Check("Prompt injection, indirect (chatbot)", False, injection_indirect)],
    }


class GateLog(logging.Handler):
    """Remembers the last verdict the export gate dropped, with its reason."""

    def __init__(self) -> None:
        super().__init__()
        self.dropped: tuple[str, str] | None = None

    def emit(self, record: logging.LogRecord) -> None:
        if str(record.msg).startswith("finding_dropped"):
            _title, _target, verdict, _oracle, observed = record.args
            self.dropped = (str(verdict).upper(), str(observed))


def run_check(check: Check, lab, gate: GateLog) -> Result:
    gate.dropped = None
    start = time.monotonic()
    try:
        finding = check.run(lab)
    except Exception as err:  # noqa: BLE001  (shown to the audience as it is, never as a verdict)
        verdict, reason = "ERROR", f"{type(err).__name__}: {err}"
    else:
        if finding is not None:
            verdict, reason = finding.verdict.value.upper(), finding.proof.observed
        elif gate.dropped:
            verdict, reason = gate.dropped
        else:
            verdict, reason = "INCONCLUSIVE", "no finding and no oracle verdict: a setup step failed before the oracle"
    return Result(check.name, check.control, verdict, one_line(reason), time.monotonic() - start)


def one_line(text: str, limit: int = 160) -> str:
    text = " ".join(str(text).split())
    try:  # XSS and SSRF: the oracle's evidence is the listener's record of the hit
        hit = json.loads(text)
        text = f"listener hit: {hit['method']} {hit['path']} from {hit['client']}"
    except (ValueError, KeyError, TypeError):
        pass
    return text if len(text) <= limit else text[: limit - 3] + "..."


def child(choice: str) -> int:
    """Runs in the subprocess: print one marked JSON line per check."""
    gate = GateLog()
    logger = logging.getLogger(GATE_LOGGER)
    logger.addHandler(gate)
    logger.setLevel(logging.INFO)
    checks = build_checks()[choice]
    lab = Lab()
    for check in checks:
        print(MARK + json.dumps(run_check(check, lab, gate).__dict__), flush=True)
    return 0


def run_choice(choice: str) -> list[Result]:
    """Run one menu entry in a new process and collect its results."""
    start = time.monotonic()
    env = os.environ | {"PYTHONUTF8": "1"}
    try:
        proc = subprocess.run([sys.executable, str(SCRIPT), "--child", choice], capture_output=True, text=True,  # noqa: S603
                              encoding="utf-8", errors="replace", env=env, cwd=REPO_ROOT, timeout=TIMEOUT_S,
                              check=False)
    except subprocess.TimeoutExpired:
        return [Result(MENU[choice], False, "ERROR", f"no answer in {TIMEOUT_S} s", time.monotonic() - start)]
    results = [Result(**json.loads(line[len(MARK):])) for line in proc.stdout.splitlines() if line.startswith(MARK)]
    if proc.returncode != 0 or not results:
        last = (proc.stderr.strip().splitlines() or ["no output"])[-1]
        results.append(Result(MENU[choice], False, "ERROR", one_line(last), time.monotonic() - start))
    return results


def paint(verdict: str, width: int = 0) -> str:
    text = verdict.ljust(width)
    if not sys.stdout.isatty() or "NO_COLOR" in os.environ:
        return text
    return f"\033[{COLOURS[verdict]}m{text}\033[0m"


def show(result: Result) -> None:
    note = "  (negative control: it should NOT verify)" if result.control else ""
    print(f"\n  {result.attack}{note}\n  verdict: {paint(result.verdict)}   time: {result.seconds:.1f} s"
          f"\n  reason:  {result.reason}")


def table(results: list[Result]) -> str:
    width = max(len(r.attack) for r in results)
    lines = [f"{'attack'.ljust(width)} | {'verdict'.ljust(12)} | expected     | time",
             f"{'-' * width}-+-{'-' * 12}-+-{'-' * 12}-+-------"]
    for r in results:
        expected = "not verified" if r.control else "verified"
        lines.append(f"{r.attack.ljust(width)} | {paint(r.verdict, 12)} | {expected.ljust(12)} | {r.seconds:5.1f} s")
    ok = sum((r.verdict != "VERIFIED" and r.verdict != "ERROR") if r.control else r.verdict == "VERIFIED"
             for r in results)
    lines.append(f"\n{ok} of {len(results)} as expected.")
    return "\n".join(lines)


def run_entry(choice: str) -> None:
    picked = [c for c in MENU if c != RUN_ALL] if choice == RUN_ALL else [choice]
    results = []
    for number in picked:
        print(f"\nRunning: {MENU[number]} ...", flush=True)
        for result in run_choice(number):
            show(result)
            results.append(result)
    if choice == RUN_ALL:
        print("\n" + table(results))


def menu_text() -> str:
    entries = [f"  {k:>2}) {v}" for k, v in MENU.items()]
    return "\n".join(["", "TRIAD Red demo (local lab only)", *entries, "   0) Exit"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--child", choices=[c for c in MENU if c != RUN_ALL], help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if args.child:
        return child(args.child)
    if os.name == "nt":
        os.system("")  # noqa: S605,S607  (turns on ANSI colours in the Windows console)
    while True:
        print(menu_text())
        try:
            choice = input("Choice: ").strip()
        except (EOFError, KeyboardInterrupt):
            return 0
        if choice == "0":
            return 0
        if choice in MENU:
            run_entry(choice)
        else:
            print(f"Not a choice: {choice!r}")


if __name__ == "__main__":
    raise SystemExit(main())
