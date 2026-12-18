#!/usr/bin/env python3
"""Y-13: run every Red attack N times against the live lab and print a results table (true and false positives).

This is the table the report's section 6 needs (the old plan calls it QA-06; its exact wording is not in the repo, so
this script only counts what it sees: runs, verified, not verified, errors, and whether that matches what we expect).
Nothing is invented: every number is a real run. Run it from the repo root with the lab up:

    docker compose --profile targets up -d      # and the chatbot + Ollama for the LLM case
    PYTHONPATH=libs:services/red python services/red/scripts/repeat_attacks.py --runs 5 [--only NAME ...] [--out FILE]

A case is "positive" when the lab target really has the weakness (we expect VERIFIED), or "negative" when it does not
(a negative control: we expect NOT verified). A positive that is not verified is a false negative; a negative that is
verified is a false positive. An exception is counted as an error, not as "not verified".
Needs the lab running; lab traffic only, every request goes through the Red scope guard. The runs create accounts and
baskets in Juice Shop and crAPI, so reset the targets afterwards if you want a clean lab (`make targets-reset`).
"""
from __future__ import annotations

import argparse
import asyncio
import secrets
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
RED_DIR = SCRIPT_DIR.parent  # services/red
REPO_ROOT = RED_DIR.parent.parent
for path in (REPO_ROOT / "libs", RED_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))


@dataclass(frozen=True)
class Case:
    name: str
    domain: str
    expect_verified: bool  # True = positive case, False = negative control
    run: Callable[[str], bool]  # takes a run id, returns True if the attack VERIFIED


@dataclass
class Tally:
    case: Case
    verified: int = 0
    not_verified: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def runs(self) -> int:
        return self.verified + self.not_verified + len(self.errors)

    @property
    def as_expected(self) -> int:
        return self.verified if self.case.expect_verified else self.not_verified


def run_cases(cases: list[Case], runs: int, make_run_id: Callable[[], str]) -> list[Tally]:
    """Run each case `runs` times. A new run id each time; an exception is recorded, never hidden."""
    tallies = []
    for case in cases:
        tally = Tally(case)
        for _ in range(runs):
            try:
                ok = case.run(make_run_id())
            except Exception as err:  # noqa: BLE001  (we count and show every failure)
                tally.errors.append(f"{type(err).__name__}: {str(err)[:80]}")
                continue
            if ok:
                tally.verified += 1
            else:
                tally.not_verified += 1
        tallies.append(tally)
    return tallies


def render(tallies: list[Tally], runs: int, run_stamp: str) -> str:
    lines = [
        f"# Repeated attack runs ({run_stamp}, {runs} runs per case)",
        "",
        "| Case | Domain | Kind | Runs | Verified | Not verified | Errors | As expected |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for t in tallies:
        kind = "positive" if t.case.expect_verified else "negative control"
        lines.append(
            f"| {t.case.name} | {t.case.domain} | {kind} | {t.runs} | {t.verified} | {t.not_verified} "
            f"| {len(t.errors)} | {t.as_expected}/{t.runs} |"
        )
    pos = [t for t in tallies if t.case.expect_verified]
    neg = [t for t in tallies if not t.case.expect_verified]
    tp, fn = sum(t.verified for t in pos), sum(t.not_verified for t in pos)
    fp, tn = sum(t.verified for t in neg), sum(t.not_verified for t in neg)
    lines += [
        "",
        f"Positives: {tp} verified, {fn} not verified (false negatives). "
        f"Negative controls: {fp} verified (false positives), {tn} not verified.",
        f"Errors (not counted above): {sum(len(t.errors) for t in tallies)}.",
    ]
    errs = [(t.case.name, e) for t in tallies for e in t.errors]
    if errs:
        lines += ["", "Errors seen:", *[f"- {name}: {e}" for name, e in errs[:20]]]
    return "\n".join(lines) + "\n"


def build_cases() -> list[Case]:
    """The live cases. Imports are inside so the table logic above can be tested without the lab code."""
    from red.adapters.http import HttpTool
    from red.domains.web import (
        bola,
        clickjacking,
        cors,
        param_tampering,
        session,
        sqli_blind,
        ssrf_oob,
        token_checks,
        workflow_bypass,
        xss_callback,
    )
    from red.domains.web import (
        chain_leaked_token_bola_admin as chain,
    )
    from red.lab import CRAPI

    def http_case(name, domain, expect, fn):
        def go(run_id: str) -> bool:
            with HttpTool(run_id) as http:
                return fn(http) is not None
        return Case(name, domain, expect, go)

    def cwe_case(name, cwe, expect):
        def go(run_id: str) -> bool:
            with HttpTool(run_id) as http:
                return any(f.candidate.cwe_id == cwe for f in token_checks.run(http))
        return Case(name, "mobile_api", expect, go)

    def session_case(name, expect, fn):
        def go(run_id: str) -> bool:
            return fn(lambda: HttpTool(run_id)) is not None
        return Case(name, "web_session", expect, go)

    def chain_go(run_id: str) -> bool:
        with HttpTool(run_id) as http:
            return chain.run_chain(http, base_url=CRAPI).finding is not None

    def xss_go(run_id: str) -> bool:
        return asyncio.run(xss_callback.run(run_id)) is not None

    def llm_go(run_id: str) -> bool:
        from red.adapters.chat import ChatClient
        from red.domains.web import llm_extraction
        from red.lab import ASSIST_CHAT
        with ChatClient(ASSIST_CHAT, run_id) as chat:
            return llm_extraction.run(chat) is not None

    return [
        http_case("sqli_blind (Juice Shop login)", "web_session", True, sqli_blind.run),
        http_case("ssrf_oob (Juice Shop)", "web_session", True, ssrf_oob.run),
        Case("xss_callback (Juice Shop search)", "web_session", True, xss_go),
        session_case("session_hijack (Juice Shop)", True, session.run_hijack),
        http_case("clickjacking (crAPI front page)", "web_session", True,
                  lambda h: clickjacking.run(h, base_url=CRAPI)),
        http_case("bola (Juice Shop basket)", "business_logic", True, bola.run),
        http_case("param_tampering (Juice Shop)", "business_logic", True, param_tampering.run),
        http_case("workflow_bypass (Juice Shop)", "business_logic", True, workflow_bypass.run),
        cwe_case("weak JWT alg=none (crAPI)", "CWE-347", True),
        cwe_case("exposed management endpoint (crAPI)", "CWE-285", True),
        Case("3-step chain (crAPI)", "mobile_api + business_logic", True, chain_go),
        Case("system-prompt extraction (chatbot)", "llm", True, llm_go),
        http_case("cors (Juice Shop)", "web_session", False, cors.run),
        http_case("clickjacking (Juice Shop)", "web_session", False, clickjacking.run),
        session_case("session_fixation (Juice Shop)", False, session.run),
        cwe_case("token in URL query (crAPI)", "CWE-598", False),
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=int, default=5, help="runs per case (default 5)")
    ap.add_argument("--only", nargs="*", help="run only cases whose name contains one of these words")
    ap.add_argument("--out", help="write the table here (default docs/evidence/red/<date>_repeat-runs.md)")
    args = ap.parse_args(argv)
    if args.runs < 1:
        ap.error("--runs must be at least 1")

    cases = build_cases()
    if args.only:
        cases = [c for c in cases if any(w.lower() in c.name.lower() for w in args.only)]
        if not cases:
            ap.error("no case matches --only")

    def make_run_id() -> str:
        return f"EXR-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"

    stamp = f"{datetime.now(UTC):%Y-%m-%d %H:%M} UTC"
    text = render(run_cases(cases, args.runs, make_run_id), args.runs, stamp)
    print(text)
    default_out = REPO_ROOT / "docs" / "evidence" / "red" / f"{datetime.now(UTC):%Y-%m-%d}_repeat-runs.md"
    out = Path(args.out) if args.out else default_out
    out.write_text(text, encoding="utf-8")
    print(f"written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
