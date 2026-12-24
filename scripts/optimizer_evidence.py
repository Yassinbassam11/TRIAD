#!/usr/bin/env python3
"""Optimizer results for the report, from the synthetic safeguards file (G-07, A-11, 419-V5).

    python scripts/optimizer_evidence.py --out docs/evidence/grc/2026-12-24_optimizer-sweep_safeguards.md [--date YYYY-MM-DD]

Same numbers as `python -m grc.optimizer` and POST /internal/v1/optimizer: this calls grc.optimizer.report.build_report.
The output is deterministic and names the SHA-256 of its inputs, so a test can tell when the committed file is stale.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "libs"), str(ROOT / "services" / "grc")]
from grc.optimizer.loader import default_safeguards_path  # noqa: E402
from grc.optimizer.report import build_report  # noqa: E402
from grc.risk.scenarios import default_scenarios_path, load_scenarios  # noqa: E402

BUDGETS = (50_000, 100_000, 200_000, 400_000)
METHOD = "iso27005_nist80030"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()[:12]   # same on Windows and Linux


def render(date: str, safeguards_hash: str, risks_hash: str, path: Path | None = None) -> str:
    path, scenarios = path or default_safeguards_path(), load_scenarios()
    reports = {b: build_report(path, scenarios, b, METHOD, with_sweep=(b == BUDGETS[-1])) for b in BUDGETS}
    sweep = reports[BUDGETS[-1]]["sweep"]
    lines = [
        "# Optimizer: what to buy for a given budget (synthetic safeguards)", "",
        "- Script: `scripts/optimizer_evidence.py` (same numbers as `python -m grc.optimizer`)",
        f"- Inputs: `data/horusmart/safeguards.yaml` (sha256 {safeguards_hash}), `data/horusmart/risks.yaml` (sha256 {risks_hash})",
        f"- Date: {date}; method: `{METHOD}`; risk before = the estimate in `risks.yaml`",
        "- Data: **synthetic**. Every cost and every after-likelihood is a team assumption for the fictional HorusMart "
        "(see the header of the safeguards file). The results show how the optimizer behaves, not what a real company "
        "would pay.",
        "- Rule: at most one safeguard per risk; the answer is exact (dynamic programming, D-033) and ties are broken by "
        "most reduction, then lower cost, then lower IDs.", "", "## Chosen set for four budgets", "",
        "| budget EGP | chosen | cost EGP | reduction (points) | points per 100,000 EGP | left EGP |",
        "|---|---|---|---|---|---|"]
    for b, r in reports.items():
        ids = ", ".join(c["safeguard_id"] for c in r["chosen"]) or "none"
        lines.append(f"| {b:,} | {ids} | {r['total_cost_egp']:,} | {r['total_reduction']:g} | {r['points_per_100k']:g} "
                     f"| {r['budget_left_egp']:,} |")
    best = reports[200_000]
    lines += ["", "## Why, for a 200,000 EGP budget", "", "| safeguard | risk | cost EGP | score before → after | reduction |",
              "|---|---|---|---|---|"]
    lines += [f"| {c['safeguard_id']} {c['name']} | {c['risk_id']} | {c['cost_egp']:,} | {c['score_before']:g} → "
              f"{c['score_after']:g} | {c['reduction']:g} |" for c in best["chosen"]]
    lines += ["", "Reasons given by the optimizer for every safeguard:", ""]
    lines += [f"- {e['safeguard_id']}: {e['text']}" for e in best["reasons"]]
    lines += ["", "## Budget sweep: the chosen set changes as the budget grows", "",
              "| budget EGP | chosen | total reduction | cost EGP |", "|---|---|---|---|"]
    lines += [f"| {r['budget_egp']:,} | {', '.join(r['chosen']) or 'none'} | {r['total_reduction']:g} "
              f"| {r['total_cost_egp']:,} |" for r in sweep]
    lines += ["", f"The chosen set changes at {len(reports[BUDGETS[-1]]['change_budgets'])} of the {len(sweep)} budgets in the sweep.", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--date", default=datetime.now(UTC).strftime("%Y-%m-%d"))
    args = parser.parse_args(argv)
    text = render(args.date, digest(default_safeguards_path()), digest(default_scenarios_path()))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
