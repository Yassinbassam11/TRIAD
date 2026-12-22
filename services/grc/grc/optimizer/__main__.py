"""Command line for the budget optimizer (G-07): python -m grc.optimizer --budget 150000 [--sweep] [--json].

Exit codes: 0 done, 2 bad input (bad budget or method, missing or wrong safeguards file, --before live without a
database). Same numbers and reasons as POST /internal/v1/optimizer: both call report.build_report().
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from grc.optimizer.loader import SafeguardError, default_safeguards_path
from grc.optimizer.report import build_report
from grc.optimizer.solver import SolverError
from grc.risk.engine import MethodError
from grc.risk.live import LiveRisk
from grc.risk.scenarios import load_scenarios


def live_residual(scenarios: dict) -> dict[str, int]:
    """Residual likelihood rebuilt from the stored events (needs the database, like the API at start)."""
    url = os.environ.get("GRC_DATABASE_URL")
    if not url:
        raise ValueError("--before live needs GRC_DATABASE_URL: the live values are rebuilt from the stored events. "
                         "Use --before estimate, or ask the API")
    from grc.pg_store import PostgresStore  # imported here so the command works without psycopg
    live = LiveRisk(scenarios)
    live.replay(PostgresStore(url).events())
    return {risk_id: now.residual for risk_id, now in live.state.items()}


def render(report: dict) -> str:
    lines = [f"Optimizer: method {report['method']}, risk before = {report['before']}, "
             f"budget {report['budget_egp']:,} EGP", "", f"Chosen ({len(report['chosen'])}):",
             f"  {'id':7}{'risk':22}{'cost EGP':>10}{'reduction':>11}{'points/100k':>13}"]
    lines += [f"  {c['safeguard_id']:7}{c['risk_id']:22}{c['cost_egp']:>10,}{c['reduction']:>11g}"
              f"{c['points_per_100k']:>13g}" for c in report["chosen"]] or ["  (nothing fits the budget)"]
    lines += ["", f"Total cost {report['total_cost_egp']:,} EGP | budget left {report['budget_left_egp']:,} EGP | "
              f"total reduction {report['total_reduction']:g} points | {report['points_per_100k']:g} points per "
              "100,000 EGP", "", "Reasons:"]
    lines += [f"  {r['safeguard_id']}: {r['text']}" for r in report["reasons"]]
    lines += [f"Warning: {w}" for w in report["warnings"]]
    if "sweep" in report:
        lines += ["", "Sweep (budget EGP -> chosen, total reduction):"]
        lines += [f"  {r['budget_egp']:>9,} -> {', '.join(r['chosen']) or '-':28} {r['total_reduction']:g}"
                  for r in report["sweep"]]
        lines.append("The chosen set changes at: " + (", ".join(f"{b:,}" for b in report["change_budgets"]) or "never"))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m grc.optimizer", description=__doc__.splitlines()[0])
    parser.add_argument("--budget", type=int, required=True, help="budget in whole EGP, 0 or more")
    parser.add_argument("--method", help="risk method (default: GRC_RISK_METHOD, else the standard one)")
    parser.add_argument("--before", choices=("estimate", "live"), default="estimate")
    parser.add_argument("--safeguards", type=Path,
                        help="safeguards file (default: GRC_SAFEGUARDS_PATH, else data/horusmart/safeguards.yaml)")
    parser.add_argument("--sweep", action="store_true", help="also run a list of budgets")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = parser.parse_args(argv)   # a bad option or a non-integer budget exits with 2 here
    try:
        if args.budget < 0:
            raise ValueError("budget must be 0 or more")
        scenarios = load_scenarios()
        live = live_residual(scenarios) if args.before == "live" else None
        report = build_report(args.safeguards or default_safeguards_path(), scenarios, args.budget, args.method,
                              args.before, live, args.sweep)
    except (ValueError, MethodError, SafeguardError, SolverError) as error:   # all are ValueError; named for the reader
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.json else render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
