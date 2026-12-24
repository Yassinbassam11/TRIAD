#!/usr/bin/env python3
"""Worked numbers for both BIA rules, from the synthetic what-if scenario (A-07, 419-V4).

    python scripts/bia_worked_numbers.py --out docs/evidence/grc/2026-12-24_bia-what-if_bia_what_if.md [--date YYYY-MM-DD]

The report and the video need both rules shown failing, but the real register passes them on all assets. The scenario
(data/horusmart/scenarios/bia_what_if.yaml) changes a COPY. The output is deterministic: it names the script and the
SHA-256 of the two input files instead of a git commit, so a test can tell when the committed evidence is stale.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "libs"), str(ROOT / "services" / "grc")]
from grc.assets import default_register_path, load_register  # noqa: E402
from grc.bia.scenarios import default_scenarios_dir, load_scenarios, worked_numbers  # noqa: E402
from grc.bia.validator import check_asset  # noqa: E402

NAME = "bia_what_if"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()[:12]   # same on Windows and Linux


def status(rule: dict) -> str:
    return "ok" if rule["ok"] else f"**FAILS by {rule['over_by']} min**"


def render(register: dict, date: str, register_hash: str, scenario_hash: str) -> str:
    scenario = load_scenarios(register)[NAME]
    rows = worked_numbers(register["assets"], scenario)
    real_bad = [a["asset_id"] for a in register["assets"] if check_asset(a)]
    now_bad = {a["asset_id"]: {v.rule for v in check_asset(a)} for a in scenario.assets if check_asset(a)}
    lines = [
        "# BIA worked numbers: both rules failing (what-if)", "",
        "- Script: `scripts/bia_worked_numbers.py`",
        f"- Inputs: `data/horusmart/assets.yaml` (sha256 {register_hash}), "
        f"`data/horusmart/scenarios/{NAME}.yaml` (sha256 {scenario_hash})",
        f"- Date: {date}", "- Data: **synthetic what-if**, a copy of the register with the changes below. The real register "
        f"is unchanged and fails {len(real_bad)} of {len(register['assets'])} assets. Red and Blue never see this.", "",
        "Rule 1: RTO + WRT <= MTD. Rule 2: backup interval <= RPO. All values in minutes. The rules are checked "
        "separately.", "", "## Changes", "", "| asset | number | was | now | why |", "|---|---|---|---|---|"]
    lines += [f"| {c['asset_id']} | {c['field']} | {c['from']} | {c['to']} | {c['why']} |" for c in scenario.changes]
    lines += ["", "## Worked numbers", "",
              "| asset | rule 1 before | rule 1 after | rule 2 before | rule 2 after |", "|---|---|---|---|---|"]
    for row in rows:
        b, a = row["before"], row["after"]
        lines.append(
            f"| {row['asset_id']} | {b['rule1']['sum']} <= {b['rule1']['limit']}: {status(b['rule1'])} "
            f"| {a['rule1']['sum']} <= {a['rule1']['limit']}: {status(a['rule1'])} "
            f"| {b['rule2']['backup']} <= {b['rule2']['limit']}: {status(b['rule2'])} "
            f"| {a['rule2']['backup']} <= {a['rule2']['limit']}: {status(a['rule2'])} |")
    lines += ["", "## What the CISO could do", ""]
    for row in rows:
        a = row["after"]
        n = a["numbers"]
        if not a["rule1"]["ok"]:
            lines.append(f"- **{row['asset_id']}, rule 1:** RTO {n['rto_minutes']} + WRT {n['wrt_minutes']} = "
                         f"{a['rule1']['sum']} is {a['rule1']['over_by']} min over MTD {n['mtd_minutes']}. Cut RTO + WRT "
                         f"by {a['rule1']['over_by']} min, or have the business accept an MTD of at least {a['rule1']['sum']}.")
        if not a["rule2"]["ok"]:
            lines.append(f"- **{row['asset_id']}, rule 2:** backup every {n['backup_interval_minutes']} min is "
                         f"{a['rule2']['over_by']} min longer than RPO {n['rpo_minutes']}. Back up at least every "
                         f"{n['rpo_minutes']} min, or have the business accept an RPO of at least "
                         f"{n['backup_interval_minutes']}.")
    only1 = sorted(k for k, v in now_bad.items() if v == {"RTO_WRT_WITHIN_MTD"})
    only2 = sorted(k for k, v in now_bad.items() if v == {"BACKUP_WITHIN_RPO"})
    both = sorted(k for k, v in now_bad.items() if len(v) == 2)
    lines += ["", "## Summary", "",
              f"- {len(now_bad)} of {len(scenario.assets)} assets fail in the what-if; "
              f"{len(scenario.assets) - len(now_bad)} still pass.",
              f"- Rule 1 only: {', '.join(only1) or 'none'}. Rule 2 only: {', '.join(only2) or 'none'}. "
              f"Both: {', '.join(both) or 'none'}.", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--date", default=datetime.now(UTC).strftime("%Y-%m-%d"))
    args = parser.parse_args(argv)
    register = load_register()
    text = render(register, args.date, digest(default_register_path()),
                  digest(default_scenarios_dir() / f"{NAME}.yaml"))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
