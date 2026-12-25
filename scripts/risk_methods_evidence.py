#!/usr/bin/env python3
"""The same HorusMart risks scored by every risk method, for the report (A-05, A-11, 419-P2).

    python scripts/risk_methods_evidence.py --out docs/evidence/grc/<date>_risk-methods_comparison.md [--date YYYY-MM-DD]

No model and no network: it calls the same plug-ins as GET /internal/v1/risks?method=..., with the estimated
likelihood of risks.yaml (no live updates). The output is deterministic and names the SHA-256 of its input, so a test
can tell when the committed file is stale.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "libs"), str(ROOT / "services" / "grc")]
from grc.risk.methods import METHODS  # noqa: E402
from grc.risk.scenarios import default_scenarios_path, load_scenarios  # noqa: E402

TITLES = {"iso27005_nist80030": "ISO 27005 / NIST 800-30", "octave_allegro": "OCTAVE Allegro", "ebios_rm": "EBIOS RM",
          "cramm_adapted": "CRAMM (adapted)", "mehari_adapted": "MEHARI (adapted)"}


def ranks(scores: dict[str, float]) -> dict[str, int]:
    """1 = highest score. Equal scores share a rank, and the next one is skipped: 1, 2, 2, 4."""
    return {rid: 1 + sum(other > value for other in scores.values()) for rid, value in scores.items()}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()[:12]   # same on Windows and Linux


def render(date: str, risks_hash: str, data: dict | None = None) -> str:
    data = data or load_scenarios()
    scored = {name: {s["risk_id"]: METHODS[name].score(s, data["impact_areas"]) for s in data["scenarios"]}
              for name in TITLES}
    ranked = {name: ranks({rid: r.score for rid, r in by_risk.items()}) for name, by_risk in scored.items()}
    ids = [s["risk_id"] for s in data["scenarios"]]
    head = "| risk | " + " | ".join(TITLES.values()) + " |"
    rule = "|---" * (len(TITLES) + 1) + "|"
    lines = [
        "# Risk methods compared on the same HorusMart risks", "",
        "- Script: `scripts/risk_methods_evidence.py` (same plug-ins as `GET /internal/v1/risks?method=...`)",
        f"- Input: `data/horusmart/risks.yaml` (sha256 {risks_hash}), {len(ids)} scenarios",
        f"- Date: {date}; likelihood = the estimate in `risks.yaml`, without live updates",
        "- Data: **synthetic**. The ratings are GRC estimates for the fictional HorusMart.",
        "- Scales differ, so **scores cannot be compared between methods**: compare the level and the rank.",
        "- CRAMM and MEHARI are **GRC adaptations** with our own scales, not the published ones. EBIOS RM uses the "
        "ANSSI level names with our own score rule. See each file in `grc/risk/methods/`.",
        "- OCTAVE Allegro's score uses impact only; likelihood is not part of it.", "",
        "## Score and level", "", head, rule]
    lines += [f"| {rid} | " + " | ".join(f"{scored[n][rid].score:g} {scored[n][rid].level}" for n in TITLES) + " |"
              for rid in ids]
    lines += ["", "## Rank (1 = highest; equal scores share a rank)", "", head, rule]
    lines += [f"| {rid} | " + " | ".join(str(ranked[n][rid]) for n in TITLES) + " |" for rid in ids]
    lines += ["", "## Where the methods agree and differ", ""]
    for name in TITLES:
        top = [rid for rid in ids if ranked[name][rid] == 1]
        lines.append(f"- {TITLES[name]}: highest is {', '.join(top)}; "
                     f"{len({r.score for r in scored[name].values()})} different scores for {len(ids)} risks.")
    spread = {rid: max(ranked[n][rid] for n in TITLES) - min(ranked[n][rid] for n in TITLES) for rid in ids}
    widest = max(spread.values())
    lines += ["", f"Largest difference in rank: {widest} places, for "
              + ", ".join(rid for rid in ids if spread[rid] == widest) + ".", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--date", default=datetime.now(UTC).strftime("%Y-%m-%d"))
    args = parser.parse_args(argv)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render(args.date, digest(default_scenarios_path())), encoding="utf-8", newline="\n")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
