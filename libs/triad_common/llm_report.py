"""Cost and latency summary of the LLM usage log (task G-14, SRS E05-01).

    python -m triad_common.llm_report --log blue.jsonl grc.jsonl --count RUN-1:document=1

Prints Markdown. Our models are local, so the real cost is 0. The "estimated equivalent API cost" is what the same
token counts would cost on the hosted model in llm_prices.json; it is an estimate (another tokenizer, and a hosted
model may add billed thinking tokens). Only counts and ID labels are printed, never prompt or answer text.
--log takes several files and combines them; a file given twice (same content) is counted once.
--count gives the number of results of a run (findings, alerts, documents); it is never guessed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from pathlib import Path

PRICES = Path(__file__).with_name("llm_prices.json")
_LABEL = re.compile(r"[A-Za-z0-9._:-]{1,64}")  # anything else in a log line is not printed


def load_records(path: Path) -> tuple[list[dict], int]:
    """(records, number of unreadable lines). A missing file is an empty log."""
    records, bad = [], 0
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                row = None
            if isinstance(row, dict) and "outcome" in row and "latency_s" in row:
                records.append(row)
            else:
                bad += 1
    return records, bad


def load_logs(paths: list[Path]) -> tuple[list[dict], int]:
    """Records of all files together. Files with the same content (same file twice, or a copy) count once."""
    unique = {hashlib.sha256(path.read_bytes()).digest(): path for path in paths}
    loaded = [load_records(path) for path in unique.values()]
    return [row for records, _ in loaded for row in records], sum(bad for _, bad in loaded)


def cost(records: list[dict], price: dict) -> float | None:
    """Estimated hosted cost of these records, or None when a price is missing or they are embeddings."""
    ref = price.get("hosted_reference") or {}
    if ref.get("input") is None or ref.get("output") is None or any(r.get("kind") == "embed" for r in records):
        return None
    prompt, output = tokens(records, "prompt_tokens"), tokens(records, "output_tokens")
    return (prompt * ref["input"] + output * ref["output"]) / price["per_tokens"]


def tokens(records: list[dict], field: str) -> int:
    return sum(r.get(field) or 0 for r in records)


def percentile(values: list[float], percent: int) -> float:
    """Nearest-rank percentile; 0 for no values."""
    ordered = sorted(values)
    return ordered[max(math.ceil(percent * len(ordered) / 100), 1) - 1] if ordered else 0.0


def _label(value: object) -> str:
    return "-" if value is None else value if isinstance(value, str) and _LABEL.fullmatch(value) else "?"


def _money(value: float | None) -> str:
    return "n/a" if value is None else f"${value:.6f}"


def _row(records: list[dict], price: dict) -> list[str]:
    sent = [r for r in records if r["outcome"] != "budget_exceeded"]  # a budget stop never reached a model
    latency = [r["latency_s"] for r in sent]
    return [
        ", ".join(sorted({_label(r.get("model")) for r in sent})) or "-",
        str(len(sent)),
        str(tokens(sent, "prompt_tokens")),
        str(tokens(sent, "output_tokens")),
        f"{percentile(latency, 50):.2f} / {percentile(latency, 95):.2f} / {sum(latency):.2f}",
        str(sum(bool(r.get("estimated")) for r in sent)),
        str(sum(r.get("prompt_tokens") is None for r in sent)),
        str(len(records) - len(sent)),
        _money(cost(sent, price)),
    ]


def summary(records: list[dict], price: dict, counts: dict[str, tuple[str, int]] | None = None) -> str:
    """Markdown report: one row per run_id, module and role, then unit economics for the runs in `counts`."""
    ref = price.get("hosted_reference") or {}
    lines = [
        f"Real cost: 0 (local models). Estimated equivalent API cost: {ref.get('display_name', 'no model set')}, "
        f"read {ref.get('read_on', 'n/a')} from {ref.get('source_url', 'n/a')}.",
        "",
    ]
    if not records:
        return "\n".join([*lines, "No LLM calls in the log."])
    groups: dict[tuple[str, str, str], list[dict]] = {}
    for r in records:
        groups.setdefault((_label(r.get("run_id")), _label(r.get("module")), _label(r.get("role"))), []).append(r)
    head = ["run_id", "module", "role", "model", "calls", "prompt tokens", "output tokens",
            "latency s (p50 / p95 / total)", "estimated", "no token count", "budget stops",
            "estimated equivalent API cost"]
    lines += ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    lines += ["| " + " | ".join([*key, *_row(groups[key], price)]) + " |" for key in sorted(groups)]
    lines.append("| " + " | ".join(["**all**", "", "", *_row(records, price)]) + " |")
    if counts:
        lines += ["", "| run_id | unit | count | tokens per unit | model seconds per unit | cost per unit |",
                  "|---|---|---|---|---|---|"]
        for run_id, (unit, n) in sorted(counts.items()):
            run = [r for r in records if r.get("run_id") == run_id and r["outcome"] != "budget_exceeded"]
            if not run:
                lines.append(f"| {_label(run_id)} | {_label(unit)} | {n} | n/a | n/a | n/a |")
                continue
            total = tokens(run, "prompt_tokens") + tokens(run, "output_tokens")
            money = cost(run, price)
            seconds = sum(r["latency_s"] for r in run) / n
            each = None if money is None else money / n
            cells = [_label(run_id), _label(unit), str(n), f"{total / n:.0f}", f"{seconds:.2f}", _money(each)]
            lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def parse_count(text: str) -> tuple[str, tuple[str, int]]:
    match = re.fullmatch(r"(.+):([A-Za-z]+)=([1-9]\d*)", text)
    if not match:
        raise argparse.ArgumentTypeError("use RUN_ID:unit=N with N of 1 or more, e.g. RUN-1:finding=3")
    return match[1], (match[2], int(match[3]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m triad_common.llm_report", description=__doc__.splitlines()[0])
    parser.add_argument("--log", nargs="+", action="extend", metavar="FILE", help="default: LLM_USAGE_LOG")
    parser.add_argument("--prices", type=Path, default=PRICES)
    parser.add_argument("--count", type=parse_count, action="append", default=[], metavar="RUN_ID:unit=N")
    args = parser.parse_args(argv)
    default = os.getenv("LLM_USAGE_LOG", "")
    paths = [Path(name) for name in args.log or ([default] if default else [])]
    if not paths:
        print("error: pass --log or set LLM_USAGE_LOG", file=sys.stderr)
        return 2
    if missing := [str(path) for path in paths if not path.is_file()]:
        print(f"error: log file not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    records, bad = load_logs(paths)
    print(summary(records, json.loads(args.prices.read_text(encoding="utf-8")), dict(args.count)))
    if bad:
        print(f"\n{bad} unreadable line(s) skipped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
