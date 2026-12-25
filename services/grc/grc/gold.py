"""Gold set for the mapping quality check (G-08, SRS M09-02): read a pair, and check the labelling file.

    python -m grc.gold show GM-01          print both sides of a pair, so a person can read them and decide
    python -m grc.gold check               check the file; say how many pairs are still unlabelled
    python -m grc.gold check --complete    also fail unless all pairs are labelled with rationale and labelled_by

No model is used. This module never writes a label: the labels are
drafted by Claude and individually reviewed and confirmed by Ganna
(see data/grc/gold_mappings.yaml).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
GOLD_PATH = ROOT / "data" / "grc" / "gold_mappings.yaml"
STANDARDS_DIR = ROOT / "data" / "standards"
CONTROLS_PATH = ROOT / "data" / "horusmart" / "controls.yaml"

PAIR_COUNT = 20
TYPES = ("equivalent", "overlapping", "partial", "framework-specific")
FIELDS = (
    "id", "requirement_ref", "control_id", "expected_type", "expected_no_mapping",
    "conflict_with", "rationale", "labelled_by", "notes",
)  # fmt: skip


def _load_yaml(path: Path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_clauses(standards_dir: Path = STANDARDS_DIR) -> dict[str, dict]:
    """All knowledge-base clauses by clause_id."""
    clauses: dict[str, dict] = {}
    for path in sorted(standards_dir.glob("*.yaml")):
        for clause in _load_yaml(path) or []:
            clauses[clause["clause_id"]] = clause
    return clauses


def load_controls(path: Path = CONTROLS_PATH) -> dict[str, dict]:
    """All catalog controls by control_id."""
    return {c["control_id"]: c for c in _load_yaml(path)["controls"]}


def load_pairs(path: Path = GOLD_PATH) -> list[dict]:
    data = _load_yaml(path)
    if not isinstance(data, dict) or not isinstance(data.get("pairs"), list):
        raise ValueError(f"{path}: expected a mapping with a 'pairs' list")
    return data["pairs"]


def is_labelled(pair: dict) -> bool:
    """A pair is labelled when it has a relation type, or is marked as having no mapping."""
    return pair.get("expected_type") is not None or pair.get("expected_no_mapping") is True


def check_pairs(pairs: list, clauses: dict, controls: dict, complete: bool = False) -> tuple[list[str], int]:
    """Return (problems, number of unlabelled pairs). No problems means the file is valid."""
    problems: list[str] = []
    if len(pairs) != PAIR_COUNT:
        problems.append(f"expected {PAIR_COUNT} pairs, found {len(pairs)}")
    seen: set[str] = set()
    unlabelled = 0
    conflicts = 0
    for index, pair in enumerate(pairs, 1):
        if not isinstance(pair, dict):
            problems.append(f"pair #{index}: not a mapping")
            unlabelled += 1
            continue
        name = pair.get("id") or f"pair #{index}"
        for field in FIELDS:
            if field not in pair:
                problems.append(f"{name}: missing field '{field}'")
        for field in pair:
            if field not in FIELDS:
                problems.append(f"{name}: unknown field '{field}'")
        if name in seen:
            problems.append(f"{name}: duplicate id")
        seen.add(name)
        if pair.get("id") != f"GM-{index:02d}":
            problems.append(f"{name}: id should be GM-{index:02d}")
        if pair.get("requirement_ref") not in clauses:
            problems.append(f"{name}: requirement_ref {pair.get('requirement_ref')!r} is not in the KB")
        if pair.get("control_id") not in controls:
            problems.append(f"{name}: control_id {pair.get('control_id')!r} is not in controls.yaml")
        kind, none = pair.get("expected_type"), pair.get("expected_no_mapping")
        if kind is not None and kind not in TYPES:
            problems.append(f"{name}: expected_type {kind!r} is not one of {', '.join(TYPES)}")
        if none not in (None, True, False):
            problems.append(f"{name}: expected_no_mapping must be true, false or null")
        if none is True and kind is not None:
            problems.append(f"{name}: expected_no_mapping is true, so expected_type must be null")
        other = pair.get("conflict_with")
        if other is not None:
            conflicts += 1
            if other not in clauses:
                problems.append(f"{name}: conflict_with {other!r} is not in the KB")
            elif other == pair.get("requirement_ref"):
                problems.append(f"{name}: conflict_with must be a different requirement")
        if not is_labelled(pair):
            unlabelled += 1
        if complete:
            if not is_labelled(pair):
                problems.append(f"{name}: not labelled")
            elif none is False and kind is None:
                problems.append(f"{name}: expected_no_mapping is false but expected_type is empty")
            for field in ("rationale", "labelled_by"):
                if not str(pair.get(field) or "").strip():
                    problems.append(f"{name}: {field} is empty")
    if conflicts < 1:
        problems.append("no conflict pair: at least 1 pair needs conflict_with")
    return problems, unlabelled


def format_pair(pair: dict, clauses: dict, controls: dict) -> str:
    """Both sides of a pair as plain text. Labels are not printed."""
    lines = [f"{pair['id']}", ""]
    for title, ref in (("REQUIREMENT", pair["requirement_ref"]), ("CONFLICT CANDIDATE", pair.get("conflict_with"))):
        if ref is None:
            continue
        clause = clauses[ref]
        lines += [
            f"{title}: {clause['clause_id']}  ({clause['standard']}, {clause['ref']})",
            f"  title: {clause['title']}",
            f"  text_type: {clause['text_type']}" + ("  (our own summary, not the standard's words)"
                                                     if clause["text_type"] == "summary" else ""),
            f"  source: {clause['source_url']}",
            f"  text: {clause['text']}",
            "",
        ]
    control = controls[pair["control_id"]]
    lines += [
        f"CONTROL: {control['control_id']}  ({control['name']})",
        f"  description: {control['description']}",
        f"  status: {control['status']}",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m grc.gold", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    show = sub.add_parser("show", help="print both sides of one pair")
    show.add_argument("pair_id", help="for example GM-01")
    check = sub.add_parser("check", help="validate the gold set file")
    check.add_argument("--complete", action="store_true", help="fail unless all pairs are fully labelled")
    for p in (show, check):
        p.add_argument("--file", type=Path, default=GOLD_PATH, help="gold set file (default: data/grc/...)")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # Windows consoles may not be UTF-8

    pairs = load_pairs(args.file)
    clauses, controls = load_clauses(), load_controls()
    if args.command == "show":
        pair = next((p for p in pairs if p.get("id") == args.pair_id), None)
        if pair is None:
            print(f"no pair {args.pair_id}", file=sys.stderr)
            return 2
        print(format_pair(pair, clauses, controls))
        return 0
    problems, unlabelled = check_pairs(pairs, clauses, controls, complete=args.complete)
    for problem in problems:
        print(f"PROBLEM: {problem}")
    print(f"{len(pairs)} pairs, {unlabelled} unlabelled, {len(pairs) - unlabelled} labelled")
    print("FAIL" if problems else "OK")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
