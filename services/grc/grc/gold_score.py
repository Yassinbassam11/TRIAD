"""Score the mapping engine on the gold set (G-08 part 2, SRS M09-02).

    python -m grc.gold_score --out docs/evidence/grc/gold_score.md

The unchanged engine (grc/mapping/propose.py) gets one obligation per gold requirement (the knowledge-base clause
text) and the whole control catalog, and calls the GRC model from the environment (LLM_* variables, local Ollama by
default). The labels are read only after the model has answered: they never reach it. The result is compared pair by
pair and written as a markdown table. A failed model call is an error, listed apart and not scored.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from grc import gold
from grc.mapping.controls import Control, load_controls
from grc.mapping.links import MappingSet
from grc.mapping.propose import LLMLike, propose_links
from triad_common.llm import LLMConfigError, LLMError, LLMPolicyError

# the engine's relation names -> the gold set's type names
GOLD_TYPE = {"equivalent": "equivalent", "overlapping": "overlapping", "partially_overlapping": "partial"}
SPECIFIC = "framework-specific"
NO_MAPPING = "no mapping"


@dataclass(frozen=True)
class ClauseObligation:
    """What the engine needs from an obligation (grc.mapping.links.ObligationLike), made from one KB clause."""
    obligation_id: str
    regulation: str
    clause_id: str
    quote: str


class Recorder:
    """Passes calls to the real client. The engine only logs a failed call, so keep the error and the model name."""

    def __init__(self, llm: LLMLike) -> None:
        self.llm = llm
        self.error: LLMError | None = None
        self.models: set[str] = set()

    def complete_json(self, **kwargs: Any) -> Any:
        try:
            answer = self.llm.complete_json(**kwargs)
        except LLMError as error:
            self.error = error
            raise
        if model := getattr(answer, "model", ""):
            self.models.add(model)
        return answer


@dataclass
class Run:
    results: dict[str, MappingSet] = field(default_factory=dict)  # requirement_ref -> what the engine decided
    errors: dict[str, str] = field(default_factory=dict)          # requirement_ref -> why the call failed
    models: set[str] = field(default_factory=set)


def run_engine(pairs: list[dict], clauses: dict[str, dict], controls: list[Control], llm: LLMLike) -> Run:
    """One engine call per requirement. Only requirement_ref is read from a pair: no label can reach the model."""
    run = Run()
    recorder = Recorder(llm)
    for ref in dict.fromkeys(pair["requirement_ref"] for pair in pairs):
        clause = clauses[ref]
        obligation = ClauseObligation(ref, clause["standard"], clause["ref"], clause["text"])
        recorder.error = None
        result = propose_links([obligation], controls, recorder)
        if isinstance(recorder.error, LLMConfigError | LLMPolicyError):
            raise recorder.error  # wrong setup: every call would fail the same way
        if recorder.error is not None:
            run.errors[ref] = f"{type(recorder.error).__name__}: {recorder.error}"
        else:
            run.results[ref] = result
    run.models = recorder.models
    return run


def expected_of(pair: dict) -> str:
    return NO_MAPPING if pair.get("expected_no_mapping") else pair["expected_type"]


def score_pair(pair: dict, run: Run) -> dict:
    """One line of the pairs table. "-" means the question does not apply to this pair."""
    ref, control_id, expected = pair["requirement_ref"], pair["control_id"], expected_of(pair)
    row = {"pair": pair["id"], "requirement": ref, "control": control_id, "expected": expected,
           "link": "error", "engine": "-", "type_ok": "-", "result": "not scored",
           "conflict": "not measured" if pair.get("conflict_with") else "-", "others": "-", "note": ""}
    if ref in run.errors:
        row["note"] = "model call failed (see Errors)"
        return row
    mapping = run.results[ref]
    link = next((k for k in mapping.links if k.control_id == control_id), None)
    specific = bool(mapping.specific)
    row["link"] = "yes" if link else "no"
    row["engine"] = GOLD_TYPE[link.relation] if link else SPECIFIC if specific else "-"
    row["others"] = ", ".join(k.control_id for k in mapping.links if k.control_id != control_id) or "-"
    refused = [r.reason for r in mapping.rejected if getattr(r.proposal, "control_id", control_id) == control_id]
    row["note"] = "; ".join(f"refused: {reason}" for reason in refused)

    if expected == NO_MAPPING:
        correct = link is None
    elif expected == SPECIFIC:
        correct = specific
        row["type_ok"] = "yes" if specific else "no"
    else:
        if link:
            row["type_ok"] = "yes" if row["engine"] == expected else "no"
        correct = row["type_ok"] == "yes"
    row["result"] = "correct" if correct else "wrong"
    return row


def summary(rows: list[dict]) -> list[tuple[str, str]]:
    scored = [r for r in rows if r["result"] != "not scored"]
    wanted = [r for r in scored if r["expected"] in GOLD_TYPE.values()]
    found = [r for r in wanted if r["link"] == "yes"]
    none = [r for r in scored if r["expected"] == NO_MAPPING]
    specific = [r for r in scored if r["expected"] == SPECIFIC]

    def part(items: list[dict], total: list[dict]) -> str:
        return f"{len(items)} of {len(total)}"

    return [
        ("Pairs scored", part(scored, rows)),
        ("Pairs not scored (model call failed)", str(len(rows) - len(scored))),
        ("Link found, where a link is expected", part(found, wanted)),
        ("Type correct, of the links found", part([r for r in found if r["type_ok"] == "yes"], found)),
        ("Link and type correct, where a link is expected", part([r for r in wanted if r["result"] == "correct"],
                                                                wanted)),
        ("No link, where no mapping is expected", part([r for r in none if r["result"] == "correct"], none)),
        ("Framework-specific correct", part([r for r in specific if r["result"] == "correct"], specific)),
        ("Conflict detection", "not measured (the mapping engine has no conflict relation)"),
    ]


def cell(text: object) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def table(headers: list[str], rows: list[list[object]]) -> list[str]:
    return ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers),
            *("| " + " | ".join(cell(value) for value in row) + " |" for row in rows)]


def report(pairs: list[dict], run: Run, details: dict[str, str]) -> str:
    rows = [score_pair(pair, run) for pair in pairs]
    refused = [[ref, getattr(r.proposal, "control_id", SPECIFIC), r.reason]
               for ref, mapping in run.results.items() for r in mapping.rejected]
    columns = ["pair", "requirement", "control", "expected", "link", "engine", "type_ok", "result", "conflict",
               "others", "note"]
    headers = ["pair", "requirement", "control", "expected", "link found", "engine says", "type correct", "result",
               "conflict", "other links (not scored)", "note"]
    text = [
        "# Mapping engine on the gold set (G-08, M09-02)", "",
        "Synthetic gold set. Labels: first draft by Claude, reviewed. "
        "The model never saw them.", "",
        *table(["setting", "value"], [["model", ", ".join(sorted(run.models)) or "no answer"], *details.items()]), "",
        "## Summary", "", *table(["measure", "result"], summary(rows)), "",
        "## Pairs", "", *table(headers, [[row[name] for name in columns] for row in rows]), "",
        "## Refused proposals", "",
        *(table(["requirement", "control", "reason"], refused) if refused else ["None."]), "",
        "## Errors", "",
        *(table(["requirement", "error"], [list(item) for item in run.errors.items()]) if run.errors else ["None."]),
        "", "## Limits", "",
        "- 20 pairs is a small sample.",
        "- The obligation is the whole knowledge-base clause (for ISO and PCI our own one-line summary). The product "
        "sends one extracted sentence, so its results can differ.",
        "- Links to controls outside the gold pair have no label, so they are not scored.",
    ]
    return "\n".join(text) + "\n"


def file_sha256(path: Path) -> str:
    """Hash with LF line endings, so a Windows (CRLF) and a Linux checkout give the same value."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def default_llm() -> tuple[LLMLike, dict[str, str]]:
    """The real client, as GRC builds it, and the settings that change its answers."""
    from triad_common.llm import LLMClient

    client = LLMClient.from_env()
    s = client.settings
    return client, {"provider": s.provider, "max_tokens": str(s.max_tokens), "timeout_s": f"{s.timeout_s:g}",
                    "max_attempts": str(s.max_attempts), "reasoning_effort": s.reasoning_effort or "not set"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m grc.gold_score", description=__doc__.split("\n")[0])
    parser.add_argument("--out", type=Path, required=True, help="markdown report to write")
    parser.add_argument("--file", type=Path, default=gold.GOLD_PATH, help="gold set file (default: data/grc/...)")
    args = parser.parse_args(argv)

    pairs = gold.load_pairs(args.file)
    clauses = gold.load_clauses()
    problems, _ = gold.check_pairs(pairs, clauses, gold.load_controls(), complete=True)
    if problems:
        for problem in problems:
            print(f"PROBLEM: {problem}", file=sys.stderr)
        return 2
    llm, details = default_llm()
    run = run_engine(pairs, clauses, load_controls(), llm)
    details["gold file sha256 (LF line endings)"] = file_sha256(args.file)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report(pairs, run, details), encoding="utf-8")
    print(f"wrote {args.out}: {len(run.results)} requirement(s) answered, {len(run.errors)} failed")
    return 0 if run.results else 1


if __name__ == "__main__":
    raise SystemExit(main())
