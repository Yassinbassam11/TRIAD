"""Compare the knowledge-base indexes on the questions in kb_questions.yaml (G-06). Not a pytest test.

Run from the repo root, with Ollama running and the three indexes built:
    $env:PYTHONPATH="services/grc;libs"; python services/grc/tests/kb_compare.py

Writes docs/evidence/grc/kb_retrieval_comparison.md. It only measures: nothing is tuned from the results.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from grc.kb.questions import Question, load_questions
from grc.kb.retrieve import retrieve
from grc.kb.store import data_dir, index_paths, load_clauses

ROOT = Path(__file__).resolve().parents[3]
QUESTIONS = Path(__file__).resolve().parent / "kb_questions.yaml"
REPORT = ROOT / "docs" / "evidence" / "grc" / "kb_retrieval_comparison.md"
INDEXES = [  # (label, model, prefix_mode)
    ("nomic none", "nomic-embed-text", "none"),
    ("nomic prefix", "nomic-embed-text", "nomic"),
    ("qwen3", "qwen3-embedding:0.6b", "none"),
]


def first_rank(ranking: list[str], accepted: tuple[str, ...]) -> int:
    return min(ranking.index(cid) + 1 for cid in accepted)


def scores(ranks: list[int]) -> list[str]:
    n = len(ranks)
    hits = [sum(r <= k for r in ranks) for k in (1, 5, 10)]  # recall@10 is for information only
    return [f"{h / n:.2f} ({h}/{n})" for h in hits] + [f"{sum(1 / r for r in ranks) / n:.3f}"]


def main() -> None:
    questions = load_questions(QUESTIONS)
    n_clauses = len(load_clauses(data_dir() / "standards"))
    results: dict[str, dict[str, list]] = {}
    hashes = set()
    for label, model, prefix in INDEXES:
        meta = json.loads(index_paths(data_dir() / "index", model, prefix)[1].read_text(encoding="utf-8"))
        hashes.add(meta["clause_hash"])
        results[label] = {q.id: retrieve(q.question, k=n_clauses, model=model, prefix_mode=prefix) for q in questions}

    def rank(label: str, q: Question, mode: str) -> int:
        accepted = (q.primary,) if mode == "strict" else q.expected_clause_id
        return first_rank([h.clause_id for h in results[label][q.id]], accepted)

    groups = [("all", questions)]
    groups += [(f"language {v}", [q for q in questions if q.language == v]) for v in ("en", "ar")]
    groups += [(f"type {v}", [q for q in questions if q.type == v]) for v in ("idea", "detail")]

    out = [
        "# Knowledge-base retrieval comparison (G-06)",
        "",
        f"- Run: {datetime.now(UTC).isoformat(timespec='seconds')}, script `services/grc/tests/kb_compare.py`.",
        f"- {len(questions)} questions from `services/grc/tests/kb_questions.yaml`; search over all {n_clauses} "
        f"clauses, no standard filter. Clause hash `{', '.join(sorted(hashes))}`.",
        "- **strict**: only the primary clause counts. **lenient**: primary or an accepted extra.",
        "- recall@k: share of questions with a counted clause in the top k. MRR: mean of 1 / rank of the first "
        "counted clause, over the full ranking (no cut-off).",
        "- The set is small: one question moves an overall score by 0.07, and an Arabic score by 0.25.",
        "",
    ]
    for name, subset in groups:
        out += [f"## {name} ({len(subset)} questions)", ""]
        out += ["| Index | Version | recall@1 | recall@5 | recall@10 | MRR |", "|---|---|---|---|---|---|"]
        for label, _, _ in INDEXES:
            for mode in ("strict", "lenient"):
                cells = scores([rank(label, q, mode) for q in subset])
                out.append(f"| {label} | {mode} | " + " | ".join(cells) + " |")
        out.append("")

    out += ["## Rank of the first counted clause (strict / lenient)", ""]
    out += ["| Question | " + " | ".join(label for label, _, _ in INDEXES) + " |", "|---|---|---|---|"]
    for q in questions:
        cells = [f"{rank(label, q, 'strict')} / {rank(label, q, 'lenient')}" for label, _, _ in INDEXES]
        out.append(f"| {q.id} | " + " | ".join(cells) + " |")

    out += ["", "## Not in the top 5 (strict or lenient), with what was returned", ""]
    for label, _, _ in INDEXES:
        out += [f"### {label}", ""]
        missed = [q for q in questions if rank(label, q, "strict") > 5 or rank(label, q, "lenient") > 5]
        if not missed:
            out.append("None.")
        for q in missed:
            top = ", ".join(f"{h.clause_id} {h.score:.3f}" for h in results[label][q.id][:5])
            which = "strict and lenient" if rank(label, q, "lenient") > 5 else "strict only"
            out.append(
                f"- **{q.id}** ({which}); primary `{q.primary}` at rank {rank(label, q, 'strict')}. Top 5: {top}"
            )
        out.append("")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")
    print("\n".join(out))


if __name__ == "__main__":
    main()
