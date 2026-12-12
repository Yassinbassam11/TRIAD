"""Format of the test questions for retrieval (task G-06 acceptance: the right clause for 10 questions).

The questions are written by a person (Ganna), not generated, so the test is fair. The file is
services/grc/tests/kb_questions.yaml; its comment block shows the fields.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Question:
    question: str
    language: str  # "en" or "ar"
    expected: tuple[str, ...]  # clause_ids; the answer is right if any of them is in the top k


def load_questions(path: Path) -> list[Question]:
    rows = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    if not isinstance(rows, list):
        raise ValueError(f"{path}: expected a list of questions")
    out: list[Question] = []
    for n, row in enumerate(rows, start=1):
        if not isinstance(row, dict) or set(row) != {"question", "language", "expected"}:
            raise ValueError(f"question {n}: needs exactly the fields question, language, expected")
        if not isinstance(row["question"], str) or not row["question"].strip():
            raise ValueError(f"question {n}: question is empty")
        if row["language"] not in ("en", "ar"):
            raise ValueError(f"question {n}: language must be 'en' or 'ar'")
        expected = row["expected"]
        if isinstance(expected, str):
            expected = [expected]
        if not expected or not all(isinstance(x, str) and x for x in expected):
            raise ValueError(f"question {n}: expected must list at least one clause_id")
        out.append(Question(row["question"].strip(), row["language"], tuple(expected)))
    return out


def missing_ids(questions: list[Question], clause_ids: set[str]) -> list[str]:
    """Expected clause_ids that do not exist in the knowledge base (a typo in the questions file)."""
    return sorted({cid for q in questions for cid in q.expected if cid not in clause_ids})
