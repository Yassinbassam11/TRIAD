"""Format of the test questions for retrieval (task G-06 acceptance: the right clause for 10 questions).

The questions are written by a person (Ganna), not generated, so the test is fair. The file is
services/grc/tests/kb_questions.yaml; its comment block shows the fields.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from grc.kb.store import STANDARDS

FIELDS = {"id", "language", "type", "question", "expected_standard", "expected_ref", "expected_clause_id"}


@dataclass(frozen=True)
class Question:
    id: str
    language: str  # "en" or "ar"
    type: str  # "idea" or "detail"
    question: str
    expected_standard: str
    expected_ref: str
    expected_clause_id: tuple[str, ...]  # first = primary answer, the rest = accepted extras

    @property
    def primary(self) -> str:
        return self.expected_clause_id[0]


def load_questions(path: Path) -> list[Question]:
    rows = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    if not isinstance(rows, list):
        raise ValueError(f"{path}: expected a list of questions")
    out: list[Question] = []
    seen: set[str] = set()
    for n, row in enumerate(rows, start=1):
        if not isinstance(row, dict) or set(row) != FIELDS:
            raise ValueError(f"question {n}: needs exactly the fields {sorted(FIELDS)}")
        ids = row["expected_clause_id"]
        ids = [ids] if isinstance(ids, str) else ids
        texts = [row[f] for f in FIELDS - {"expected_clause_id"}]
        if not all(isinstance(x, str) and x.strip() for x in texts):
            raise ValueError(f"question {n}: a field is empty")
        if row["language"] not in ("en", "ar"):
            raise ValueError(f"question {n}: language must be 'en' or 'ar'")
        if row["type"] not in ("idea", "detail"):
            raise ValueError(f"question {n}: type must be 'idea' or 'detail'")
        if row["expected_standard"] not in STANDARDS:
            raise ValueError(f"question {n}: unknown standard {row['expected_standard']!r}")
        if not ids or not all(isinstance(x, str) and x for x in ids):
            raise ValueError(f"question {n}: expected_clause_id must list at least one clause_id")
        if row["id"] in seen:
            raise ValueError(f"question {n}: id {row['id']!r} is used twice")
        seen.add(row["id"])
        out.append(Question(**{**row, "expected_clause_id": tuple(ids)}))
    return out


def missing_ids(questions: list[Question], clause_ids: set[str]) -> list[str]:
    """Expected clause_ids that do not exist in the knowledge base (a typo in the questions file)."""
    return sorted({cid for q in questions for cid in q.expected_clause_id if cid not in clause_ids})
