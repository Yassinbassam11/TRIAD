"""Helpers for the knowledge-base tests: a fake embedder (no Ollama) and a small clause builder."""

from __future__ import annotations

import re
import zlib
from pathlib import Path

import yaml
from grc.kb.embedder import Embedding
from grc.kb.models import Clause

DIM = 64


def fake_embedder(seen: list[list[str]] | None = None, tokens: int | None = None):
    """Bag-of-words vectors: texts that share words get similar vectors. Records every call in `seen`."""

    def embed(texts: list[str]) -> Embedding:
        if seen is not None:
            seen.append(list(texts))
        vectors = []
        for text in texts:
            vec = [0.0] * DIM
            for word in re.findall(r"\w+", text.lower()):
                vec[zlib.crc32(word.encode("utf-8")) % DIM] += 1.0
            vectors.append(vec)
        return Embedding(vectors, tokens)

    return embed


def make_clause(
    clause_id: str,
    text: str,
    *,
    standard: str = "GDPR",
    title: str = "A title",
    text_ar: str | None = None,
    text_type: str = "official",
    ref: str = "Art. 1",
) -> Clause:
    return Clause(
        clause_id=clause_id,
        standard=standard,  # type: ignore[arg-type]
        ref=ref,
        title=title,
        text=text,
        text_ar=text_ar,
        text_type="unofficial_translation" if text_ar else text_type,  # type: ignore[arg-type]
        source_url="https://example.org/source",
        licence_note="Test record, not a real standard.",
    )


def write_standards(directory: Path, clauses: list[Clause]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    rows = [c.model_dump(exclude_none=True) for c in clauses]
    (directory / "test.yaml").write_text(yaml.safe_dump(rows, allow_unicode=True, sort_keys=False), encoding="utf-8")


def sample_clauses() -> list[Clause]:
    return [
        make_clause(
            "GDPR-Art32",
            "Security of processing requires encryption and pseudonymisation of personal data.",
            title="Security of processing",
            ref="Art. 32",
        ),
        make_clause(
            "NIST-AC-6",
            "Employ the principle of least privilege, allowing only authorized accesses for users.",
            standard="NIST_SP_800_53_R5",
            title="Least Privilege",
            ref="AC-6",
        ),
        make_clause(
            "EG-PDPL-Art7",
            "The data controller must delete personal data when the purpose has ended.",
            standard="EG_PDPL_151_2020",
            title="Erasure",
            ref="Art. 7",
            text_ar="يجب على المتحكم محو البيانات الشخصية عند انتهاء الغرض منها",
        ),
    ]
