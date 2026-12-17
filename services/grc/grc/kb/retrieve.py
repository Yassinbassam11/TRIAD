"""Find the standard clauses that answer a question (task G-06, used by the mapping engine).

    from grc.kb.retrieve import retrieve
    hits = retrieve("How long may we keep personal data?", k=5, standards=["GDPR", "EG_PDPL_151_2020"])

The embedding index must be built first (python -m grc.kb.build_index, see README.md). If the clause files changed
since then, retrieve() raises StaleIndexError instead of answering from old vectors.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np

from grc.kb.embedder import Embedder, ollama_embedder
from grc.kb.models import Clause
from grc.kb.store import (
    PREFIXES,
    STANDARDS,
    Index,
    KBIndexError,
    data_dir,
    default_model,
    index_paths,
    load_clauses,
    load_index,
    norm_model,
)


@dataclass(frozen=True)
class Hit:
    clause_id: str
    standard: str
    ref: str  # how a human cites it, e.g. "Art. 32(1)"
    title: str
    text: str  # English text; for ISO and PCI this is our own summary (D-015)
    text_type: str  # "official", "summary" or "unofficial_translation": say so when you quote it
    score: float  # cosine similarity of the question and the best row of this clause (-1 to 1)
    source_url: str


# (index_dir, standards_dir, model, prefix_mode, file signature) -> (clauses by id, index)
_CACHE: dict[tuple, tuple[dict[str, Clause], Index]] = {}
_EMBEDDERS: dict[str, Embedder] = {}


def _signature(standards_dir: Path, index_dir: Path, model: str, prefix_mode: str) -> tuple:
    files = sorted(Path(standards_dir).glob("*.yaml")) + list(index_paths(index_dir, model, prefix_mode))
    return tuple((f.name, f.stat().st_mtime_ns, f.stat().st_size) if f.exists() else (f.name, 0, 0) for f in files)


def _load(standards_dir: Path, index_dir: Path, model: str, prefix_mode: str) -> tuple[dict[str, Clause], Index]:
    key = (
        str(index_dir),
        str(standards_dir),
        model,
        prefix_mode,
        _signature(standards_dir, index_dir, model, prefix_mode),
    )
    if key not in _CACHE:
        clauses = load_clauses(standards_dir)
        index = load_index(index_dir, model, prefix_mode, clauses)  # raises if missing or stale
        _CACHE.clear()  # keep only the newest index in memory
        _CACHE[key] = ({c.clause_id: c for c in clauses}, index)
    return _CACHE[key]


def _default_embedder(model: str) -> Embedder:
    if model not in _EMBEDDERS:
        _EMBEDDERS[model] = ollama_embedder(model, data_class="lab")  # questions may contain lab data: local only
    return _EMBEDDERS[model]


def retrieve(
    question: str,
    k: int = 5,
    standards: list[str] | tuple[str, ...] | set[str] | None = None,
    model: str | None = None,
    *,
    prefix_mode: str = "none",
    embedder: Embedder | None = None,
    index_dir: Path | None = None,
    standards_dir: Path | None = None,
) -> list[Hit]:
    """Return up to `k` clauses, best first. `standards` limits the search (values of grc.kb.models.Standard).

    `model` defaults to EMBEDDING_MODEL, else nomic-embed-text (D-006); pass model="qwen3-embedding:0.6b" or set
    EMBEDDING_MODEL to use qwen3 (a proposal, see README.md). Its index must have been built with that model.
    `prefix_mode` must match the index that was built ("none", or "nomic" for the search_document / search_query
    prefixes). A clause is scored by its best row, so an Arabic question can match the Arabic row of a PDPL clause
    and an English one the English row.
    """
    if not question or not question.strip():
        raise ValueError("question is empty")
    if k < 1:
        raise ValueError("k must be at least 1")
    if prefix_mode not in PREFIXES:
        raise ValueError(f"prefix_mode must be one of {sorted(PREFIXES)}, got {prefix_mode!r}")
    wanted = set(standards) if standards else None
    if wanted and not wanted <= STANDARDS:
        raise ValueError(f"unknown standard(s) {sorted(wanted - STANDARDS)}; valid: {sorted(STANDARDS)}")
    model = norm_model(model or default_model())

    standards_path = Path(standards_dir) if standards_dir else data_dir() / "standards"
    index_path = Path(index_dir) if index_dir else data_dir() / "index"
    by_id, index = _load(standards_path, index_path, model, prefix_mode)

    embed = embedder or _default_embedder(model)
    query_prefix = PREFIXES[prefix_mode][1]
    vector = np.asarray(embed([query_prefix + question.strip()]).vectors[0], dtype=np.float32)
    if vector.shape[0] != index.vectors.shape[1]:
        raise KBIndexError(
            f"Question vector has {vector.shape[0]} numbers but the index has {index.vectors.shape[1]}: "
            "the index was built with another embedding model."
        )
    vector /= np.linalg.norm(vector) or 1.0
    scores = index.vectors @ vector  # unit vectors, so this is the cosine

    hits: list[Hit] = []
    seen: set[str] = set()
    for row in np.argsort(-scores):
        clause = by_id[index.clause_ids[row]]
        if clause.clause_id in seen or (wanted and clause.standard not in wanted):
            continue
        seen.add(clause.clause_id)
        hits.append(
            Hit(
                clause_id=clause.clause_id,
                standard=clause.standard,
                ref=clause.ref,
                title=clause.title,
                text=clause.text,
                text_type=clause.text_type,
                score=float(scores[row]),
                source_url=clause.source_url,
            )
        )
        if len(hits) == k:
            break
    return hits
