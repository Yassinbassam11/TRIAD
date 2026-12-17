"""Embedding index of the standards knowledge base (task G-06).

One index = one embedding model + one prefix setting. It is two files in data/index/ (git-ignored, rebuildable):
  <name>.npz   float32 vectors (unit length), one row per piece of a clause, plus clause_id / kind / chunk per row
  <name>.json  model, vector size, the rules used to build it, a hash of the clauses, build time

Rows (never use Clause.embedding_text(): it joins English and Arabic and gets cut by the server):
  - every clause has an English row: "<ref> <title>\\n<text>"
  - a clause with Arabic text also has its own Arabic row: "<ref> <title>\\n<text_ar>"
  - a row estimated above MAX_ROW_TOKENS is split (line breaks first, then sentence ends); the last sentence of a
    chunk is repeated at the start of the next one; every chunk keeps the "<ref> <title>" header.
Retrieval scores a clause by its best row.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, get_args

import numpy as np
import yaml

from grc.kb.embedder import Embedder
from grc.kb.models import Clause, Standard

FORMAT_VERSION = 1
RECIPE_VERSION = "2026-12-12.1"  # change it when the row text or the split rule changes: old indexes become stale
MAX_ROW_TOKENS = 1000  # split rule (decided for G-06): a row is cut into chunks above this estimate
DEFAULT_MODEL = "nomic-embed-text"  # D-006 (768 dimensions); qwen3-embedding:0.6b is only a proposal (EMBEDDING_MODEL)
BATCH_SIZE = 32  # texts per embedding call; one call with 32 texts costs about as much as one with 1
BUILD_HINT = "python -m grc.kb.build_index --model <model> [--prefix none|nomic]"

# model -> (largest input Ollama accepted when we measured it, context length shown by `ollama show`), in tokens.
# The measured number is the one that matters: Ollama stops qwen3 at about 4090 tokens, not at 32768.
MODEL_LIMITS: dict[str, tuple[int, int]] = {
    "nomic-embed-text": (2048, 2048),
    "qwen3-embedding:0.6b": (4090, 32768),
}
# Estimated tokens per character, a little above what we measured (nomic: en 0.17-0.22, ar 0.63-0.83;
# qwen3: en 0.16-0.22, ar 0.28-0.37). Estimates only decide where to split; the build also checks the server's count.
TOKENS_PER_CHAR: dict[str, dict[str, float]] = {
    "nomic-embed-text": {"en": 0.28, "ar": 0.90},
    "qwen3-embedding:0.6b": {"en": 0.31, "ar": 0.40},
}
DEFAULT_TOKENS_PER_CHAR = {"en": 0.35, "ar": 1.0}  # for a model we have not measured: split earlier, to be safe
PREFIXES = {"none": ("", ""), "nomic": ("search_document: ", "search_query: ")}  # (document, query)


class KBIndexError(RuntimeError):
    """Base class: the index cannot be used."""


class IndexNotFoundError(KBIndexError):
    pass


class StaleIndexError(KBIndexError):
    pass


class TruncationError(KBIndexError):
    """The server cut an input (or our length estimate is far too low); the vectors would be wrong."""


@dataclass(frozen=True)
class Row:
    clause_id: str
    kind: str  # "en" or "ar"
    chunk: int  # 0 for a row that was not split
    text: str  # text to embed, without the document prefix


@dataclass
class Index:
    meta: dict[str, Any]
    vectors: np.ndarray  # shape (rows, dim), float32, unit length
    clause_ids: list[str]
    kinds: list[str]
    chunks: list[int]


# ---------------------------------------------------------------- paths and names


def data_dir() -> Path:
    """The data/ folder: GRC_DATA_DIR if set, else the repo's data/ (services/grc/grc/kb -> repo root).

    Raises KBIndexError if it has no standards/ folder, for example in a container that does not copy it.
    """
    env = os.getenv("GRC_DATA_DIR", "").strip()
    parents = Path(__file__).resolve().parents  # too short outside a repo checkout, e.g. /app/grc/kb/store.py
    root = Path(env) if env else (parents[4] / "data" if len(parents) > 4 else None)
    if root is None or not (root / "standards").is_dir():
        where = f"in {root}" if root else "next to this code"
        raise KBIndexError(
            f"data/standards was not found {where}. Set GRC_DATA_DIR to the data folder that holds standards/."
        )
    return root


def norm_model(name: str) -> str:
    name = name.strip()
    return name[: -len(":latest")] if name.endswith(":latest") else name


def default_model() -> str:
    """EMBEDDING_MODEL if set, else DEFAULT_MODEL. The code itself never moves to another vector size."""
    return norm_model(os.getenv("EMBEDDING_MODEL", "").strip() or DEFAULT_MODEL)


def index_stem(model: str, prefix_mode: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", norm_model(model))
    return f"{safe}.{prefix_mode}"


def index_paths(index_dir: Path, model: str, prefix_mode: str) -> tuple[Path, Path]:
    stem = index_stem(model, prefix_mode)
    return Path(index_dir) / f"{stem}.npz", Path(index_dir) / f"{stem}.json"


# ---------------------------------------------------------------- clauses and hash


def load_clauses(standards_dir: Path) -> list[Clause]:
    """Read data/standards/*.yaml through the Clause model (so the licence rules are checked again)."""
    clauses: list[Clause] = []
    seen: set[str] = set()
    for path in sorted(Path(standards_dir).glob("*.yaml")):
        for row in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
            clause = Clause(**row)
            if clause.clause_id in seen:
                raise ValueError(f"duplicate clause_id {clause.clause_id} (in {path.name})")
            seen.add(clause.clause_id)
            clauses.append(clause)
    return clauses


def clause_hash(clauses: list[Clause]) -> str:
    """SHA-256 of the clause content (not of the file bytes), so CRLF/LF differences do not make an index stale."""
    payload = json.dumps(
        [c.model_dump() for c in sorted(clauses, key=lambda c: c.clause_id)], sort_keys=True, ensure_ascii=False
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- rows and the split rule


def ratios_for(model: str) -> dict[str, float]:
    return dict(TOKENS_PER_CHAR.get(norm_model(model), DEFAULT_TOKENS_PER_CHAR))


def est_tokens(text: str, kind: str, ratios: dict[str, float]) -> int:
    return math.ceil(len(text) * ratios[kind])


_SENTENCE_END = re.compile(r"(?<=[.;:؛!?؟۔])\s+")


def _pieces(body: str) -> list[str]:
    out: list[str] = []
    for line in body.split("\n"):
        line = line.strip()
        if line:
            out.extend(p for p in _SENTENCE_END.split(line) if p)
    return out


def _hard_split(piece: str, max_chars: int) -> list[str]:
    """A piece longer than a whole chunk (no sentence end in sight): cut it at spaces, or anywhere if needed."""
    if len(piece) <= max_chars:
        return [piece]
    out: list[str] = []
    while len(piece) > max_chars:
        cut = piece.rfind(" ", 0, max_chars)
        cut = cut if cut > 0 else max_chars
        out.append(piece[:cut].strip())
        piece = piece[cut:].strip()
    if piece:
        out.append(piece)
    return out


def split_body(body: str, max_chars: int) -> list[str]:
    """Cut `body` into chunks of at most `max_chars`; the last piece of a chunk starts the next chunk (overlap)."""
    units: list[str] = []
    for piece in _pieces(body):
        units.extend(_hard_split(piece, max_chars))
    chunks: list[str] = []
    cur: list[str] = []
    cur_chars = 0
    for unit in units:
        add = len(unit) + (1 if cur else 0)
        if cur and cur_chars + add > max_chars:
            chunks.append(" ".join(cur))
            last = cur[-1]
            cur = [last] if len(last) + 1 + len(unit) <= max_chars else []
            cur_chars = len(last) if cur else 0
            add = len(unit) + (1 if cur else 0)
        cur.append(unit)
        cur_chars += add
    if cur:
        chunks.append(" ".join(cur))
    return chunks


def make_rows(clauses: list[Clause], model: str, prefix_mode: str = "none") -> list[Row]:
    ratios = ratios_for(model)
    doc_prefix = PREFIXES[prefix_mode][0]
    rows: list[Row] = []
    for clause in clauses:
        header = f"{clause.ref} {clause.title}"
        bodies = [("en", clause.text)] + ([("ar", clause.text_ar)] if clause.text_ar else [])
        for kind, body in bodies:
            full = f"{header}\n{body}"
            if est_tokens(doc_prefix + full, kind, ratios) <= MAX_ROW_TOKENS:
                rows.append(Row(clause.clause_id, kind, 0, full))
                continue
            budget = MAX_ROW_TOKENS - est_tokens(f"{doc_prefix}{header}\n", kind, ratios)
            max_chars = max(1, int(budget / ratios[kind]))
            for i, chunk in enumerate(split_body(body, max_chars)):
                rows.append(Row(clause.clause_id, kind, i, f"{header}\n{chunk}"))
    return rows


# ---------------------------------------------------------------- recipe and freshness


def recipe_for(model: str, prefix_mode: str) -> dict[str, Any]:
    if prefix_mode not in PREFIXES:
        raise ValueError(f"prefix_mode must be one of {sorted(PREFIXES)}, got {prefix_mode!r}")
    doc, query = PREFIXES[prefix_mode]
    return {
        "recipe_version": RECIPE_VERSION,
        "row_text": "'<ref> <title>' + newline + text; Arabic text in its own row",
        "split_rule": (
            f"row estimated above {MAX_ROW_TOKENS} tokens is split at line breaks, then sentence ends; "
            "last sentence repeated at the start of the next chunk; header on every chunk; best row wins"
        ),
        "max_row_tokens": MAX_ROW_TOKENS,
        "tokens_per_char_estimate": ratios_for(model),
        "prefix_mode": prefix_mode,
        "doc_prefix": doc,
        "query_prefix": query,
    }


def check_fresh(meta: dict[str, Any], clauses: list[Clause], model: str, prefix_mode: str) -> None:
    """Raise StaleIndexError if the index was not built from these clauses with this recipe and model."""
    problems = []
    if meta.get("format_version") != FORMAT_VERSION:
        problems.append(f"file format {meta.get('format_version')!r} (code expects {FORMAT_VERSION})")
    if norm_model(str(meta.get("model", ""))) != norm_model(model):
        problems.append(f"built for model {meta.get('model')!r}, not {model!r}")
    if meta.get("recipe") != recipe_for(model, prefix_mode):
        problems.append("built with a different row/split/prefix recipe")
    if meta.get("clause_hash") != clause_hash(clauses):
        problems.append("data/standards changed after the index was built")
    if problems:
        raise StaleIndexError(f"Index for {model!r} is stale: " + "; ".join(problems) + f". Rebuild: {BUILD_HINT}")


# ---------------------------------------------------------------- build, save, load


def _print_flush(message: str) -> None:
    print(message, flush=True)


def build_index(
    clauses: list[Clause],
    embedder: Embedder,
    *,
    model: str,
    prefix_mode: str = "none",
    limit_tokens: int | None = None,
    limit_ollama_show: int | None = None,
    batch_size: int = BATCH_SIZE,
    progress: Callable[[str], None] = _print_flush,
) -> Index:
    """Embed every row and return the index. Fails loudly (TruncationError) if the server may have cut an input."""
    model = norm_model(model)
    if limit_tokens is None:
        if model not in MODEL_LIMITS:
            raise KBIndexError(
                f"Input limit of {model!r} is unknown: measure it and pass limit_tokens / --limit-tokens"
            )
        limit_tokens, shown = MODEL_LIMITS[model]
        limit_ollama_show = limit_ollama_show or shown
    recipe = recipe_for(model, prefix_mode)
    ratios = ratios_for(model)
    doc_prefix = recipe["doc_prefix"]
    rows = make_rows(clauses, model, prefix_mode)
    texts = [doc_prefix + r.text for r in rows]
    est = [est_tokens(t, r.kind, ratios) for t, r in zip(texts, rows, strict=True)]

    # Rows that are long (more than a quarter of the limit) go alone, so the server's token count is exact for them.
    alone = [i for i, e in enumerate(est) if e > limit_tokens // 4]
    alone_set = set(alone)
    grouped = [i for i in range(len(rows)) if i not in alone_set]
    calls = [[i] for i in alone] + [grouped[s : s + batch_size] for s in range(0, len(grouped), batch_size)]

    started = time.monotonic()
    vectors: list[list[float] | None] = [None] * len(rows)
    max_single = 0
    done = 0
    for n, idx in enumerate(calls, start=1):
        result = embedder([texts[i] for i in idx])
        if len(result.vectors) != len(idx):
            raise KBIndexError(f"embedder returned {len(result.vectors)} vectors for {len(idx)} texts")
        tokens = result.prompt_tokens
        if tokens is not None:
            if len(idx) == 1:
                max_single = max(max_single, tokens)
                if tokens >= limit_tokens:
                    raise TruncationError(
                        f"{rows[idx[0]].clause_id} ({rows[idx[0]].kind}): the server counted {tokens} tokens, which is "
                        f"the limit ({limit_tokens}) of {model}; the input was probably cut. Vectors would be wrong."
                    )
            if tokens > 2 * sum(est[i] for i in idx) + 64:
                raise TruncationError(
                    f"The server counted {tokens} tokens for texts we estimated at {sum(est[i] for i in idx)}: "
                    "our length estimate is too low, so a long row could be cut without notice."
                )
        for i, vec in zip(idx, result.vectors, strict=True):
            vectors[i] = vec
        done += len(idx)
        progress(f"[{model}] call {n}/{len(calls)}: {done}/{len(rows)} rows, {time.monotonic() - started:.0f}s")

    matrix = np.asarray(vectors, dtype=np.float32)
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    if matrix.ndim != 2 or (norms < 1e-9).any():
        raise KBIndexError("an embedding is empty or all zero")
    matrix = matrix / norms

    elapsed = time.monotonic() - started
    base_rows = sum(1 + (1 if c.text_ar else 0) for c in clauses)
    counts: dict[str, int] = {}
    for c in clauses:
        counts[c.standard] = counts.get(c.standard, 0) + 1
    meta = {
        "format_version": FORMAT_VERSION,
        "model": model,
        "dim": int(matrix.shape[1]),
        "n_clauses": len(clauses),
        "n_rows": len(rows),
        "n_extra_rows_from_split": len(rows) - base_rows,
        "clauses_per_standard": counts,
        "clause_hash": clause_hash(clauses),
        "recipe": recipe,
        "model_limit_tokens": {"measured_in_ollama": limit_tokens, "ollama_show": limit_ollama_show},
        "max_tokens_seen_in_single_call": max_single or None,
        "embed_batch_size": batch_size,
        "built_at_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "build_seconds": round(elapsed, 1),
    }
    return Index(meta, matrix, [r.clause_id for r in rows], [r.kind for r in rows], [r.chunk for r in rows])


def save_index(index: Index, index_dir: Path) -> tuple[Path, Path]:
    prefix_mode = index.meta["recipe"]["prefix_mode"]
    npz, js = index_paths(index_dir, index.meta["model"], prefix_mode)
    npz.parent.mkdir(parents=True, exist_ok=True)
    np.savez(
        npz,
        vectors=index.vectors,
        clause_ids=np.array(index.clause_ids),
        kinds=np.array(index.kinds),
        chunks=np.array(index.chunks, dtype=np.int32),
    )
    js.write_text(json.dumps(index.meta, indent=2, ensure_ascii=False), encoding="utf-8")  # written last
    return npz, js


def load_index(index_dir: Path, model: str, prefix_mode: str, clauses: list[Clause]) -> Index:
    """Load the index for (model, prefix_mode); raise if it is missing or stale for these clauses."""
    npz, js = index_paths(index_dir, model, prefix_mode)
    if not npz.exists() or not js.exists():
        raise IndexNotFoundError(
            f"No index for {model!r} (prefix {prefix_mode}) in {index_dir}. Build it: {BUILD_HINT}"
        )
    meta = json.loads(js.read_text(encoding="utf-8"))
    check_fresh(meta, clauses, model, prefix_mode)
    with np.load(npz, allow_pickle=False) as data:
        vectors = data["vectors"]
        ids = [str(x) for x in data["clause_ids"]]
        kinds = [str(x) for x in data["kinds"]]
        chunks = [int(x) for x in data["chunks"]]
    if vectors.ndim != 2 or not (vectors.shape[0] == len(ids) == len(kinds) == len(chunks) == meta["n_rows"]):
        raise StaleIndexError(f"Index files for {model!r} do not match each other. Rebuild: {BUILD_HINT}")
    if vectors.shape[1] != meta["dim"]:
        raise StaleIndexError(
            f"Vector size {vectors.shape[1]} is not the recorded {meta['dim']}. Rebuild: {BUILD_HINT}"
        )
    return Index(meta, vectors, ids, kinds, chunks)


STANDARDS: frozenset[str] = frozenset(get_args(Standard))
