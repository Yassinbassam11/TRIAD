"""Build the embedding index of data/standards/*.yaml for one embedding model (task G-06).

    python -m grc.kb.build_index --model nomic-embed-text
    python -m grc.kb.build_index --model qwen3-embedding:0.6b
    python -m grc.kb.build_index --model nomic-embed-text --prefix nomic   # search_document: / search_query:

Run it from services/grc (or with PYTHONPATH=services/grc:libs). Needs Ollama running with the model pulled.
The index goes to data/index/ (git-ignored). It stops with an error if the server may have cut an input.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from grc.kb.embedder import ollama_embedder
from grc.kb.store import (
    PREFIXES,
    KBIndexError,
    build_index,
    data_dir,
    default_model,
    load_clauses,
    norm_model,
    save_index,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the standards knowledge-base embedding index.")
    parser.add_argument(
        "--model", default=None, help="embedding model (default: EMBEDDING_MODEL, else nomic-embed-text)"
    )
    parser.add_argument("--prefix", choices=sorted(PREFIXES), default="none", help="text prefix mode (default: none)")
    parser.add_argument("--standards-dir", type=Path, default=None, help="default: <data>/standards")
    parser.add_argument("--out-dir", type=Path, default=None, help="default: <data>/index")
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument(
        "--limit-tokens", type=int, default=None, help="measured input limit, for a model not in MODEL_LIMITS"
    )
    args = parser.parse_args(argv)

    model = norm_model(args.model or default_model())
    if not model:
        print("error: --model is empty", file=sys.stderr)
        return 2
    try:
        standards_dir = args.standards_dir or data_dir() / "standards"
        out_dir = args.out_dir or data_dir() / "index"
        clauses = load_clauses(standards_dir)
        print(f"{len(clauses)} clauses, model {model}, prefix {args.prefix}", flush=True)
        index = build_index(
            clauses,
            ollama_embedder(model, data_class="public"),  # standards text is public (D-015 keeps licensed text out)
            model=model,
            prefix_mode=args.prefix,
            limit_tokens=args.limit_tokens,
            batch_size=args.batch_size,
        )
    except KBIndexError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    npz, js = save_index(index, out_dir)
    meta = index.meta
    print(f"time:  {meta['build_seconds']} s")
    print(f"rows:  {meta['n_rows']} ({meta['n_extra_rows_from_split']} extra from splitting long rows)")
    print(f"dim:   {meta['dim']}")
    print(f"hash:  {meta['clause_hash']}")
    print(f"files: {npz} ({npz.stat().st_size} bytes), {js} ({js.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
