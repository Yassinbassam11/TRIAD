# grc.kb — standards knowledge base and retrieval (task G-06)

`data/standards/*.yaml` holds the clauses (GDPR, NIST SP 800-53 and 800-30, Egypt PDPL, and our own summaries of
ISO 27001, ISO 42001 and PCI DSS, see D-015). This package finds the clauses that answer a question.

| File | What it does |
|---|---|
| `models.py` | `Clause`: one record, with the licence rules checked in code |
| `sources.py` | builds `gdpr.yaml` and `nist_800_53.yaml` from public downloads in `data/raw/` (git-ignored) |
| `embedder.py` | the embedding call (`Embedder` = function from texts to vectors) and the default Ollama one |
| `store.py` | rows, split rule, hash, build, save, load, stale check |
| `build_index.py` | command that builds one index |
| `retrieve.py` | `retrieve(question, ...)`, the function the mapping engine calls |
| `questions.py` | format of the test-question file `services/grc/tests/kb_questions.yaml` |

## Use

```python
from grc.kb.retrieve import retrieve

hits = retrieve("How long may we keep personal data?", k=5, standards=["GDPR", "EG_PDPL_151_2020"])
for h in hits:
    print(h.score, h.clause_id, h.ref, h.title, h.text_type, h.source_url)
```

`retrieve(question, k=5, standards=None, model=None, *, prefix_mode="none")` returns a list of `Hit`, best first:
`clause_id, standard, ref, title, text, text_type, score, source_url`. `score` is the cosine similarity (-1 to 1).

- `standards` is a list of `Standard` values from `models.py`. An unknown name raises `ValueError`.
- `model` defaults to the `EMBEDDING_MODEL` environment variable (D-006: `nomic-embed-text`).
- `prefix_mode` must match the index that was built (`none` or `nomic`, see below).
- `text` is English. For the Egypt PDPL it is our own unofficial translation; for ISO and PCI it is our own summary.
  Check `text_type` before you quote a clause as the law's or the standard's own words.
- The question is embedded locally (`data_class="lab"`, D-005).

## Build the index

Ollama must be running with the model pulled. From `services/grc`:

```bash
PYTHONPATH=../../libs python -m grc.kb.build_index --model nomic-embed-text
PYTHONPATH=../../libs python -m grc.kb.build_index --model qwen3-embedding:0.6b
PYTHONPATH=../../libs python -m grc.kb.build_index --model nomic-embed-text --prefix nomic   # prefixes on
```

It prints progress after every call and, at the end, the time, rows, vector size, hash and file sizes.
Both builds above took 8 s and 12 s on the lab laptop (batches of 32 texts per call).

If a clause file changes, `retrieve()` raises `StaleIndexError` ("Rebuild: python -m grc.kb.build_index ...").
It never rebuilds by itself, because a build calls Ollama. A missing index raises `IndexNotFoundError`.

### Files (`data/index/`, git-ignored, rebuildable)

One index per model and prefix setting, two files each, for example `nomic-embed-text.none.npz` and `.json`:

- `.npz`: `vectors` (float32, one row per piece of a clause, unit length), `clause_ids`, `kinds` (`en` or `ar`), `chunks`.
- `.json`: model, vector size, number of rows, the recipe below, `clause_hash`, the model's input limit
  (measured in Ollama and shown by `ollama show`), the largest token count seen in one call, build time.

`clause_hash` is a SHA-256 of the parsed clauses (not of the file bytes), so CRLF or LF files give the same hash.
The index is also stale if the recipe in the `.json` differs from the one in `store.py`
(change `RECIPE_VERSION` when you change the row text or the split rule).

## What is embedded

- Every clause has an **English row**: `"<ref> <title>\n<text>"`.
- A clause with Arabic text (Egypt PDPL) also has its own **Arabic row**: `"<ref> <title>\n<text_ar>"`.
  English and Arabic are never joined in one vector. A clause scores as its **best row**, so an Arabic question can hit
  the Arabic row and an English question the English row, and the clause appears once in the result.
- **Never use `Clause.embedding_text()` for retrieval.** It joins English and Arabic. For `EG-PDPL-Art19` that text is
  2,315 tokens, and `nomic-embed-text` accepts 2,048, so the server silently cut the Arabic part (cosine 0.89 with the
  English-only vector, 0.63 with the Arabic-only one).
- **Split rule** (rows over 1,000 estimated tokens): cut at line breaks, then at sentence ends; the last sentence of a
  chunk is repeated at the start of the next one; every chunk keeps the `<ref> <title>` header. Estimated tokens per
  character are recorded in the `.json` (`nomic-embed-text`: English 0.28, Arabic 0.90; `qwen3-embedding:0.6b`:
  English 0.31, Arabic 0.40). They are a little above what we measured, so they split early rather than late.
  On the current data: nomic splits 3 Arabic PDPL rows (+4 rows, 455 in all); qwen3 splits 1 English GDPR row (+1, 452).
- **Prefix setting.** `--prefix nomic` adds `search_document: ` to every row and `search_query: ` to the question.
  The setting is recorded in the `.json`, and `retrieve(..., prefix_mode="nomic")` must be used with that index.
  The D-006 benchmark used plain text (`--prefix none`).

## Truncation: Ollama cuts long input without an error (finding of 2026-12-12)

- The real input limit in Ollama is **2,048 tokens for `nomic-embed-text`** and **about 4,090 for
  `qwen3-embedding:0.6b`**, not the 32,768 that `ollama show` prints for it. Both numbers are in the `.json`.
- By default Ollama (the native `/api/embed` and the OpenAI-style `/v1/embeddings` that `triad_common.llm` uses)
  **cuts** a longer input and returns a vector with no error. With `truncate=false` it answers
  `400 {"error":"the input length exceeds the context length"}`.
- The build therefore checks the server's own token count: a single row whose count equals the model's limit stops the
  build with `TruncationError`, and so does a batch whose count is far above our estimate. `LLMClient.embed` returns only
  vectors, so `embedder.py` uses a small subclass that reads `usage.prompt_tokens` from the same client and the same
  policy check. `llm.py` is not changed.
- **For G-14:** add a `truncate=False` option to `LLMClient.embed` (so the server refuses long input), and an option to
  return the token count. Then `embedder.py` can call `LLMClient.embed` directly. Marked `TODO(G-14)` in the code.
- Questions are not checked: a very long question is cut by the server like any other input.

## Test questions

`services/grc/tests/kb_questions.yaml` is the list of questions for the G-06 acceptance ("the right clause for 10 test
questions"). The comment at its top shows the fields: `question`, `language` (`en` or `ar`), `expected` (clause ids).
A unit test checks the format and that every expected id exists. The questions are written by a person, not generated.

## Tests

```bash
pytest services/grc/tests/test_kb_store.py services/grc/tests/test_kb_retrieve.py services/grc/tests/test_kb_questions.py
pytest services/grc/tests/test_kb_ollama.py   # real Ollama; skipped if it is down or the model is not pulled
```

The unit tests use a fake embedder (bag of words), so they need no Ollama.

## Later: pgvector (not built; for Hamza's host)

The numpy files are enough for the capstone demo and need no Docker. If the mapping engine should query Postgres,
a loader would read the `.npz` and insert one row per vector. Sketch (schema `grc`, per CLAUDE.md):

```sql
CREATE EXTENSION IF NOT EXISTS vector;
CREATE TABLE IF NOT EXISTS grc.standard_embedding (
    clause_id  text    NOT NULL,
    kind       text    NOT NULL CHECK (kind IN ('en', 'ar')),
    chunk      integer NOT NULL DEFAULT 0,
    model      text    NOT NULL,                 -- one table, many models; the vector size differs per model
    embedding  vector(768) NOT NULL,             -- 768 for nomic-embed-text; 1024 needs its own column or table
    PRIMARY KEY (clause_id, kind, chunk, model)
);
CREATE INDEX ON grc.standard_embedding USING hnsw (embedding vector_cosine_ops);
-- nearest rows to a question vector :q (cosine distance; score = 1 - distance)
SELECT clause_id, min(embedding <=> :q) AS distance
FROM grc.standard_embedding WHERE model = 'nomic-embed-text'
GROUP BY clause_id ORDER BY distance LIMIT 5;
```

The stale check would still be needed there: store `clause_hash` next to the rows.

## Note for D-013 (Yassin approves it in the PR; `DECISIONS.md` is not edited here)

D-013 says "sentence-transformers embeddings → pgvector → cross-encoder re-rank". G-06 and the D-006 outcome say
`nomic-embed-text` through Ollama, and the code must call models through `triad_common.llm`. So G-06 does this:
embeddings come from Ollama through `triad_common`; vectors are kept in numpy files (pgvector only as the sketch above);
there is **no cross-encoder re-ranking** yet. The re-ranker can be added later behind `retrieve()` without changing its
signature. Suggested wording for D-013: "Embeddings: Ollama (`nomic-embed-text`, D-006) via `triad_common.llm`;
storage: numpy index files, pgvector optional; re-ranking: not in G-06."
