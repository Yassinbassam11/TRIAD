# Model card: standards retrieval (text embeddings)

Register ID: `AI-SHARED-EMBEDDINGS`. Code: `services/grc/grc/kb/`.

## Purpose

Finds the standard clauses that answer a question. **Built and evaluated, but not used by the mapping engine.** I
found no service on `main` that calls `retrieve()`.

## Model and settings

- Embedding model: `nomic-embed-text` (code default, D-006). `qwen3-embedding:0.6b` is only a proposal
  (`EMBEDDING_MODEL`). Local Ollama.
- Cosine similarity, 5 results by default. 335 clauses. Egypt PDPL has a separate Arabic row.
- A changed clause file makes the index stale, and `retrieve()` then refuses to answer.

## Input and output

- **Input:** a question, and optionally which standards to search.
- **Output:** clauses with ID, reference, title, text, text type, score and source URL.

## What a human must check

- Read the clause. A score means similar text, not a correct answer.
- The text type: ISO and PCI texts are our own summaries, and English PDPL text is an unofficial translation.

## Measured results

Recall@5, strict (only the main expected clause counts), no text prefix.

| Set | `nomic-embed-text` | `qwen3-embedding:0.6b` | Evidence |
|---|---|---|---|
| 14 questions | 10/14 | 12/14 | [comparison](../evidence/grc/kb_retrieval_comparison.md) |
| of which English | 10/10 | 8/10 | same |
| of which Arabic | 0/4 | 4/4 | same |
| 6 held-out questions | 3/6 | 6/6 | [held out](../evidence/grc/kb_retrieval_heldout.md) |

## Limits

- Very small test sets: one question moves the overall score by 0.07 (14 questions) or 0.17 (6 questions).
- The held-out questions have now been seen, so they cannot judge a later change fairly.
- The default model found no Arabic question's clause in its top 5.
- The effect on mapping quality is not measured, because mapping does not use retrieval.

## Owner

AI (Ganna).
