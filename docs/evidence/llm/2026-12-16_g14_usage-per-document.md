# LLM usage per unit of work (G-14, for Canvas block 6 and the reports)

Measured on **one laptop with local models** (Windows 11, NVIDIA GeForce RTX 3050 6 GB Laptop GPU; `ollama ps`
showed the model 100% on GPU, context 4096). Date: 2026-12-16. Code: commit `908d516`. One run only.

## Summary

| Module | Unit | Model | Prompt + output tokens | Model time | Real cost | Estimated equivalent API cost |
|---|---|---|---|---|---|---|
| GRC | 1 document (GDPR Art. 32-34, 5,162 characters) | `qwen3.5:4b` | 1,784 + 1,606 = 3,390 | 37.55 s | 0 (local) | $0.004550 |
| Red | 1 run | - | not measured yet | - | - | - |
| Blue | 1 alert triage | - | not measured yet | - | - | - |

- **Red:** not measured yet. The planner calls the LLM, but this branch has no run of it: I found no runtime code
  that starts it, and it does not set a `run_id` yet.
- **Blue:** not measured yet. There is no LLM call in `services/blue`.
- **Embeddings** (G-06 retrieval) were not measured here.

## What was run

- The A-03 pipeline: `split_clauses` then `extract` (`grc.ingest`), 3 articles, one call per article.
- Text: GDPR Articles 32, 33 and 34 (public, EUR-Lex), read from `data/standards/gdpr.yaml` on the G-06 branch
  (`feature/419-grc-standards-kb`, not on this branch yet). No lab data.
- Settings: `LLM_MODEL_GRC=qwen3.5:4b`, `LLM_REASONING_EFFORT=none`, defaults otherwise (`LLM_MAX_TOKENS=512`),
  `run_id=GRC-GDPR32-34`. The model was loaded with one unlogged warm-up call, so load time is not included.
- Result: 12 obligations kept, 1 rejected by the quote check.

## Report output (`python -m triad_common.llm_report`)

| run_id | module | role | model | calls | prompt tokens | output tokens | latency s (p50 / p95 / total) | estimated | no token count | budget stops | estimated equivalent API cost |
|---|---|---|---|---|---|---|---|---|---|---|---|
| GRC-GDPR32-34 | grc | grc | qwen3.5:4b | 4 | 1784 | 1606 | 8.54 / 11.75 / 37.55 | 0 | 0 | 0 | $0.004550 |

Per call (attempt, outcome, prompt tokens, output tokens, seconds): `1 ok 448 425 11.75`, `1 length 441 512 11.06`,
`2 ok 462 391 8.54`, `1 ok 433 278 6.20`.

**Finding:** one answer was cut at `LLM_MAX_TOKENS=512` and asked again. That attempt used 953 tokens and 11 s,
about 28% of the tokens and 29% of the time of this document.

## How to read the cost

- Reference price: Gemini 3.5 Flash-Lite, paid standard tier, text: $0.30 input and $2.50 output per 1M tokens,
  from <https://ai.google.dev/gemini-api/docs/pricing>, read 2026-12-16 (`libs/triad_common/llm_prices.json`).
- It is an estimate: the token counts come from the local model's tokenizer, and a hosted model may add billed
  thinking tokens.
- This is a 3-article excerpt, run once. It is **not** the cost of a whole regulation; do not scale it up without
  measuring.
