# Model card: GRC obligation extraction

Register ID: `AI-GRC-ANALYST` (shared with control mapping). Code: `services/grc/grc/ingest/obligations.py`.

## Purpose

Proposes the obligations in an uploaded regulation. The GRC API runs it after a file is uploaded.

## Model and settings

- Language model, role `grc`: `qwen3.5:4b` in `.env.example`. Local Ollama only (data class `lab`).
- `.env.example`: 512 output tokens, 3 attempts, 120 s timeout, `reasoning_effort=none`. Temperature 0.
- Text is sent clause by clause, at most 6,000 characters per call. At most 12 obligations per answer.

## Input and output

- **Input:** clause ID and clause text.
- **Output:** for each obligation: `quote`, `obligation` (one plain sentence) and `actor`.
- Code keeps an obligation only if its quote is in the text word for word (spacing and quote marks ignored).
- Refused obligations are listed with a reason. A part with no valid answer is listed as skipped: it was not read.

## What a human must check

- The `obligation` sentence and the `actor`. **Code checks only the quote.**
- Every skipped part: nobody has read it.
- Missing obligations. Nothing detects an obligation that the model did not propose.

## Measured results

| What | Result | Evidence |
|---|---|---|
| Quote check with a stand-in, not a model: GDPR | 154 invented rules rejected, 0 kept | [a03](../evidence/grc/2026-12-12_a03-unseen-regulation_split-and-quote-check.md) |
| Same, NIST SP 800-53 (layout not seen before) | 982 invented rules rejected, 0 kept | same |
| Real model, GDPR Art. 32-34, one run | 12 obligations kept, 1 rejected; 3,390 tokens; 37.55 s | [usage](../evidence/llm/2026-12-16_g14_usage-per-document.md) |
| Benchmark, task `grc`, `qwen3.5:4b` | 9/10 (its own test items) | [llm_benchmark.md](../evidence/llm_benchmark.md) |
| Accuracy and completeness against hand labels | not measured | - |
| Real-model run on a whole regulation | not measured | - |

## Limits

- A true quote does not prove that the sentence is an obligation, or that the plain restatement is right.
- In the 3-article run, one answer was cut at 512 tokens and asked again.
- A long document means many calls (about 1,000 for NIST SP 800-53).

## Owner

GRC (Ahmed).
