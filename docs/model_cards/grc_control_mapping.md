# Model card: GRC control mapping

Register ID: `AI-GRC-ANALYST` (shared with extraction). Code: `services/grc/grc/mapping/propose.py`, `links.py`.

## Purpose

Proposes links between one regulation obligation and HorusMart controls. The GRC API runs it on request (CISO or
admin). Every link is a draft.

## Model and settings

- Language model, role `grc`: `qwen3.5:4b` in `.env.example`. Local Ollama only.
- `.env.example`: 512 output tokens, 3 attempts, 120 s timeout, `reasoning_effort=none`. Temperature 0.
- One call per obligation, with the whole control catalog. At most 5 links. Retrieval is **not** used.

## Input and output

- **Input:** the obligation (ID, regulation, clause, quote) and each control's ID, name and description.
- **Output:** links with a relation (`equivalent`, `overlapping`, `partially_overlapping`), a rationale and one quote
  from each side; or a reason why no control applies.
- Code refuses unknown IDs, quotes that are not copied word for word (3 words or more), a rationale outside 20-600
  characters and duplicate links. Refusals are kept with their reason.

## What a human must check

- **The relation type.** In the test, the model called 8 of the 10 found links `equivalent`, and only 2 of 10 types
  were right.
- Missing links, and the refused list.
- Conflicts between laws. This engine cannot find them.

## Measured results

20 synthetic pairs (labels drafted by Claude and individually reviewed and confirmed by Ganna), `qwen3.5:4b`, one run. Evidence: `docs/evidence/grc/2026-12-25_gold_score.md`
(**PR #213, open, not on `main` yet**).

| Measure | Result |
|---|---|
| Expected link accepted | 10 of 15 |
| Type correct, of the links found | 2 of 10 |
| Link and type both correct | 2 of 15 |
| No link where none is expected | 3 of 4 |
| Framework-specific correct | 0 of 1 |
| Refused proposals / failed model calls | 22 / 0 |
| Conflict detection | not measured |

## Limits

- 20 pairs is a small sample, and it was run once.
- The test sent the whole clause. The product sends one extracted sentence, so its results can differ.
- Links to controls outside the labelled pair were not judged.
- If a call fails, the obligation stays `not_reviewed`. Runs are kept in memory and lost on restart.

## Owner

GRC (Ahmed). Gold set and scorer: Ganna.
