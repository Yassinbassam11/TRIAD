# Model card: GRC STRIDE threat proposals

Register ID: `AI-GRC-STRIDE` (`data/grc/ai_register.yaml`). Code: `services/grc/grc/risk/stride.py` and
`grc/api/stride.py`.

## Purpose

Proposes STRIDE threats for one asset, for a person to accept or reject. The CISO asks for them on the Risk register
tab (`GET`/`POST /internal/v1/assets/{asset_id}/stride`). An accepted threat changes no risk score.

## Model and settings

- Language model, role `grc`: `qwen3.5:4b` in `.env.example`. Local Ollama only (data class `lab`).
- `.env.example`: 512 output tokens, 3 attempts, 120 s timeout, `reasoning_effort=none`. Temperature 0.
- 1 to 6 threats per asset.

## Input and output

- **Input:** facts from the asset register: ID, type, business service, tier, data categories, what it needs, what
  needs it, and whether it must never be blocked.
- **Output:** for each threat: `stride_category` (one of the 6 names from the finding contract), `threat` and
  `why_this_asset`.
- Every proposal starts as `proposed`. Only the CISO accepts or rejects it, one at a time; a rejection needs a reason
  of at least 10 characters. The console writes the audit entry first.

## What a human must check

- Everything in the text. **Code checks the format, not the content.**
- That the category fits the threat.
- That the threat is possible for this asset.
- That important threats are not missing.

## Measured results

| What | Result | Evidence |
|---|---|---|
| Quality of the proposed threats | not measured. Of 39, 36 accepted and 3 rejected (17-39 were a confirmed AI recommendation, not an independent review) | `docs/evidence/grc/2026-12-25_stride-review.md` (PR #236) |
| Real-model run, 8 assets | 39 threats, 517 s, 8 calls, every answer passed the schema | `docs/evidence/grc/2026-12-25_stride_real-model-run.md` |

## Limits

- Only a repeated category with the same text is removed. Two wordings of one threat both stay.
- There is no quote check: the model writes from the register facts and its own training.
- In the real run the model misread the `never_block` flag on two assets, and many threats would fit most assets.
- Proposals are kept in memory and are lost when GRC restarts.

## Owner

GRC (Ahmed).
