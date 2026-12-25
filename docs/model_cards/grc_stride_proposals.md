# Model card: GRC STRIDE threat proposals

Register ID: none (not in `data/grc/ai_register.yaml`). Code: `services/grc/grc/risk/stride.py`.

## Purpose

Proposes STRIDE threats for one asset, for a person to accept or reject. The function is on `main`, but I found no
call to it from the GRC API or the console.

## Model and settings

- Language model, role `grc`: `qwen3.5:4b` in `.env.example`. Local Ollama only (data class `lab`).
- `.env.example`: 512 output tokens, 3 attempts, 120 s timeout, `reasoning_effort=none`. Temperature 0.
- 1 to 6 threats per asset.

## Input and output

- **Input:** facts from the asset register: ID, type, business service, tier, data categories, what it needs, what
  needs it, and whether it must never be blocked.
- **Output:** for each threat: `stride_category` (one of the 6 names from the finding contract), `threat` and
  `why_this_asset`.
- Every proposal starts as `proposed`. Only `review()` with the reviewer's name makes it `accepted` or `rejected`.

## What a human must check

- Everything in the text. **Code checks the format, not the content.**
- That the category fits the threat.
- That the threat is possible for this asset.
- That important threats are not missing.

## Measured results

| What | Result | Evidence |
|---|---|---|
| Quality of the proposed threats | not measured | - |
| Real-model run | not measured | - |

## Limits

- Only a repeated category with the same text is removed. Two wordings of one threat both stay.
- There is no quote check: the model writes from the register facts and its own training.
- It is not in the AI register yet.

## Owner

GRC (Ahmed).
