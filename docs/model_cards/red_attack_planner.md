# Model card: Red attack planner

Register ID: `AI-RED-PLANNER`. Code: `services/red/red/planner/`.

## Purpose

Picks the next attack action and target in the isolated lab. The allowed actions and targets are built in code.
On `main`, only the tests and a measurement script (`services/red/scripts/finops_planner_run.py`) start it.

## Model and settings

- Language model, role `planner`: `gemma4:e4b-it-qat` in `.env.example` (D-006 calls it provisional). Local Ollama.
- `.env.example`: 512 output tokens, 3 attempts, 120 s timeout, `reasoning_effort=none`. Temperature 0.
- Default actions: `check_cors`, `check_clickjacking`, `run_leaked_token_bola_admin_chain`.

## Input and output

- **Input:** targets in order (ID, hostname, tier, regulated), action names and descriptions, a short session summary,
  steps left. No full response bodies.
- **Output:** JSON with `action`, `target_id` and `reasoning` (up to 300 characters). Code checks both choices again
  and skips a repeated or already failed pair.

## What a human must check

- The operator starts and stops each run.
- Read the `reasoning` next to the action: in the benchmark, the two sometimes contradicted each other.
- Set `max_steps`. A refused or repeated choice does not use the step budget.
- A finding counts only if its verifier passes. The planner does not verify anything.

## Measured results

| What | Result | Evidence |
|---|---|---|
| Benchmark, task `red`, `gemma4:e4b-it-qat` | 5/10 (prompt v1), 5/10 (v2) | [llm_benchmark.md](../evidence/llm_benchmark.md) |
| Benchmark, task `red`, `qwen3.5:4b` | 4/10 (v1), 2/10 (v2) | same |
| One real planner run, `qwen2.5:1.5b` (not the configured model), 3 calls | 1 action run, 2 refused as repeats, no finding; 335.7 tokens and 2.01 s per call | [finops](../evidence/red/2026-12-24_finops.md) |
| Planner with the configured model | not measured | - |
| Planner compared with a fixed attack order | not measured | - |

The benchmark uses its own prompts and items. It does not run the planner code.

## Limits

- Only 10 benchmark items, so one item of difference means little. Prompt v2 was written after seeing v1 fail.
- In one run without `max_steps`, the model repeated itself and made more than 65 calls (same finops file).
- The hard-coded target allowlist, not the model, keeps requests inside the lab.

## Owner

Red (Yassin).
