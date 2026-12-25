# Model card: Blue alert triage

Register ID: `AI-BLUE-TRIAGE`. Code: `services/blue/blue/triage/`.

## Purpose

Writes a short brief about each new alert that has an ATT&CK technique. Detection, the policy gate and containment do
not wait for it.

## Model and settings

- Language model, role `triage`: `qwen3.5:4b` in `.env.example`. Local Ollama only (data class `lab`).
- If it times out twice, one try goes to the fallback `llama3.2:3b`.
- Temperature 0, up to 1,000 output tokens, 120 s timeout.
- Up to 3 ATT&CK notes in our own words; `nomic-embed-text` picks those after the rule's own note.

## Input and output

- **Input:** the alert, up to 12 events (first 6 and last 6) as short fields, the asset's tier and owner, the notes.
  No raw log line, run ID or label.
- **Output:** a verdict (`likely_attack` or `needs_review`, never "benign") and 5 to 8 lines, each with the events that
  prove it.
- Code checks cited events, IP addresses and technique IDs against the input. If this fails twice, or there is no
  answer, code writes the brief (`deterministic`).

## What a human must check

- The cited events. **Code does not check user names, counts or the logic of a sentence.**
- Any "harmless reason" in the brief: it can come from text an attacker put in a log.
- Whether the alert is harmless. Only a person can decide that.
- The text also becomes the incident's narrative, so check it before using the incident in a report.

## Measured results

| What | Result | Evidence |
|---|---|---|
| Real-model check (O-04), 5 made-up alerts, 2 with hidden text, `qwen3.5:4b` | 4 of 5 passed. In the failed case the verdict held, but the brief repeated the planted claim | [2026-12-25](../evidence/llm/2026-12-25_o04_triage-check.md) |
| Earlier version, 22 Dec | 4 of 5; hidden text made it answer `likely_benign`, which it can no longer do | [triage README](../../services/blue/blue/triage/README.md) |
| Benchmark, task `blue`, its own prompts | 10/10 correct, 10/10 valid JSON, p95 2.28 s | [llm_benchmark.md](../evidence/llm_benchmark.md) |
| One live attack, model already loaded | brief 9 s after the alert | [lab lines](../evidence/blue/2026-12-23_h06-real-opnsense-waf-lines_services-host.md) |
| Tokens per brief, same check | about 1,205 prompt and 293 output tokens (average of 5 briefs) | [2026-12-25](../evidence/llm/2026-12-25_o04_triage-usage.md) |
| Tokens per alert in the live lab; quality judged by an analyst | not measured | - |

## Limits

- **It does not fully resist instructions hidden in logs.** The protection is that it cannot approve, block or close
  anything.
- Five made-up alerts is a very small test. The check looks for a few faults, not whether the brief is right.
- The fallback model marked the benchmark's injection item as benign. Its briefs were not measured.

## Owner

Blue (Omar).
