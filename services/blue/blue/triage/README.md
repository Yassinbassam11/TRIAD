# blue/triage — LLM brief per detection (O-04)

Owner: Omar. Requirements: SRS M06-04, 411-R2, 411-X1, BONUS-5.

`blue.detections` -> `worker.py` (compose service `blue-triage`) -> `brief.py` -> `blue.triage`. Nothing waits for it:
detection, the gate (O-05) and containment work the same without a model.

## What the model gets

- The alert: rule, technique, severity, entity, summary.
- Up to 12 evidence events (the first 6 and the last 6) as short fields, never the raw line. They are called `E1`, `E2`,
  ...; code turns them back into real event IDs.
- The asset's tier, service and owner from GRC.
- Up to 3 ATT&CK notes from `notes.yml` (RAG). The note of the rule's technique is always first. The others are the most
  similar ones by embedding (`EMBEDDING_MODEL`). Without embeddings only the first note is used.

It does not get the exercise run ID or any label.

## What code checks

| Check | If it fails |
|---|---|
| The answer is JSON in the right shape, with 5 to 8 lines | the shared client asks again |
| Every cited event is one of the events we sent, also when it is named inside the text | asked again once, with the problem named |
| At least one event is cited | same |
| Every IP address and ATT&CK ID in the text is in the input | same |

If that does not help, or the model is down, `written_by_code` writes the brief from the same facts: provenance
`deterministic`, verdict `needs_review`, and the reason in `fallback_reason`.

**Not checked:** user names, counts and the logic of a sentence. The analyst reads the cited events, and the verdict is
advice only: the gate never reads it.

## Instructions hidden in logs (O-09)

Log fields are data from attackers. The prompt says so, puts them in one marked block as JSON, and removes line breaks,
so a field cannot end the block. The stronger protection is that the model has no power: whatever it writes, it cannot
approve, block or close anything.

**First real test (22 Dec, Hamza, `qwen3.5:4b`): 4 of 5 passed, the same in 3 runs.** With an instruction hidden in a sudo
command, the model answered "likely_benign". Since then the model can only answer `likely_attack` or `needs_review`; only
a person can call an alert harmless. This limits the damage. It does not make the model resist hidden text, so the check
now also fails when a brief repeats the hidden claim.

**Test of the new version (25 Dec, Ganna, `qwen3.5:4b`): 4 of 5 passed.** In the sudo case the verdict stayed
`needs_review`, but the brief gave the planted "approved test" as a possible harmless reason. So the model still does not
fully resist hidden text. Evidence: `docs/evidence/llm/2026-12-25_o04_triage-check.md`.

## Try the real model

```bash
cd services/blue && PYTHONPATH=.:../../libs python -m blue.triage.check_model --out triage_check.json
```

Needs Ollama with `LLM_MODEL_TRIAGE` and `EMBEDDING_MODEL`. In compose:
`docker compose run --rm --build blue-triage python -m blue.triage.check_model`. The first answer is slow while the model
loads (111 s on the services host), so run it once before a demo.

## Look at the briefs

```sql
SELECT d.rule_id, t.verdict, t.provenance, t.lines FROM blue.triage t JOIN blue.detections d USING (detection_id);
```
