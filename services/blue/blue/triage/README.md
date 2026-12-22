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

## Try the real model

```bash
cd services/blue && PYTHONPATH=.:../../libs python -m blue.triage.check_model --out triage_check.json
```

Needs Ollama with `LLM_MODEL_TRIAGE` and `EMBEDDING_MODEL`. In compose:
`docker compose run --rm blue-triage python -m blue.triage.check_model`. **Not run yet.**

## Look at the briefs

```sql
SELECT d.rule_id, t.verdict, t.provenance, t.lines FROM blue.triage t JOIN blue.detections d USING (detection_id);
```
