# Token use of the Blue triage check, `qwen3.5:4b` (O-04, G-14)

Run by Ganna on 25 December 2026: `python -m blue.triage.check_model`, 5 test cases. The table is copied from her usage
summary (sent to Omar in the team chat). The raw `usage.jsonl` is not in the repository.

| Module | Role | Model | Calls | Prompt tokens | Output tokens | Latency s (p50 / p95 / total) | No token count | Estimated API cost |
|---|---|---|---|---|---|---|---|---|
| blue | - | nomic-embed-text | 9 | 2,043 | 0 | 0.06 / 34.23 / 47.57 | 0 | n/a |
| blue | triage | qwen3.5:4b | 9 | 6,027 | 1,466 | 9.40 / 83.58 / 153.74 | 4 | $0.005473 |

- **4 of the 9 triage calls failed with `server_error` and were tried again** (confirmed by Ganna from the records). They
  have no token count.
- So 5 answered calls made 5 briefs: about 1,205 prompt and 293 output tokens, and about $0.0011, per brief.
- Real cost: no API fee, the models run locally. The estimate uses the Gemini 3.5 Flash-Lite price list, read on
  16 December 2026 (https://ai.google.dev/gemini-api/docs/pricing). It does not include the embedding model.
