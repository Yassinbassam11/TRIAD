# libs/triad_common — Shared Python Package

Owners: Hamza (reliability, INT-03), Yassin (contracts models, INT-01), Ganna (LLM client AI-01, profile cache INT-07), Ahmed (audit client INT-06).

| Module | Task | Purpose |
|---|---|---|
| `contracts.py` | INT-01 | Pydantic v2 models matching `contracts/schemas/` |
| `envelope.py` | INT-01/03 | Build/parse envelopes; wrap bare payloads (D-010) |
| `reliability.py` | H-08 | `retry()` with exponential back-off and jitter (built) |
| `outbox.py` | INT-03 | `send_event()` + retry worker (exponential back-off) |
| `receiver.py` | INT-03 | FastAPI dependency: validate, dedupe on event_id, dead-letter, pending_correlation |
| `profiles.py` | INT-07 | Asset profile client with cache and `stale` flag |
| `llm.py` | AI-01 | OpenAI-compatible client (Ollama default), JSON-schema output, retries, provider rule D-005 |
| `audit.py` | INT-06 | Client for GRC hash-chained audit log |
| `timeutil.py`, `ids.py` | INT-02 | UTC timestamps, ID formats from CONVENTIONS.md |

## Using `llm.py` (AI-01)

- Settings come from `.env` (`LLM_*`, `EMBEDDING_MODEL`); models chosen in D-006, see `docs/evidence/llm_benchmark.md`.
- Copy the example at the top of `llm.py`: `LLMClient.from_env().complete_json(role=..., system=..., user=..., schema=..., data_class=...)`.
- `role`: `planner` (Red), `triage` (Blue), `grc` (GRC). `data_class="lab"` (default) is never sent to a hosted LLM (D-005).
- Metering (G-14): wrap work in `with llm_context(run_id=..., unit=...)` (from `triad_common.llm_usage`). Every attempt is recorded (counts and timing, no text); set `LLM_USAGE_LOG` to keep them as JSON lines.
- In containers use `LLM_USAGE_LOG=/var/log/triad/llm_usage.jsonl` with a volume on `/var/log/triad` that the service user can write (one volume per user ID). If the file cannot be written, each record is printed to stderr as a JSON line (see `docker logs`) and one warning is logged; the LLM call still works.
- With `LLM_PROVIDER=ollama` only `localhost`, `127.0.0.1`, `::1`, `llm` and hosts in `LLM_ALLOWED_HOSTS` are accepted (D-005). Calls to them ignore `HTTP_PROXY`/`HTTPS_PROXY`.
- Budgets (G-14): `LLM_BUDGET_PLANNER`, `LLM_BUDGET_TRIAGE`, `LLM_BUDGET_GRC` = tokens per `run_id` and role; empty = unlimited. No `run_id` = no budget. Checked **before** each attempt, so one call (or each parallel call) can overshoot. Counts are per process and reset on restart; timed-out calls count 0; embeddings are not budgeted. When used up: `BudgetExceeded`, nothing is sent.
- Fallback (E06-01): after a timeout one retry, then one attempt with `LLM_FALLBACK_<ROLE>` (default: `llama3.2:3b` for triage only), then `LLMTimeoutError`. Catch `LLMError` and take your own deterministic path or queue the work.
- Report (E05-01): `python -m triad_common.llm_report --log <usage.jsonl> [more.jsonl ...] --count RUN_ID:document=1` prints tokens, latency and an estimated API cost (price and source in `llm_prices.json`; local models cost 0). Several files are combined (e.g. one per service), identical files count once, a missing file is an error. PowerShell does not expand `*`: use `--log (Get-ChildItem logs/*.jsonl).FullName`.
- Until the package is installable, run with `PYTHONPATH=libs` (pytest sets this from `pyproject.toml`).
- Needs `openai` and `jsonschema`: `pip install -r libs/triad_common/requirements.txt`.

## Tables (schema `common`)

```sql
CREATE TABLE common.outbox (
  id BIGSERIAL PRIMARY KEY, event_id UUID NOT NULL UNIQUE, destination TEXT NOT NULL,
  body JSONB NOT NULL, attempts INT NOT NULL DEFAULT 0, next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  delivered_at TIMESTAMPTZ, last_error TEXT);
CREATE TABLE common.processed_events (
  event_id UUID PRIMARY KEY, consumer TEXT NOT NULL, received_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE common.dead_letter (
  id BIGSERIAL PRIMARY KEY, consumer TEXT NOT NULL, received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  reason TEXT NOT NULL, body TEXT NOT NULL);
```
