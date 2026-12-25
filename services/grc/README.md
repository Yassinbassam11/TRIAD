# services/grc — CNC 419 GRC Platform

Owner: Ahmed · Retrieval/evaluation: Ganna · Optimizer: Hamza. Tasks: GRC-01…GRC-13, INT-06, UI-03, DOC-03.

## Planned module layout

```
services/grc/
├── grc/
│   ├── api/              GRC-02  assets, findings, incidents, trace, audit, approvals, optimize
│   ├── ingest/           GRC-03  parsers (pdf, docx, html), clause_splitter.py, obligations.py (quote check)
│   ├── kb/               GRC-04  standards loader (licence-safe), embeddings, retrieve + rerank
│   ├── mapping/          GRC-05  judge.py (OLIR relations), checks.py, review_queue.py, report.py
│   ├── conflicts/        GRC-06  rules.py, detector.py
│   ├── risk/             GRC-07  methods/{iso27005_nist80030,octave_allegro,ebios_rm,cramm_adapted,mehari_adapted}.py, stride.py, spof.py, register.py
│   ├── live/             GRC-08  update_rules.py, handlers.py
│   ├── bia/              GRC-09  validator.py, sites.py, sla_audit.py, scenarios.py (what-if copies)
│   ├── governance/       GRC-10/12/13  signoff.py, aar.py, notification.py, policy_hierarchy.py, ai_register.py
│   ├── optimizer/        GRC-11  cpsat.py, brute_force.py
│   └── trace/            INT-06  links.py, audit_chain.py
├── tests/
├── Dockerfile
└── requirements.txt
data/ (repo root): horusmart/assets.yaml, slas/, safeguards.yaml, standards/*.yaml, conflict_rules.yaml, notification_rules.yaml
```

## GRC-internal endpoints (not in CONTRACTS.md)

Called only by the GRC console page, not by Red or Blue, so they are not part of the frozen shared contract.
They use the `/internal/v1/` prefix; the contract guard (`tests/test_api_openapi.py`) checks every `/api/v1/` path.
Header `X-TRIAD-Key: <GRC_API_KEY>`; Red and Blue keys get 403. Code: `grc/api/regulations.py`. Control test requests (A-12) are kept in `grc.proof_requests` when `GRC_DATABASE_URL` is set, otherwise in memory.

| Method + path | Body / response | Status codes |
|---|---|---|
| `POST /internal/v1/regulations` | multipart `file` (PDF or DOCX, chosen by content; max 20 MB) + `code` (2-12 capitals/digits, e.g. `GDPR`) -> `{code, status: "processing", pages, clause_count}` | 202 · 401 · 403 · 409 still processing · 411 no `Content-Length` · 413 too large · 422 bad PDF or code · 500 `GRC_API_KEY` not set |
| `GET /internal/v1/conflicts`, `POST /internal/v1/conflicts/{pair_id}/decision` (A-04, OQ-04, 419-C6) | GET lists the candidate conflicts of `data/horusmart/conflict_candidates.yaml`, each with both legal citations side by side (the checked quote, document, page and article from the uploaded regulations) and the reviewer's decision. POST records the decision (`conflict`, `no_conflict`, `unsure`) with a reason of at least 10 characters; only `ciso` and `admin`, only when both sides have a quote. Decisions are kept in memory. GRC never calls a candidate a conflict itself. | Console key + user and role |
| `POST` / `GET /internal/v1/regulations/{code}/mapping` (A-04) | POST starts a background run on the regulation's checked obligations (console key plus user and role; only `ciso` and `admin`; 409 while a run goes or when the regulation is not `done`). GET gives `status`, `stale` (the regulation was uploaded again), and when done `totals`, one entry per obligation (verdict, pages, links with rationale and both quotes, other frameworks reached), refused proposals, asset and control gaps, the conflicts note and the Markdown report. Kept in Postgres when `GRC_DATABASE_URL` is set (`grc.mapping_runs`), otherwise in memory; a restart ends a run that was still going as `failed`. | Console key + user and role |
| `POST /internal/v1/regulations/{code}/mapping/decisions` (A-04) | `{run_finished_at, obligation_id, control_id, decision: approve\|reject, reason}`: the CISO decides on one link. A rejection needs a reason of at least 10 characters. A rejected link stays visible but no longer counts, so the verdicts are worked out again. Audited first. Kept in `grc.link_decisions` with a database, otherwise in memory; a new run starts with no decisions | 201 · 401 · 403 not the CISO · 404 no run or link · 409 another run or a new upload · 422 |
| `GET /internal/v1/regulations/{code}` | status (`processing`/`done`/`failed`), reason, obligations with page citations, rejected quotes with reasons | 200 · 401 · 403 · 404 |
| `GET /internal/v1/incidents/{id}/breach` (A-08, M12-03) | `{clocks, notices, escalation, needs_human}`: a countdown per breach law that applies to the asset (GDPR Art. 33 and Egyptian PDPL Art. 7, each 72 h from `detected_at`; the PDPL data-subject duty comes as `follow_up` text), a draft notice per law with clause numbers only and visible gaps, and who must be told within how many minutes (`data/horusmart/csirt.yaml`, GRC estimates). Worked out on each read. | Console key + user and role |
| `GET /internal/v1/drift` (A-06, M09-03) | `{flags, clauses_in_doubt, verified_findings}`: every implemented or partial control that lists an asset where Red verified an attack, with the findings behind it, and per framework the clauses to re-check. Read-only; only the newest stored version of each finding counts | 200 · 401 · 403 |
| `GET /internal/v1/proof` (A-12) | `{requests, testable}`: every control test request with its decision and, once approved, its proof status and steps; and which control and asset pairs can be proposed (or why not) | 200 · 401 · 403 |
| `POST /internal/v1/proof/requests` (A-12) | `{control_id, asset_id}` -> the proposed request. Needs `X-TRIAD-User` and `X-TRIAD-Role` | 201 · 401 · 403 · 404 no plan for the control · 409 already open · 422 cannot be tested |
| `POST /internal/v1/proof/requests/{request_id}/decision` (A-12) | `{decision: approve\|reject, rationale}` (10 to 2000 characters). CISO only, not the proposer; audited first | 200 · 401 · 403 · 404 · 409 · 422 |
| `POST /internal/v1/optimizer` (G-07) | `{budget_egp, method?, before?: estimate\|live, sweep?}` -> chosen safeguards, total cost, budget left, total reduction, points per 100,000 EGP, a reason per safeguard, sweep rows if asked. Reads `GRC_SAFEGUARDS_PATH` (default `data/horusmart/safeguards.yaml`) | 200 · 401 · 403 · 422 bad budget or method · 503 safeguards file missing or wrong |

Reading and splitting run before the 202 reply. A DOCX has no real pages: page numbers come from Word's saved
page-break hints, and a file without them is all page 1 (see `grc/ingest/readers.py`). Obligation extraction (one LLM call per clause part) runs in the
background; poll the GET until the status is `done` or `failed`. With `GRC_DATABASE_URL` the records are kept in
Postgres (`grc.regulations`, `grc.obligations`, `grc.rejected_quotes`); a run cut off by a restart is marked
`failed` ("interrupted") at start-up, so upload it again. With `GRC_STORE=memory` a restart loses them.

Command line, same numbers as the endpoint: `python -m grc.optimizer --budget 150000 [--method M] [--before estimate|live] [--safeguards PATH] [--sweep] [--json]` (exit code 2 on bad input; `--before live` needs `GRC_DATABASE_URL`).

## Mapping score on the gold set (G-08)

`python -m grc.gold_score --out <file.md>` runs the mapping engine on the pairs of `data/grc/gold_mappings.yaml` with the GRC model (`LLM_MODEL_GRC`, local Ollama by default) and compares the answers with the labels drafted by Claude and individually reviewed and confirmed by Ganna. The model never gets the labels. The obligation is the whole clause text, not an extracted sentence. Conflict detection is not measured.
