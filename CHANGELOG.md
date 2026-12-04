# CHANGELOG.md

All important changes to the project plan, contracts and system. Newest first.
Format: date — type — description (task/decision IDs). Types: plan, contract, feature, fix, docs, infra, decision.

## [Unreleased]

### 2026-12-04 — feature — Shared LLM client and model benchmark (AI-01, D-005, D-006)

- Added `libs/triad_common/llm.py`: one OpenAI-compatible client (Ollama default) with timeout, retries, JSON-schema validation, a `max_tokens` loop guard and the D-005 provider rule.
- Added `tests/llm_bench/` (synthetic Red/Blue/GRC/embedding sets + `bench.py`); results and D-006 recommendation in `docs/evidence/llm_benchmark.md`.

### 2026-11-29 — decision — Project name fixed as TRIAD (D-001 approved)

- Renamed every reference from the working name to TRIAD: docs, repo name, `libs/triad_common`, `X-TRIAD-Key` header, contract `$id` URLs, Compose project name.

### 2026-11-29 — plan — Initial project management package (v1.0-draft)

- Added requirements analysis and proposal critique (`docs/ANALYSIS.md`).
- Proposed architecture and 21 decisions (`docs/ARCHITECTURE.md`, `docs/DECISIONS.md`) — pending kick-off approval (D-001 since approved).
- Added 77 tasks with owners, steps and acceptance criteria (`pm/tasks/*.yaml`) and generated `pm/TASKS.md`, `pm/PROGRESS.md`, member files and `pm/backlog.csv`.
- Added requirements traceability matrix (`docs/requirements.yaml` → `docs/REQUIREMENTS.md`).
- Added draft shared contracts v0.1.0 (`contracts/schemas/`) with valid/invalid examples and a validator.
- Added GitHub setup: CI workflow, PR/issue templates, CODEOWNERS (placeholders), labels, milestones and issue-creation script.
- Changes vs. proposal: EVE-NG and Wazuh optional (D-003, D-007); Fortinet/Cisco raised from optional (D-008); Evidence Court as a module (D-012); own planner and RAG instead of LangGraph/LlamaIndex (D-011, D-013); Streamlit instead of Next.js (D-014); licence-safe standards (D-015); virtual-patch validation added (BLU-09); instrumented proxy so Blue sees Red's web attacks (INF-09); workload re-balanced.

## Template

```markdown
### YYYY-MM-DD — <type> — <short title>
- What changed and why (task IDs, decision IDs, PR links).
```
