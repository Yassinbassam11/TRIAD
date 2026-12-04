# CHANGELOG.md

All important changes to the project plan, contracts and system. Newest first.
Format: date — type — description (task/decision IDs). Types: plan, contract, feature, fix, docs, infra, decision.

## [Unreleased]

### 2026-12-04 — feature — Red web attacks with verifiers, PR1 (Y-06)

- `red/verify/`: oracle core (`Candidate`, `Proof`, `Verdict`, `Oracle`) and an export gate that keeps a finding only on a `VERIFIED` verdict — a fabricated or LLM-claimed finding never exports.
- Oracles: OOB callback (shared by SSRF and XSS), boolean-difference and timing (SQLi).
- `red/domains/web/`: blind SQLi on login (boolean primary, timing only corroborates), SSRF via profile-image URL (OOB), reflected XSS in search (OOB, proven by execution). `juice_auth.py` registers + logs in a throwaway lab account so the SSRF engine can set the authenticated profile image. `lab.py`: `OOB_LISTENER_INTERNAL` for target-reachable callbacks.
- `adapters/browser.py`: `BrowserTool.visit(..., wait_ms=)` keeps the page open after the document settles, so a single-page app can render injected content before we leave (the reflected-XSS payload needs this).
- Tests: unit oracles + the acceptance test (a fake finding is rejected); live lab test confirms SQLi, SSRF and reflected XSS all verify on Juice Shop. PR2 will add CORS, clickjacking and session checks.

### 2026-12-04 — feature — Red lab targets (Y-04)

- `docker-compose.yml`: Juice Shop, crAPI, vulnerable chatbot with its own Ollama, OOB listener and a ModSecurity proxy, all with fixed IPs on the internal 172.30.0.0/24 network; ports on 127.0.0.1 only.
- `scripts/lab/targets.py` (`up | down | reset | status | pull-model`). Usage and IP table: `docs/lab/LAB_SETUP.md` section 4.1.
### 2026-12-04 — feature — Red scope guard (Y-03)

- Hard-coded target allowlist with scoped httpx transports and a scoped Playwright browser; every request carries `X-Exercise-Run-ID`.
- Browser limits: WebSockets are blocked; redirects of sub-requests and of non-GET 307/308 navigations are not followed.

### 2026-12-04 — plan — Final 5-week plan loaded (D-022)

- Replaced the 8-week / 77-task registry with the final plan: 58 tasks + 5 team-wide items (T-01..T-05), 5 weeks (W1 = 6–12 Dec 2026), milestones M0..M5. Planned P0+P1 hours: Yassin 86, Ahmed 72, Hamza 68, Ganna 68, Omar 64.
- Strict roles: Yassin Red; Omar and Hamza Blue; Ganna AI/ML, Data & QA + GRC support; Ahmed GRC.
- Simplified design (no Redis/outbox, two risk plug-ins, no trace ledger) and a fixed hardware plan with no hardware upgrades.
- New: `docs/PLAN.md` (roles, timeline, hardware, installs, D-022 and the old→new task ID map). Rewritten: ROADMAP, FIRST_WEEK, LEADER_PLAN, PROGRESS (manual part), member files, README, AI_CONTEXT, RISKS, LAB_SETUP. `scripts/pm/generate.py`: milestones M0..M5.
- Not yet updated (still describe the old plan; `docs/PLAN.md` wins where they differ): `docs/ARCHITECTURE.md`, `docs/TESTING.md`, `docs/DECISIONS.md` (D-020, D-021), `docs/ANALYSIS.md`, `docs/DEFENSE_QA.md`, service READMEs, `docker-compose.yml` (still has Redis), `scripts/github/setup_milestones.sh` comment, issue template examples.
- Generated files (TASKS, PROGRESS tables, member task lists, REQUIREMENTS matrix, backlog.csv) are placeholders until `python scripts/pm/generate.py` is run (or the PM generate workflow after the workflows are moved to `.github/workflows/`).
- **PR #1 (G-01, LLM benchmark):** keep Ganna's code (`libs/triad_common/llm.py`, `tests/llm_bench/*`, `docs/evidence/llm_benchmark.md`). For conflicts in generated files, take main's side and re-run the generator. G-01's task entry already has `pr: "#1"`.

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
