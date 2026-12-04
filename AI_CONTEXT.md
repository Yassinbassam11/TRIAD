# AI_CONTEXT.md — Context for AI Assistants

> Paste or attach this file when you start a session with Claude, ChatGPT, Codex or any other assistant. Keep it short and current — the leader updates "Current state" weekly.
> **Last updated:** 2026-12-04 · **Plan version:** 2.0 final 5-week plan (see `docs/PLAN.md`; not yet approved by the team)

## 1. Project in five lines

- E-JUST Fall 2026 capstone; five students; instructor Dr. Muhammad Hataba.
- Three **mandatory** course projects graded separately (100 points each): CNC 418 Red Team agent, CNC 411 Blue Team pipeline, CNC 419 GRC platform. Plus an **optional** Integrated Red–Blue–GRC bonus.
- Project name: **TRIAD** everywhere (documents, repository, code) — decision D-001 approved by the team leader.
- Each course: 8–10 page report, 3–5 min video, GitHub repo, 5–7 min live demo + individual oral defense of **any** code.
- Goal: one functional, integrated, explainable, safe platform — not wrappers around tools.

## 2. Non-negotiable rules for any assistant

1. **Never invent** results, metrics, citations, requirements or completed work. If unknown, say so.
2. Offensive code must target only the isolated lab; the allowlist is hard-coded (`localhost`, `127.0.0.1`, lab subnets `10.10.10.0/24`, `10.10.20.0/24`, `172.30.0.0/24`).
3. Synthetic data only; no real/personal data to hosted LLMs. Local LLM (Ollama) is the default.
4. Keep handout field names and endpoint paths **exactly** (contracts in `contracts/schemas/`).
5. Do not silently change approved decisions (`docs/DECISIONS.md`); propose a new decision instead.
6. Task status changes go into `pm/tasks/*.yaml` and are followed by `python scripts/pm/generate.py`. A task can be Completed only with evidence.
7. Write simple English, short sentences, explain unfamiliar terms; students must be able to defend the code.

## 3. Team (strict roles)

| Member | Role | Task IDs |
|---|---|---|
| Yassin Bassam | Leader + Red Team only | Y-01..Y-14 (scope guard, targets, tools, web/API/LLM attacks, planner, SARIF, chains, report) |
| Omar Sameh | Blue: detection, triage, response | O-01..O-10 (attack scripts, rules, LLM triage, gate, incidents, virtual patch) |
| Hamza Ahmed | Blue: lab, logs, containment | H-01..H-10 (GitHub/CI, Compose, EVE-NG lab, FortiGate, Fluent Bit, normalizer, SOAR) |
| Ganna Mokhtar | AI/ML, Data & QA Lead + GRC support | G-01..G-12 (Ollama, mocks, dataset, ML+SHAP, evaluation, KB, optimizer, fault tests, Purple runner) |
| Ahmed Mohammed | GRC | A-01..A-12 (HorusMart, GRC API, mapping, risk, BIA, sign-off, dashboard, report) |
| Team-wide | T-01..T-05 | install tools, proposal, evidence pack, explain-code round, stretch round |

Old 8-week IDs (RED-xx, BLU-xx, GRC-xx, INF-xx, INT-xx, AI-xx, QA-xx, UI-xx, DOC-xx) are retired. Map: `docs/PLAN.md` section 9.

## 4. Architecture (proposed)

- Python 3.12 + FastAPI + Pydantic v2; PostgreSQL 16 + pgvector (schemas red/blue/grc/common); Docker Compose profiles; Streamlit console.
- Cross-course: REST on handout endpoints — `GET /api/v1/assets/profile`, `POST /api/v1/findings`, `POST /api/v1/incidents` — with envelope (event_id, provenance…), plain REST with retry, duplicate check (event_id), dead-letter and stale-context mode. No Redis, no outbox (D-022).
- Red: own planner loop (LLM proposes JSON → deterministic scoring with GRC tier/MTD → execute → oracle verdict). Oracles: browser callback (XSS), boolean/time stats (blind SQLi), OOB (SSRF), two-account marker (BOLA), canary (prompt injection). Chains = SARIF codeFlows.
- Blue: Fluent Bit → ingest → normalizer (ECS names, vendor parsers) → Sigma-style rules + GBM/IsolationForest with SHAP → LLM triage with evidence-ID validator → policy gate (tier × impact × confidence × stale; never-block list) → SOAR adapters (OPNsense, FortiGate, Cisco, WinRM, SSH/nftables, ModSecurity virtual patch) with verify + rollback.
- GRC: parse → clause split → LLM obligation extraction with quote check → pgvector + cross-encoder → LLM judge (NIST OLIR relation types, quotes both sides) → review queue; conflict rules; two risk plug-ins (NIST 800-30 / ISO 27005 style default, and OCTAVE Allegro), STRIDE, SPOF; live updates (residual risk drops only with remediation evidence); CP-SAT optimizer; BIA (RTO+WRT≤MTD, backup≤RPO); CISO sign-off; AARs.
- Lab: EVE-NG in VMware Workstation on Omar's laptop; Windows DC + client (Sysmon), Ubuntu (auditd), OPNsense + Suricata, FortiGate-VM permanent trial, Kali; Cisco ASA only as an optional log parser (H-04); Docker targets Juice Shop, crAPI, own RAG chatbot behind nginx + ModSecurity.

Details: `docs/ARCHITECTURE.md` (written for the old plan; `docs/PLAN.md` wins where they differ). Decisions: `docs/DECISIONS.md` (D-001…D-021, all **Proposed** except D-001) plus D-022 in `docs/PLAN.md` section 9.

## 5. Timeline

W1 = 6–12 Dec 2026 … W5 = 3–9 Jan 2027. Milestones: M1 Foundations (W1) · M2 Walking skeleton (W2) · M3 Standalone MVPs (W3) · M4 Integrated (W4) · M5 Submitted (W5). Deadlines still unconfirmed.

## 6. Current state (update weekly)

- **Week:** before W1. **Completed:** nothing. **In review:** G-01 (PR #1, LLM benchmark), T-02 (proposal package). **In progress:** H-01 (GitHub setup).
- **Blockers:** deadlines unknown; Hamza's real specs unconfirmed.
- **Hardware:** Omar = EVE-NG + Blue LLM; Yassin = Red stack + Red LLM; Hamza = services host; Ganna = GRC/ML LLM; Ahmed = development only. No one adds hardware.
- **Next:** Y-01, Y-02, Y-03, H-02, H-03, G-02, A-01.

## 7. Key files

| Need | File |
|---|---|
| Status | `pm/PROGRESS.md` |
| Tasks (data) | `pm/tasks/*.yaml` → generated `pm/TASKS.md`, `pm/team/*.md` |
| Requirements + coverage | `docs/requirements.yaml`, `docs/REQUIREMENTS.md` |
| Contracts | `contracts/schemas/`, `docs/integration/CONTRACTS.md`, `CONVENTIONS.md` |
| Tests/evaluation | `docs/TESTING.md` |
| Risks | `pm/RISKS.md` |

## 8. How to continue from here

1. Read section 6 and `pm/PROGRESS.md`.
2. For a task, open its block in `pm/tasks/*.yaml` (steps + acceptance criteria) and the relevant section of `docs/ARCHITECTURE.md`.
3. Keep changes inside the task's scope; if a contract must change, propose a `contract-change` PR.
4. After the work: update the task's status/evidence in YAML, run `python scripts/pm/generate.py`, and add a CHANGELOG line for significant changes.
5. When unsure about a requirement, check `docs/REQUIREMENTS.md` and the handout; if still unclear, list it as a question for the instructor — do not guess.
