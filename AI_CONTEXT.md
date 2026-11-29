# AI_CONTEXT.md — Context for AI Assistants

> Paste or attach this file when you start a session with Claude, ChatGPT, Codex or any other assistant. Keep it short and current — the leader updates "Current state" weekly.
> **Last updated:** 2026-11-29 · **Plan version:** 1.0-draft (not yet approved)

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

## 3. Team

| Member | Role | Owns |
|---|---|---|
| Yassin Bassam | Leader & Red Lead | Red core agent (scope guard, adapters, planner, verify module, chains, SARIF), contracts, Purple runner, 418 report |
| Omar Sameh | Blue Co-Lead & AI Security | AD lab, rules, LLM triage, explanation + policy gate, incidents, virtual patch, Red LLM/API/web modules, AI injection tests |
| Ganna Mokhtar | AI/ML, Data & QA | Ollama + benchmark, attack scenario scripts, dataset, ML + SHAP, all evaluations, GRC retrieval, mocks, stale mode, fault tests, console + trace |
| Hamza Ahmed | Blue Co-Lead & Infra | Repo/CI/Compose, lab network, FortiGate/ASA, targets + proxy, preflight, collectors, normalizer, SOAR, reliability library, GRC optimizer |
| Ahmed Mohammed | GRC Lead | HorusMart assets, GRC API, ingestion, mapping + conflicts, risk engine + live updates, BIA/SLA, sign-off/AAR, policy hierarchy, AI register, trace ledger + audit log |

## 4. Architecture (proposed)

- Python 3.12 + FastAPI + Pydantic v2; PostgreSQL 16 + pgvector (schemas red/blue/grc/common); Redis Streams inside Blue; Docker Compose profiles; Streamlit console.
- Cross-course: REST on handout endpoints — `GET /api/v1/assets/profile`, `POST /api/v1/findings`, `POST /api/v1/incidents` — with envelope (event_id, provenance…), transactional outbox, idempotent consumers, dead-letter, stale-context mode.
- Red: own planner loop (LLM proposes JSON → deterministic scoring with GRC tier/MTD → execute → oracle verdict). Oracles: browser callback (XSS), boolean/time stats (blind SQLi), OOB (SSRF), two-account marker (BOLA), canary (prompt injection). Chains = SARIF codeFlows.
- Blue: Fluent Bit → ingest → normalizer (ECS names, vendor parsers) → Sigma-style rules + GBM/IsolationForest with SHAP → LLM triage with evidence-ID validator → policy gate (tier × impact × confidence × stale; never-block list) → SOAR adapters (OPNsense, FortiGate, Cisco, WinRM, SSH/nftables, ModSecurity virtual patch) with verify + rollback.
- GRC: parse → clause split → LLM obligation extraction with quote check → pgvector + cross-encoder → LLM judge (NIST OLIR relation types, quotes both sides) → review queue; conflict rules; risk plug-ins (NIST 800-30 default, ISO 27005, OCTAVE Allegro), STRIDE, SPOF; live updates (residual risk drops only with remediation evidence); CP-SAT optimizer; BIA (RTO+WRT≤MTD, backup≤RPO); CISO sign-off; AARs.
- Lab: VirtualBox/VMware host-only networks; Windows DC + client (Sysmon), Ubuntu (auditd), OPNsense + Suricata, FortiGate-VM permanent trial, Cisco ASAv (CML-Free) if RAM allows, Kali; Docker targets Juice Shop, crAPI, own RAG chatbot behind nginx + ModSecurity.

Details: `docs/ARCHITECTURE.md`. Decisions: `docs/DECISIONS.md` (D-001…D-021, all **Proposed**).

## 5. Timeline

Relative weeks W1–W8 (deadlines unknown). Milestones: M1 Foundations (end W1) · M2 Walking skeleton (end W2) · M3 Standalone MVPs (end W4) · M4 Integrated & feature-complete (end W6) · M5 Evaluated & rehearsed (end W7) · M6 Submitted (W8).

## 6. Current state (update weekly)

- **Phase:** 1 — Foundations, not started. **Week:** before W1.
- **Completed:** nothing in implementation. Proposal package exists (dated 24 Nov 2026); submission not yet confirmed (PM-00 In Review).
- **In progress:** none.
- **Blockers:** deadlines unknown (B-1); hardware capacity unknown (B-2).
- **Next:** kick-off (PM-01), instructor questions (PM-02), repo setup (INF-01), contracts freeze (INT-01), hardware plan (INF-03).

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
