# AI_CONTEXT.md — Context for AI Assistants

> Paste or attach this file when you start a session with Claude, ChatGPT, Codex or any other assistant. Keep it short and current — the leader updates "Current state" weekly.
> **Last updated:** 2026-12-06 · **Plan version:** 2.1 — final 5-week plan aligned with the instructor's Enterprise SRS v2.0 (see `docs/PLAN.md` section 10; D-023 proposed, D-024 accepted)

## 1. Project in five lines

- E-JUST Fall 2026 capstone; five students; instructor Dr. Muhammad Hataba.
- Three **mandatory** course projects graded separately (100 points each): CNC 418 Red Team agent, CNC 411 Blue Team pipeline, CNC 419 GRC platform. Plus an **optional** Integrated Red–Blue–GRC bonus.
- Project name: **TRIAD** everywhere (documents, repository, code) — decision D-001 approved by the team leader.
- Each course: 8–10 page report (with 3–4 ADRs), 3–5 min video, GitHub repo, 5–7 min live demo + individual oral defense of **any** code.
- Goal: one functional, integrated, explainable, safe platform — not wrappers around tools.

## 2. Non-negotiable rules for any assistant

1. **Never invent** results, metrics, citations, requirements or completed work. If unknown, say so.
2. Offensive code must target only the isolated lab; the allowlist is hard-coded (`localhost`, `127.0.0.1`, lab subnets `10.10.10.0/24`, `10.10.20.0/24`, `172.30.0.0/24`).
3. Synthetic data only; no real/personal data to hosted LLMs. Local LLM (Ollama) is the default.
4. Keep handout and SRS field names and endpoint paths **exactly** (contracts in `contracts/schemas/` and `contracts/openapi.json`).
5. Do not silently change approved decisions (`docs/DECISIONS.md`); propose a new decision instead.
6. Task status changes go into `pm/tasks/*.yaml` and are followed by `python scripts/pm/generate.py`. A task can be Completed only with evidence.
7. Write simple English, short sentences, explain unfamiliar terms; students must be able to defend the code.

## 3. Team (strict roles)

| Member | Role | Task IDs |
|---|---|---|
| Yassin Bassam | Leader + Red Team only | Y-01..Y-16 (scope guard, targets, tools, web/API/LLM attacks, planner, SARIF, chains, SRS check, report) |
| Omar Sameh | Blue: detection, triage, response + team SRS lead | O-01..O-13 (attack scripts, rules, LLM triage, gate, incidents, virtual patch, team SRS, Business Canvas) |
| Hamza Ahmed | Blue: lab, logs, containment + shared console | H-01..H-12 (GitHub/CI, Compose, EVE-NG lab, FortiGate, Fluent Bit, normalizer, SOAR, role workspaces + audit log) |
| Ganna Mokhtar | AI/ML, Data & QA Lead + GRC support | G-01..G-15 (Ollama, mocks, dataset, ML+SHAP, evaluation, KB, optimizer, fault tests, Purple runner, Gate 2 smoke test, FinOps metering) |
| Ahmed Mohammed | GRC | A-01..A-13 (HorusMart, GRC API, mapping, five-method risk engine, BIA, sign-off, dashboard, report) |
| Team-wide | T-01..T-05 | install tools, proposal, evidence pack, explain-code round, stretch round |

Old 8-week IDs (RED-xx, BLU-xx, GRC-xx, INF-xx, INT-xx, AI-xx, QA-xx, UI-xx, DOC-xx) are retired. Map: `docs/PLAN.md` section 9.

## 4. Architecture (proposed)

- Python 3.12 + FastAPI + Pydantic v2; PostgreSQL 16 + pgvector (schemas red/blue/grc/common); Docker Compose profiles; Streamlit console with four role workspaces (Red Operator, SOC Analyst, CISO/Risk Owner, Admin) and an append-only audit log (H-11).
- Cross-course (SRS module M01): API-01 `GET /api/v1/assets/profile` (< 500 ms, includes `hostname`), API-02 headers `X-Exercise-Run-ID` + `X-Attack-Stage`, API-03 `POST /api/v1/findings` (JSON or SARIF 2.1.0; unverified -> 422), API-04 `POST /api/v1/incidents`. Envelope (event_id, provenance…), plain REST with retry, duplicate check, dead-letter and stale-context mode. No Redis, no outbox (D-022). Every service runs `standalone` (mocks) or `integrated`.
- Red: own planner loop (LLM proposes JSON → deterministic scoring with GRC tier/MTD/regulatory exposure → execute → oracle verdict), session memory store, payload hashing and step budget. Oracles: browser callback (XSS), boolean/time stats (blind SQLi), OOB (SSRF), two-account marker (BOLA), canary (prompt injection). Chains = ordered `chain_steps` in JSON and codeFlows in SARIF.
- Blue: Fluent Bit → ingest → normalizer (`normalized_event` schema: timestamp_utc, src_ip, dst_ip, host_id, user, process, mitre_hint, raw_log; run ID only in `labels`, never an ML feature) → Sigma-style rules + GBM/IsolationForest with SHAP → LLM triage with evidence-ID validator → policy gate (auto only on Tier 3/4 above a confidence threshold; Tier 1/2 need approval; never-block list) → SOAR adapters (FortiGate, OPNsense, iptables over SSH, AD disable, ModSecurity virtual patch) with verify + rollback.
- GRC: parse → clause split (page/article kept) → LLM obligation extraction with quote check → pgvector + LLM judge (Equivalent / Overlapping / Partially Overlapping / Framework-Specific) → review queue; conflict screen with both citations; five ISRM plug-ins (ISO 27005 / NIST 800-30 and OCTAVE Allegro in full; CRAMM, MEHARI, EBIOS RM lighter), STRIDE, SPOF; live risk updates; knapsack/ILP optimizer; BIA (RTO+WRT≤MTD, backup≤RPO); `PENDING_CISO_APPROVAL` sign-off; breach-clock countdown; AARs.
- AI FinOps (G-14): token use, latency and estimated cost per run and role, token budgets, fallback on timeout.
- Lab: EVE-NG in VMware Workstation on Omar's laptop; Windows DC (+ client if disk allows) with Sysmon, Ubuntu (auditd), OPNsense + Suricata, FortiGate-VM permanent trial, Kali; Cisco ASA only as an optional log parser (H-04); Docker targets Juice Shop, crAPI, own RAG chatbot behind nginx + ModSecurity.

Details: `docs/ARCHITECTURE.md` (written for the old plan; `docs/PLAN.md` wins where they differ). Team SRS for Gate 1: `docs/srs/SRS.md` (draft). Decisions: `docs/DECISIONS.md` (D-001…D-021, all **Proposed** except D-001) plus D-022, D-023 and D-024 in `docs/PLAN.md` sections 9 and 10.

## 5. Timeline

W1 = 6–12 Dec 2026 … W5 = 3–9 Jan 2027. Milestones: M1 Foundations (W1) · M2 Walking skeleton + Gate 1 pack (W2) · M3 Standalone MVPs + Gate 2 smoke test (W3) · M4 Integrated + Gate 3 chaos QA (W4) · M5 Gate 4, submitted (W5). The SRS gives gates in semester weeks; the instructor gives no other dates, so the team targets are in D-024 (Gate 1 pack by 13 Dec).

## 6. Current state (update weekly)

- **Week:** W1 (7 Dec). **Completed:** O-01, G-01, H-01, H-02. **In review:** Y-04, Y-05, Y-06, Y-07, Y-08, Y-16, G-02, T-02. **In progress:** Y-03, H-03. Exact status: `pm/PROGRESS.md`.
- **Lab (H-03, 7 Dec):** EVE-NG CE 6.2.0-4 runs on Omar's laptop (VMware Workstation 17 Player until the Pro download is approved; EVE on VMware NAT, reachable from that laptop only). Windows Server 2022 Evaluation image is in EVE; **DC01 is promoted** (`horusmart.lab`, 10.10.20.10, isolated bridge network `lab-internal`). Next: `lab/windows` scripts 02–07, then OPNsense/Ubuntu/Kali/FortiGate images with Hamza. Disk allows DC01 only (no WS01). The laptop runs in lab mode (Hyper-V off), so Docker Desktop does not run there. Check clocks against UTC before runs (EVE came up 2 h fast). Notes: `lab/windows/README.md`, `docs/evidence/infra/2026-12-06_h03-eve-dc01_omar-laptop.md`.
- **New on 6 Dec:** instructor's Enterprise SRS v2.0 adopted as baseline (D-023, proposed). New tasks O-11, O-12, H-11, G-13, G-14, Y-15; contracts draft v0.2 (hostname, chain_steps, normalized_event, OpenAPI).
- **Blockers:** none. Gate 1 pack (SRS, Canvas, frozen contracts) due Sun 13 Dec (D-024).
- **Hardware:** Omar = EVE-NG + Blue LLM; Yassin = Red stack + Red LLM; Hamza = services host; Ganna = GRC/ML LLM; Ahmed = development only. No one adds hardware.
- **Next:** everyone reviews their draft SRS rows (Y-16, O-13, H-12, G-15, A-13) by 12 Dec; O-11 + O-12 (Gate 1 pack), Y-02 contract freeze, H-03 lab, A-01, A-02.

## 7. Key files

| Need | File |
|---|---|
| Status | `pm/PROGRESS.md` |
| Tasks (data) | `pm/tasks/*.yaml` → generated `pm/TASKS.md`, `pm/team/*.md` |
| Requirements + coverage (handout + SRS IDs) | `docs/requirements.yaml`, `docs/REQUIREMENTS.md` |
| Contracts | `contracts/schemas/`, `contracts/openapi.json`, `docs/integration/CONTRACTS.md`, `CONVENTIONS.md` |
| Team SRS + Canvas (Gate 1) | `docs/srs/SRS.md`, `docs/srs/BUSINESS_CANVAS.md` |
| Lab (EVE-NG, images, Windows AD kit) | `docs/lab/LAB_SETUP.md`, `docs/lab/EVE_IMAGES.md`, `lab/windows/README.md` |
| Tests/evaluation | `docs/TESTING.md` |
| Risks | `pm/RISKS.md` |

## 8. How to continue from here

1. Read section 6 and `pm/PROGRESS.md`.
2. For a task, open its block in `pm/tasks/*.yaml` (steps + acceptance criteria), its SRS feature IDs in `docs/REQUIREMENTS.md`, and the relevant section of `docs/ARCHITECTURE.md`.
3. Keep changes inside the task's scope; if a contract must change, propose a `contract-change` PR.
4. After the work: update the task's status/evidence in YAML, run `python scripts/pm/generate.py`, and add a CHANGELOG line for significant changes.
5. When unsure about a requirement, check `docs/REQUIREMENTS.md`, the handout and the SRS; if still unclear, list it as a question for the instructor — do not guess.
