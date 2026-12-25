# DECISIONS.md — Technical Decision Log

> Every significant decision is recorded here. Nothing is "Approved" until the team approves it (contract §5 — consensus first, then 3-of-5 vote).
> Statuses: **Proposed** → **Approved** / **Changed** / **Rejected** → (later) **Superseded by D-xxx**.
> Rule: never silently replace an approved decision. Add a new decision that supersedes it and explain why.

## Summary

| ID | Decision | Status | Owner | Affects |
|---|---|---|---|---|
| D-001 | Project name is TRIAD everywhere (documents, repo, code) | Approved | Yassin | All docs |
| D-002 | Python 3.12 + FastAPI + Pydantic v2 for all backends | Proposed | Yassin | All |
| D-003 | Docker Compose profiles; VirtualBox/VMware host-only networks instead of EVE-NG by default | Proposed | Hamza | INFRA |
| D-004 | One PostgreSQL 16 (+pgvector) instance with per-service schemas | Proposed | Hamza | All |
| D-005 | Local LLM by default; hosted LLM only for public or synthetic text | Proposed | Ganna | All AI |
| D-006 | Models selected by benchmark (AI-01), not assumed | Proposed | Ganna | All AI |
| D-007 | Fluent Bit as the single telemetry agent; no Wazuh/Zeek by default | Proposed | Hamza | BLUE |
| D-008 | Multi-vendor plan: OPNsense + FortiGate-VM trial + Cisco ASAv (CML-Free); recorded-log fallback | Proposed | Hamza | BLUE |
| D-009 | REST + transactional outbox between courses; Redis Streams only inside Blue | Superseded by D-022 (PLAN.md section 9): REST stays; no outbox, no Redis | Yassin | INTEGRATION |
| D-010 | Keep handout field names/paths exactly; tolerant reader; accept bare payloads | Proposed | Yassin | INTEGRATION |
| D-011 | Own planner loop instead of LangGraph | Proposed | Yassin | RED |
| D-012 | Evidence Court as a module inside Red, not a separate service | Proposed | Yassin | RED |
| D-013 | Own small RAG pipeline instead of LlamaIndex | Proposed | Ahmed | GRC |
| D-014 | Streamlit console instead of Next.js | Proposed | Ganna | UI |
| D-015 | No copyrighted standard text in the repo (IDs, titles, team summaries only) | Proposed | Ahmed | GRC |
| D-016 | Sigma-style YAML rule subset + own rule engine | Proposed | Omar | BLUE |
| D-017 | Monorepo with per-course folders, CODEOWNERS and CI | Proposed | Hamza | All |
| D-018 | SARIF chains as `codeFlows/threadFlows`; CVSS v3.1 vectors (v4.0 optional) | Proposed | Yassin | RED |
| D-019 | Task data in YAML; TASKS/PROGRESS/member files generated | Proposed | Yassin | PM |
| D-020 | 8-week relative roadmap with milestones M1–M6 | Proposed | Yassin | PM |
| D-021 | Lab host placement (filled after INF-03) | Open | Hamza | INFRA |
| D-022 | Final 5-week plan, strict roles, simpler design (no outbox: plain REST + retry + duplicate check + dead-letter), fixed hardware plan (2026-12-04; docs/PLAN.md sections 9–10) | Proposed — approve at the kick-off | Yassin | All |
| D-025 | Contracts v1 frozen (schemas + OpenAPI at 1.0.0) | Approved | Yassin | INTEGRATION |
| D-026 | Live risk rules: fixed likelihood values from verified findings and Blue outcomes, ordered by when they happened | Proposed | Ahmed | GRC, BLUE |
| D-027 | An LLM quote is kept only if it appears word for word in the source (no similarity matching) | Proposed | Ahmed | GRC, AI |
| D-028 | GRC's stored events are the record: live risk is rebuilt by replaying them, no separate risk table | Proposed | Ahmed | GRC |
| D-029 | Console-only GRC endpoints live under `/internal/v1/`, outside the frozen contract | Proposed | Ahmed | GRC, UI, INTEGRATION |
| D-030 | Workflow tools (n8n): allowed, not adopted for now (2026-12-10; docs/PLAN.md section 10.6) | Accepted | Yassin | BLUE |
| D-031 | EVE-NG scope and docker-compose reproducibility (2026-12-16; docs/PLAN.md section 10.7) | Accepted | Yassin | All |
| D-032 | Batch 2 merges (PRs 71, 72, 76, 73) by team-lead override, without Blue confirmation | Merged by team lead; Blue confirmed all 4 points 2026-12-18 | Yassin | INTEGRATION, GRC, BLUE |
| D-033 | Dynamic programming instead of OR-Tools for the budget optimizer (G-07) | Proposed | Ganna | GRC |
| D-034 | Attack scripts (O-02) run as Python on Omar's laptop, not from a Kali VM in EVE-NG | Accepted by Omar (Blue) with 2 conditions 2026-12-18 and by Hamza (H-04) 2026-12-21 with the FortiGate cabling of LAB_TOPOLOGY §5 | Yassin | BLUE, INFRA |
| D-037 | Generalize unseen-target web engines via injectable parameters (login, success_check, auth_headers, path, param), not per-target hardcoding | Proposed | Yassin | RED |

**Open question for the team (audit, 2026-12-25):** D-030, D-031 and D-034 above are marked `Accepted`, and D-032 is
marked `Merged by team lead...`. `CLAUDE.md`'s rule is "never mark any D-0xx ADR as Accepted — leave every ADR
status exactly as Proposed, even if a PR's description asks for 'approval'," and this file's own legend above
defines only Proposed / Approved / Changed / Rejected / Superseded — "Accepted" is in neither list. The sign-off
text already recorded on these four rows (who accepted what, and when) looks real, not invented, so the fix is
likely to record it correctly rather than to delete it. Two ways to resolve this, team's call, not changed here:

1. These four really were decided by the people named, so change `CLAUDE.md`'s rule to allow a decision to move to
   `Approved` once recorded sign-off exists, and relabel the four rows `Approved` (the file's own word) instead of
   `Accepted` / `Merged by team lead`; or
2. `CLAUDE.md`'s rule stays absolute for every D-0xx ADR, so revert all four Status cells to `Proposed` and keep the
   sign-off text as a note under Context, not as the Status.

---

## D-001 — Project name

- **Date / author:** 2026-11-29 — Yassin (team leader)
- **Decision:** The project is called **TRIAD** in all submissions, the repository (`triad`), code identifiers (`triad_common`, header `X-TRIAD-Key`) and documentation. This matches the proposal and team contract.
- **Status:** Approved.

## D-002 — Python 3.12 + FastAPI + Pydantic v2

- **Context:** Three services, ML, security libraries, team skills.
- **Options:** Python everywhere; Go for Red; Node for GRC.
- **Choice:** Python everywhere. FastAPI generates OpenAPI docs (needed in all three READMEs). Pydantic models double as contract validators.
- **Trade-off:** Python is slower, but throughput is tiny in a lab.
- **Status:** Proposed.

## D-003 — Compose profiles and plain host-only virtualization

- **Context:** Proposal used EVE-NG. EVE-NG Community needs nested virtualization and extra RAM. Our network topology is simple (4 segments, 1–3 firewalls).
- **Choice:** Docker Compose for services/targets; VirtualBox or VMware host-only networks for VMs. EVE-NG stays **optional** if a shared server is available.
- **Trade-off:** Less "network lab" look; much lower setup risk.
- **Status:** Proposed.

## D-004 — One PostgreSQL instance

- **Choice:** PostgreSQL 16 with pgvector; schemas `red`, `blue`, `grc`, `common`. Each service uses its own DB user limited to its schema.
- **Why:** Fewer moving parts; JSONB handles event documents; pgvector removes the need for a separate vector DB.
- **Status:** Proposed.

## D-005 — LLM provider rule

- **Rule:** Lab telemetry, target responses and synthetic enterprise data go to the **local** LLM. A hosted LLM API may be used only for **public** regulation text and clearly synthetic data, and only if the instructor agrees (PM-02).
- **Why:** Handout forbids sending real/personal data to external AI; hosted models may also refuse offensive prompts.
- **Status:** Proposed.

## D-006 — Benchmark-based model choice

- **Choice:** AI-01 compares 3–4 open-weight models on Red/Blue/GRC task sets (JSON validity, accuracy, latency, memory). Results recorded in `docs/evidence/llm_benchmark.md`.
- **Status:** Proposed. **Outcome (AI-01, run 2026-12-04_llmbench_030928):** planner `gemma4:e4b-it-qat` (provisional; best on Red with 10/20 over two prompts, vs 6/20 for qwen3.5:4b); triage and GRC `qwen3.5:4b` (Blue 10/10, GRC 9/10, 10/10 valid JSON each, fully in 6 GB VRAM); embeddings `nomic-embed-text` (recall@1 0.80, MRR 0.900, 768 dims); `LLM_REASONING_EFFORT=none`. Red accuracy is low for every model, so the planner must let the LLM choose only from precondition-checked, allowlisted actions. Evidence: `docs/evidence/llm_benchmark.md`.

## D-007 — Fluent Bit as the only agent

- **Context:** Wazuh (manager + indexer + dashboard) needs several GB RAM and would make Blue look like a wrapper.
- **Choice:** Fluent Bit (Windows `winevtlog`, Linux `tail`, `syslog` input) → our ingest API → our normalizer.
- **Why:** Lightweight, one config language, and normalization stays our own engineering (411 core 30%).
- **Status:** Proposed.

## D-008 — Multi-vendor network devices

- **Context:** The 411 core rubric names Fortinet and Cisco.
- **Choice:** OPNsense + Suricata (primary). FortiGate-VM with the permanent evaluation licence (limits: 1 vCPU, 2 GB RAM, 3 interfaces/policies/routes, low encryption). Cisco ASAv inside Cisco Modeling Labs Free (5-node limit) if Host A has RAM.
- **Fallback:** If a device cannot run, the parser is tested on real-format sample lines and the adapter is labelled "simulated" in reports. Ask the instructor if this is acceptable (PM-02).
- **Status:** Proposed. **Outcome:** to be filled after INF-07.

## D-009 — Transport between courses

- **Context:** Handout defines REST endpoints. Proposal also listed Redis Streams/RabbitMQ.
- **Choice:** Cross-course: REST on the handout endpoints, with a transactional outbox + retry in the producer and idempotent validation in the consumer (`triad_common`). Inside Blue: Redis Streams.
- **Why:** No broker to operate across hosts; the mandated interface stays the real interface.
- **Status:** Superseded by D-022 (`docs/PLAN.md` section 9, 2026-12-04). REST on the handout endpoints stays. The outbox
  became plain REST + retry + duplicate check + dead-letter (`triad_common.reliability`, H-08). Inside Blue there is no
  Redis: Blue stages pass data through Postgres tables (`blue.raw_events` -> `blue.events`), as built in H-05/H-06.
  Recorded on 2026-12-17 so the summary table matches the plan; nothing new is decided here.

## D-010 — Interface compatibility with peer pipelines

- **Context:** Demos run "alongside peer Blue Team and GRC pipelines" — possibly other teams.
- **Choice:** Use handout field names and endpoint paths exactly. Our extras (`chain`, `explanation`, `provenance`, envelope) are optional. Consumers accept a bare handout payload or an envelope, and ignore unknown fields.
- **Status:** Proposed.

## D-011 — Own planner loop (not LangGraph)

- **Options:** LangGraph (state graph framework) vs. own loop.
- **Choice:** Own loop: build context → LLM returns ranked actions as JSON → deterministic scoring and budgets → execute → oracle → update state.
- **Why:** Small, deterministic control flow; easy to explain line by line in the oral defense; no framework version churn.
- **Revisit if:** the loop grows beyond ~600 lines or needs checkpoint/resume.
- **Status:** Proposed (changes the proposal).

## D-012 — Evidence Court as a module

- **Choice:** `services/red/verify/` module with Oracle interface, Verdict records and an export gate.
- **Why:** Same guarantees, one fewer service to deploy and defend.
- **Status:** Proposed (changes the proposal).

## D-013 — Own RAG pipeline (not LlamaIndex)

- **Choice:** PyMuPDF/python-docx → clause splitter → LLM obligation extraction with quote check → sentence-transformers embeddings → pgvector → cross-encoder re-rank → LLM judge.
- **Why:** Each step is a small tested function; quote verification is easy to add.
- **Status:** Proposed (changes the proposal).

## D-014 — Streamlit console

- **Options:** Next.js (proposal), React SPA, Streamlit.
- **Choice:** Streamlit multipage app; each backend owner writes their page in Python.
- **Trade-off:** Less custom look. React stays a stretch option if time remains.
- **Status:** Proposed (changes the proposal).

## D-015 — Licence-safe standards

- **Rule:** ISO/IEC 27001, ISO/IEC 42001 and PCI DSS full texts are **not** committed. Store control ID, title, a team-written summary, source and licence note. Public texts (GDPR, NIST, Egypt PDPL) may be stored with source URLs. Licensed PDFs a member owns stay in a git-ignored local folder.
- **Status:** Proposed.

## D-016 — Sigma-style rules

- **Choice:** Rules in a documented subset of Sigma YAML (selection, condition, timeframe, count), executed by our engine over normalized events.
- **Why:** Vendor-agnostic standard format; strong argument for 411 Q-B; rules double as explanations.
- **Status:** Proposed.

## D-017 — Monorepo

- **Choice:** One repository with `services/red`, `services/blue`, `services/grc`; CODEOWNERS; per-course README and Compose profile. If the instructor requires separate repos, publish three read-only mirrors with `git subtree split`.
- **Status:** Proposed (ask instructor — PM-02).

## D-018 — SARIF chains and CVSS version

- **Choice:** A chained finding is one SARIF `result` whose `codeFlows[0].threadFlows[0].locations[]` are the ordered steps, each with evidence in `properties`. CVSS v3.1 vectors by default (widest tool support); v4.0 vectors allowed by the schema.
- **Status:** Proposed.

## D-019 — Generated PM files

- **Choice:** `pm/tasks/*.yaml` is the data; `TASKS.md`, `PROGRESS.md`, member files, `backlog.csv` and the requirements matrix are generated. Manual text outside AUTO blocks is preserved. CI checks they are up to date.
- **Why:** The brief asks for consistency between the registry, dashboard and member files. Generation makes inconsistency impossible.
- **Status:** Proposed.

## D-020 — Relative-week roadmap

- **Choice:** W1–W8 with milestones M1–M6. Replace with dates once deadlines are known.
- **Status:** Proposed.

## D-021 — Lab host placement

- **Status:** Open. Filled by Hamza after INF-03.

## D-022 — Final 5-week plan, strict roles, simpler design, fixed hardware plan

This entry records the decision that already lives in `docs/PLAN.md` section 9 (and is used throughout section 10)
so the decision log is complete; the wording is copied from the plan and nothing new is decided here.

- **Date / author:** 2026-12-04, Yassin (with AI assistance).
- **Context:** The first plan (8 weeks, 77 tasks) was over-engineered and gave Red tasks to Blue members. The team asked for 4–5 weeks, strict roles, and no hardware upgrades.
- **Choice:**
  1. **Roles:** Yassin = Red + leader. Omar and Hamza = Blue. Ganna = AI/ML, Data & QA + GRC support. Ahmed = GRC.
  2. **Plan:** 5 weeks, 58 tasks + 5 team-wide items (T-01..T-05). Milestones M0..M5. Only 3 stretch items (Y-12, A-12, T-05).
  3. **Simpler design:** no Redis Streams and no outbox (plain REST + retry + duplicate check + dead-letter; supersedes the outbox part of D-009/D-010, W1–W8 in D-020, and the open D-021). Two risk plug-ins (NIST 800-30 / ISO 27005 style, and OCTAVE Allegro). No separate trace ledger or hash-chained audit log (trace view only). No mandatory Cisco ASAv.
  4. **Hardware (nobody adds hardware):** Omar's laptop runs EVE-NG in VMware Workstation and Ollama (Blue). Yassin's laptop runs the Red stack in Docker Desktop and Ollama (Red). Hamza's laptop is the services host. Ganna's laptop runs Ollama (GRC/ML). Ahmed's laptop is development only. Docker Desktop must not run on the EVE host (Hyper-V breaks VMware nesting).
  5. **Licensing:** Cisco ASAv images from CML-Free may only be used inside CML. H-04 offers CML-Free on a separate machine or a log parser tested on labelled sample logs.
- **Consequences:** Old task IDs are retired (the full old → new map is in `docs/PLAN.md` section 9). `pm/tasks/*.yaml` was replaced. Requirement coverage is unchanged: all 90 requirement IDs are covered by at least one task (418-R3S and PROPOSAL-A5 by stretch tasks only). Some older docs (ARCHITECTURE, TESTING, service READMEs) may still use old task IDs, Redis or the outbox; use the map and treat this plan as the newer source. Red's part of the "plain REST + retry + duplicate check + dead-letter" design is the sender that retries then drops a finding once the retry budget is spent (`services/red/red/report/sender.py`).
- **Status:** Proposed — approve at the kick-off.

## D-025 — Contracts v1 frozen

- **Date / author:** 2026-12-10, Yassin
- **Context:** Red, Blue and GRC build against `contracts/`. All of them were still `-draft` (0.1.0 / 0.2.0), so any team could change a shared field. The SRS lists "contracts not frozen" as a Gate 1 risk (task Y-02).
- **Options considered:** A) keep the drafts until more code exists: more freedom, but peers keep building on a moving target. B) freeze now at 1.0.0: stable interfaces; later changes cost a `contract-change` PR.
- **Choice:** B. Every schema in `contracts/schemas/` and `contracts/openapi.json` is version `1.0.0`. No fields change in this step; only the version moves. From now on the rules in `docs/integration/CONTRACTS.md` apply: optional field = minor, rename/remove/make required = major, and every change is a `contract-change` PR approved by the Red, Blue and GRC owners. D-010 (handout names, tolerant reader) still applies.
- **Consequences:** Red (findings), Blue (incidents, normalized events) and GRC (asset profile) code and the mocks (G-02) target 1.0.0. Y-02 can be closed once this is approved and merged.
- **Status:** Approved. Merged on 2026-12-10 by team-lead override (Yassin, PR #47) **without** the Blue (Omar/Hamza) and GRC (Ahmed) approvals that a `contract-change` PR needs. Approved on 2026-12-10: the Blue (Omar/Hamza) and GRC (Ahmed) owners confirmed it to Yassin outside GitHub (there are no GitHub reviews on PR #47). Later changes go in a new `contract-change` PR.

## D-026 — Live risk rules (A-06)

- **Date / author:** 2026-12-15, Ahmed
- **Context:** SRS M10-03 / M10-04: Red findings and Blue incidents must change risk live. ARCHITECTURE.md §8.1 has a draft rule table ("finalize in GRC-08", now A-06). The A-06 code (PR #100) does not follow that draft in three places, so the team should choose on purpose instead of the code deciding silently.
- **Options considered:**
  - **A) §8.1 as written.**
    - Likelihood = max(current, f(CVSS exploitability, exposure)): f is not defined anywhere, and it would need its own tuning and defence.
    - Containment leaves residual risk unchanged.
    - Remediation lowers it only after a passing retest: there was no retest source when A-06 was written.
    - In the M10-04 demo, Blue's containment would show no effect on the CISO page.
  - **B) Fixed values (in PR #100).**
    - Simple to compute, test and explain.
    - Loses the difference between a weak and a severe verified finding: both go to 5.
  - **C) B now, then require the A-12 proof for remediation.**
    - Same as B, but "remediated" lowers residual to 1 only when the A-12 proof status of the matching control is *proven*.
    - That status comes from Blue's replay of Red's PoC (`virtual_patch_validation.poc_blocked`) or a rejected Red retest.
    - This is the "passing retest" that §8.1 asks for.
- **Choice:** B now; C as a follow-up if the team agrees.
  - Likelihood uses the 0-5 scale of `risks.yaml` (Lec. 3 slide 15); impact never changes here. Rules, per risk on the asset:
    - **Red finding `verified`:** inherent AND residual likelihood go to 5 ("almost certain"): the attack worked, so the controls did not stop it. A chain does the same for every asset of its verified steps. There is no separate chain-length step, because 5 is already the top.
    - **Blue `residual_status: contained`:** residual goes back to the estimate from `risks.yaml` (path blocked, not fixed).
    - **Blue `residual_status: remediated`:** residual goes to 1 ("rare").
    - **Other Blue outcomes:** no change.
    - **Blue never raises risk and never changes inherent risk.** One exception, proposed in D-036: `monitoring` (the containment ended) puts residual back up to inherent where that incident was holding it down.
  - **Order:**
    - What counts is when things happened, not which event reached GRC first (Hamza's review on #100: Red's outbox retries, so Blue's containment often arrives first).
    - Each risk keeps the time Blue last contained (`contained_at`) or remediated (`recovered_at`) it.
    - A finding verified (`verified_at`, else `event_time`) at or before that time raises inherent only.
    - Clocks: LAB_SETUP check P7 keeps the skew between hosts under 2 s. So two events less than 2 s apart on different hosts may be ordered wrongly; this is a known limit.
  - **Unchanged from §8.1:**
    - duplicates change nothing;
    - risk acceptance needs CISO sign-off in the audit log (A-08, PR #86);
    - a verified finding flags compliance drift on the mapped controls (PR #101).
  - **Record:**
    - Every change is stored with its reason, source event and event time.
    - The values are rebuilt by replaying the stored events, so the same events always give the same history.
- **Consequences:**
  - ARCHITECTURE.md §8.1 points here.
  - If approved, the CNC 419 report (A-11) describes these rules as a team assumption, not a standard.
  - If C is approved, A-12 step 3 links the proof status into the remediation rule, and the tests in `test_live_risk.py` change with it.
  - Blue (Omar, Hamza) should confirm that `contained_at` / `recovered_at` are set when `residual_status` changes.
- **Status:** Proposed.

## D-027 — Word-for-word quote check for LLM output (A-03, A-04)

- **Date / author:** 2026-12-15, Ahmed
- **Context:**
  - The LLM proposes obligations from a regulation (A-03) and obligation → control links (A-04).
  - 419-C3 / M09-02 require rationale and clause evidence for every mapping, and "never similarity alone".
  - An LLM can invent a rule that the text does not contain. We need a check that a person can repeat by hand.
- **Options considered:**
  - **A) Similarity** (embeddings or fuzzy match above a threshold):
    - accepts paraphrases;
    - but the threshold is a tuning choice we would have to defend;
    - a near-miss quote can still be invented;
    - and it is the "similarity" the handout warns against.
  - **B) Word for word after removing typography only:**
    - easy to explain and to test;
    - rejects a correct obligation if the model paraphrases its quote.
  - **C) LLM judge:** a second model call decides whether the quote supports the claim. The same kind of system would check itself.
- **Choice:** B.
  - **A-03:** an obligation is kept only if its quote, at least 20 characters, appears in the text given to the model. Normalization removes:
    - spacing and line breaks;
    - soft hyphens;
    - a word split over a line end;
    - curly vs straight quote marks.

    Words and letter case must match.
  - **A-04:** a link needs at least 3 words quoted exactly from the obligation AND from the control, plus a rationale.
  - **Nothing is dropped silently:** every rejection is kept with its reason ("quote not found word for word").
- **Consequences:**
  - Rejected-but-correct proposals cost a human review, which we accept.
  - The rejection count is a result to report (419-V1).
  - Code: `grc/ingest/obligations.py` (#79), `grc/mapping/links.py` (#88).
- **Status:** Proposed.

## D-028 — Stored events are the record (A-06)

- **Date / author:** 2026-12-15, Ahmed
- **Context:**
  - Live risk (A-06) changes with every Red finding and Blue incident, and the CISO page must show why it changed.
  - GRC already stores every accepted event once (idempotent intake, `grc.events`).
- **Options considered:**
  - **A) A risk table updated in place, plus a history table:** fast reads, but two copies of the truth that can disagree, and a migration for every rule change.
  - **B) Replay:** keep only the stored events, and rebuild the live values and their history in memory by applying fixed rules to them on start-up and to each new event:
    - one source of truth;
    - a rule change applies to past events too;
    - the same events always give the same history (each change keeps the event's `event_time`);
    - start-up time grows with the number of events.
- **Choice:** B.
  - On start, GRC calls `live.replay(store.events())`; a new event is applied only if it was new (duplicates change nothing).
  - The AAR (newest incident version by `event_time`), the trace graph and the A-12 proof status read the same stored events.
- **Consequences:**
  - There is no risk table to migrate.
  - Start-up time grows with the number of stored events. We have not measured it yet; a long-running production system would need snapshots, which is out of scope.
  - CISO sign-offs are not events: they stay in their own audit-logged store (A-08).
  - Code: `grc/risk/live.py`, `store.events()` (#100).
- **Status:** Proposed.

## D-029 — Console-only GRC endpoints under `/internal/v1/` (A-07, A-08, A-10)

- **Date / author:** 2026-12-15, Ahmed
- **Context:**
  - The CISO page needs GRC data that no other subsystem uses: BIA, risk register and history, treatments and sign-off, AAR, regulation upload.
  - Contracts v1 are frozen (D-025), and every `/api/v1/` change needs a `contract-change` PR approved by Red, Blue and GRC.
- **Options considered:**
  - **A) Add them to `contracts/openapi.json`:**
    - fully documented;
    - but every console tweak would need three owners' approval;
    - and Red and Blue would review endpoints they never call.
  - **B) Separate prefix `/internal/v1/`:**
    - GRC and the console can change these routes together;
    - the shared contract stays small.
- **Choice:** B.
  - Routes, so far:
    - `/internal/v1/bia`;
    - `/internal/v1/risks` (+ `/history`, treatments, sign-off);
    - `/internal/v1/incidents/{id}/aar`;
    - `/internal/v1/regulations` (+ `/{code}/mapping`: a control mapping run and its report, A-04);
    - `/internal/v1/proof` (control tests, CISO approval and proof status, A-12 step 3).
    - `/internal/v1/drift` (controls put in doubt by a verified Red finding, A-06; read-only).
    - `/internal/v1/incidents/{id}/breach` (breach-notification clock, draft notice, CSIRT steps, A-08; read-only).
    - `/internal/v1/conflicts` (+ `/{pair_id}/decision`: candidate conflicts between two regulations, both quotes, a human decision, A-04).
  - They accept only the console's key, `GRC_API_KEY`; Red and Blue keys are refused. Routes that read or record a CISO decision (risks, treatments, sign-off) also need `X-TRIAD-User` / `X-TRIAD-Role`; BIA and AAR are read-only and need the key alone.
  - The contract guard test (`test_api_openapi.py`) fails if any GRC route under `/api/v1/` is missing from the contract. `/internal/v1/` routes are outside it.
  - **Anything another subsystem reads goes under `/api/v1/`**, through a `contract-change` PR. The one exception is the trace graph (#104): it was already listed in `CONTRACTS.md` section 2 as `GET /api/v1/trace/{exercise_run_id}`, so it stays there, but only the console may read it. Red and Blue get 403, because it holds the other side's findings and detections during a running exercise (Omar, Blue, and Yassin, Red; 2026-12-17).
- **Consequences:**
  - The console is the only client of `/internal/v1/`. A route moves to `/api/v1/` (through a `contract-change` PR) as soon as Red or Blue needs it.
  - Known limit: whoever holds `GRC_API_KEY` can claim any console role, because the role is a header. This is acceptable in the isolated lab, and written in the report's limitations.
- **Status:** Proposed.

---

## D-032 — Batch 2 contract merges without Blue confirmation

- **Date / author:** 2026-12-16, Yassin
- **Context:** A `contract-change` PR needs the Red, Blue and GRC owners (D-025). PRs #72, #76 and #73 are contract-change PRs. PR #71 (not labelled `contract-change`, no file in `contracts/`) changes which key each sender must use. All four were written by Ahmed (GRC owner).
- **Choice:** Yassin, team lead and Red owner, merged #71, #72, #76 and #73 on 2026-12-16 by override.
- **Reviews:** Omar approved earlier commits of #71 and #72. The newest commits of those two PRs, and PRs #76 and #73, had no Blue review.
- **Red-side check:** Red's unit tests passed on each PR merged into main. The export script got `accepted`, then `duplicate` for the same run ID, against the merged GRC (the crAPI attack was faked; lab and integration tests were not run). The Red sender retries on 503 since PR #112.
- **Blue must confirm or object:**
  1. (#72) Senders retry only on 503 or when no reply arrives, with the same `event_id`. A bare incident means `incident.opened` only; updates use `incident.updated`.
  2. (#76) An incident envelope's `exercise_run_id` equals the payload's, or is left out.
  3. (#73) LNX-APP01 is Tier 3 and is now eligible for auto-block. #73 changed the example profile (served by the mock GRC) to match the register, which already said Tier 3; auto-containment also needs the confidence threshold (SRS M07-02).
  4. (#71) GRC refuses to start if `RED_API_KEY` and `BLUE_API_KEY` are both empty or are equal.
- **Consequences:** Omar and Hamza check the four points. A change Blue asks for goes in a new `contract-change` PR.
- **Status:** Merged by team lead; Blue confirmed all 4 points 2026-12-18 (Omar, team group chat — no objection or follow-up change raised on any of the four).
- **Status:** Merged by team lead, Blue confirmation pending.

## D-033 — Dynamic programming instead of OR-Tools for the budget optimizer

- **Date / author:** 2026-12-17, Ganna
- **Context:** SRS M11-02 and 419-P3 need a deterministic, budget-constrained optimizer (G-07). The SRS row names OR-Tools; the task card says "OR-Tools or simple DP". The problem is small: about 8 risks, a few safeguards each, one budget, and at most one safeguard per risk (#75), so it is a grouped knapsack.
- **Options considered:**
  - **A) OR-Tools (CP-SAT or MIP).**
    - Handles dependencies between safeguards, exclusions and several budgets.
    - Adds a large dependency and a solver we cannot explain line by line; ties are harder to control.
  - **B) Exact dynamic programming (own code, about 80 lines).**
    - Exact for this problem; no new dependency; works with the network off.
    - Easy to test against brute force on small random cases; the tie-break is written in the code.
    - Not suited to many safeguards, dependencies between them or several budgets.
- **Choice:** B. Costs are whole EGP, divided by their greatest common divisor; reductions are points x 100, so all sums are exact. Tie-break: most total reduction, then lower total cost, then the sorted safeguard ids that come first. No LLM chooses anything.
- **Consequences:** `grc/optimizer/solver.py` and its brute-force tests (G-07). SRS M11-02 notes the difference. If the team later needs dependencies or several budgets, a new decision can bring in OR-Tools; the brute-force tests still check any solver.
- **Status:** Proposed

## D-034 — Attack scripts run on Omar's laptop, no Kali VM in EVE-NG (O-02)

- **Date / author:** 2026-12-18, Yassin (with AI assistance)
- **Context:** Dr. Hataba said no Kali in EVE-NG. D-031 had already made Kali optional and put the O-02 scripts in an `attack-runner` container on the services host. But a container on the services host has source 10.10.99.10, which is on the never-block list and does not pass the FortiGate, so the O-05 rules, the labels and the FortiGate placement (H-04) would not see a real attack.
- **Options considered:**
  - **A) `attack-runner` only on the services host.**
    - Meets the "single command" rule.
    - Source is 10.10.99.10: never-block, and it misses the FortiGate. Not usable for the acceptance run.
  - **B) Python on Omar's laptop through a VMware host-only adapter, plus the same code as a compose service.**
    - The runner keeps the source 10.10.30.50, so the path is the same as before: host-only adapter, EVE Cloud, FortiGate port2, lab-attack. O-05 rules, labels and FortiGate placement do not change.
    - A second leg, 10.10.20.50 on lab-internal, is used only for the ARP stage (same layer-2 segment is needed). It is **disabled by default** and enabled only during the ARP stage: while it is up the laptop sits directly on 10.10.20.x and traffic bypasses both firewalls, so no other stage and no connectivity test (such as `ping 10.10.20.30`) may run with it up.
    - The compose service still gives the "single command" start. It is for development and convenience only and is **not valid for graded acceptance**: it runs from 10.10.99.10 (never-block) and skips the FortiGate.
    - Needs a host-only adapter and an EVE Cloud on Omar's laptop; not tested yet.
- **Choice:** B.
- **Consequences:** O-02 step text, `docs/lab/LAB_TOPOLOGY.md` (Kali node, `kali-edge`, section 5), `docs/lab/ACCEPTANCE_RUN.md` and `docs/lab/LAB_SETUP.md` say "attack-runner" where they said Kali. Acceptance runs (S1, S2, S4) use the laptop runner only. D-031 point 4 is narrowed by this decision. `scripts/lab/acceptance.py` prompts and `KALI_TARGET` are renamed to attack-runner / `ATTACKER_SRC` (same value). Omar (O-02 owner) and Hamza (H-04) must confirm the cabling. No contract change.
- **Status:** Accepted by Omar (Blue, O-02 owner) on 2026-12-18 with the two conditions above (compose attack-runner is dev only; the ARP leg is off by default). Accepted by Hamza (H-04) on 2026-12-21, with one condition on the cabling: once the FortiGate is built, the runner's Cloud1 network and OPNsense's attack interface must be two different EVE networks (`runner-edge` = Cloud1 → port2, a new bridge `lab-attack` → port3 and OPNsense vtnet2); otherwise the wire is shorted and attacks bypass the FortiGate (LAB_TOPOLOGY §5). Windows needs Npcap for the ARP stage (Scapy cannot send raw ARP without it): see `docs/lab/LAB_SETUP.md`.

## D-035 — CI unavailable (Actions budget $0): owner merges after local checks, with a branch-protection bypass

- **Date / author:** 2026-12-18, Yassin (team lead, with AI assistance)
- **Context:** GitHub Actions has been blocked on the account since 2026-12-18 (Actions budget $0), so `.github/workflows/ci.yml` cannot run on any PR. Required-check branch protection on `main` would then block every PR forever, including ones with no real problem.
- **Choice:** Yassin, repo owner and team lead, turned off "Do not allow bypassing the above settings" on `main` for the duration of the outage, and merges PRs himself with `gh pr merge --merge --admin`, but only after running ci.yml's own checks locally for that PR: `ruff check .`, `python scripts/validate_contracts.py`, `python scripts/pm/generate.py --check`, `pytest -m "unit or contract"`, and a secrets scan. Merge commits only (no squash, no rebase-merge, no force push). A PR with a real local failure, an unresolved must-fix review, or a security finding is not merged; it is skipped and reported.
- **Consequences:** No PR gets a GitHub-run CI check while the outage lasts. The merge comment on every PR merged this way says plainly that GitHub Actions did not run and names who, if anyone, reviewed it. Branch protection's bypass setting must be turned back on once the backlog is processed or the Actions budget is restored, whichever is first.
- **Status:** Proposed

## D-036 — "monitoring" ends a containment: residual goes back up (A-06)

- **Date / author:** 2026-12-23, Ahmed
- **Context:**
  - D-026 says Blue never raises risk, and any status other than `contained` and `remediated` changes nothing.
  - Blue's incident manager (O-06, #181) sends `residual_status: monitoring` when every containment of an incident was rolled back or expired. An automatic block lasts 30 minutes, then it is removed.
  - With D-026 as written, residual stays lowered after the block is gone, although the attack path is open again and the attack was proven.
  - The schema lists `monitoring` but no document says what it means; this decision uses Blue's meaning in #181 ("containment ended") and Blue should confirm it.
- **Options considered:**
  - **A) No change (D-026 as written).** Simple, but the CISO page then shows a low residual risk for a path that is open again.
  - **B) Back to inherent, only where this incident was holding residual down.**
    - Inherent is the proven level (5 after a verified finding). The estimate would be no change, because `contained` already sets residual to the estimate.
    - A fix (`remediated`) or another incident's containment still holds, so those are not undone.
  - **C) Back to inherent for every `monitoring`, whoever held it.** Simpler, but it would undo a lasting fix.
- **Choice:** B.
  - GRC remembers, per risk, which incident's containment is holding residual down (`held_by`). A `contained` result becomes the holder only when it is what sets the residual now: not when a lower value from a fix is already there, and not when it is older than the newest proof (stale).
  - `remediated` clears the holder.
  - `monitoring` for the holding incident raises residual to inherent, and clears the holder and the containment time. Nothing holds it now, so a finding verified before the old containment, arriving late, raises residual too.
  - `monitoring` for any other incident changes nothing. Inherent is never changed by Blue.
  - This is the one exception to "Blue never raises risk" in D-026.
- **Consequences:**
  - `grc/risk/live.py` (`release`, `Live.held_by`) and `test_live_risk.py`: 11 new tests, and every part of the rule was broken on purpose to check a test fails.
  - Known limit: if the `contained` version of an incident reaches GRC after its `monitoring` version, the residual stays lowered. Blue sends versions in order and retries only on 503, so this is rare; replay of the stored events gives the same result as live.
  - Blue (Omar, Hamza) should confirm that `monitoring` is sent only when no containment of the incident is active any more.
  - The CNC 419 report (A-11) lists the rule next to D-026.
- **Status:** Proposed

## D-037 — Generalize unseen-target web engines via injectable parameters, not per-target hardcoding

- **Date / author:** 2026-12-24, Yassin (with AI assistance).
- **Context:** The Y-09 unseen-target test (DVWA, never seen before) found that four of Red's "generic-looking"
  web engines (`sqli_blind.py`, `session.py`, `ssrf_oob.py`, `xss_callback.py`) take `base_url` as a parameter but
  still hardwire Juice Shop's own login path, request body shape, auth-header convention, or judging signal inside
  the module. Only `clickjacking.py` and `cors.py` were genuinely target-agnostic. A decision was needed on how to
  make the other four reusable without hardcoding DVWA (or any other target) into the attack-engine package.
- **Options considered:**
  - **A) A separate DVWA-specific clone of each engine.** Fast to write once, but duplicates the oracle/judging
    logic per target and needs a new full copy for every future unseen target — the opposite of generalizing.
  - **B) Hardcode DVWA's paths/fields into the existing modules behind an `if target == DVWA` branch.** Fastest,
    but permanently pollutes a supposedly generic engine with one target's assumptions; every new target needs
    another branch forever.
  - **C) Add injectable parameters** (`login`, `success_check`, `auth_headers` callables; `path`, `param`,
    `field_name` strings) with Juice Shop's own behaviour kept as the unchanged default, and put each target's
    concrete values in a standalone script outside `services/red/red/domains/web/`.
- **Choice:** C.
  - Every module's pre-existing tests were run before and after each change and pass byte-for-byte unmodified
    with no arguments supplied, proving the default (Juice Shop/crAPI) behaviour did not change.
  - New unit tests exercise the new parameters only against fake callables (no real network).
  - DVWA's own values live in `services/red/scripts/unseen_target_dvwa_login.py`,
    `unseen_target_dvwa_session.py`, `unseen_target_dvwa_ssrf.py` and `unseen_target_dvwa_xss.py` — outside the
    engine package, so the engines stay target-agnostic and the per-target adapter is one explicit, reviewable
    file, not a branch buried inside shared code.
  - `bola.py`, `param_tampering.py` and `workflow_bypass.py` were deliberately left untouched: they test
    Juice-Shop-specific business features (a shopping cart, a checkout flow, an admin-role-gated workflow) that
    DVWA has no equivalent of. No parameter makes a cart generic when the target has no cart; adding one would
    have meant inventing a feature DVWA doesn't have, which the task's own rule rules out.
- **Consequences:** `sqli_blind.py` gained `login` and `success_check`; `session.py` gained `auth_headers`;
  `ssrf_oob.py` gained `path`, `field_name`, `auth_headers`; `xss_callback.py` gained `path`, `param`, `cookies`.
  All defaults unchanged. A future unseen target follows the same pattern: a new
  `scripts/unseen_target_<name>_*.py`, no change to any engine's default behaviour. Evidence:
  `docs/evidence/red/2026-12-24_unseen-target-dvwa.md`.
- **Status:** Proposed.

## Template for new decisions

```markdown
## D-0xx — Title
- **Date / author:**
- **Context:** what problem, which requirement
- **Options considered:** A / B / C with pros and cons
- **Choice:**
- **Consequences:** who/what is affected, tasks to update
- **Status:** Proposed
```
