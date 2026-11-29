# ANALYSIS.md — Requirements and Proposal Analysis

> Status: **Draft for team review** (2026-11-29). Sources: official capstone handout (primary), TRIAD proposal, team contract, five individual backgrounds.
> Legend: **[Confirmed]** = stated in the handout or our documents. **[Assumption]** = our guess, needs checking. **[Recommendation]** = our advice.

## 1. What the handout actually asks for

### 1.1 Structure

| Item | Status | Grading |
|---|---|---|
| CNC 418 Red Team project | **Mandatory** | 100 points, own rubric |
| CNC 411 Blue Team project | **Mandatory** | 100 points, own rubric |
| CNC 419 GRC project | **Mandatory** | 100 points, own rubric |
| Integrated Red–Blue–GRC Bonus | **Optional** bonus | Own bonus rubric; never replaces course requirements |

**[Confirmed]** Each course keeps its own report (8–10 pages), narrated video (3–5 min), GitHub repository, and 5–7 minute live presentation with oral defense. That means **three reports, three videos, three live demos** — plus the bonus evidence.

**[Confirmed]** Every student must be able to explain and defend **any** part of the code in **every** course.

### 1.2 The four rubrics have the same shape

| Dimension | 418 | 411 | 419 |
|---|---|---|---|
| Core Domain Engineering | 30% — four offensive domains | 30% — vendor-agnostic normalization (Fortinet/Cisco + Windows/AD + Linux) | 30% — RAG ingestion, mapping engine, pluggable ISRM |
| AI Intelligence, Automation & Guardrails | 20% — payloads, chains, PoC verification, allowlist | 20% — ML + LLM triage, explainability, confusion matrix, SOAR, self-DoS safeguards | 20% — optimizer, BIA math, AARs, CISO sign-off |
| Cross-Course Interoperability | 20% | 20% | 20% |
| Live Purple Demo & Oral Defense | 15% | 15% | 15% |
| Report & GitHub | 15% | 15% | 15% |

**Key insight:** 20% of *every* course grade is interoperability. Integration is not only a bonus topic — it is 60 points across the three courses. This is why the plan builds the integration path in week 2 (walking skeleton).

### 1.3 Graded challenges (not optional) vs. stretch goals

| Course | Graded challenge (must do) | Stretch (extra) |
|---|---|---|
| 418 | Attack chain on an **unseen** target with interacting weaknesses | WAF / rate-limit adaptation |
| 411 | Sensitivity vs. false-alarm trade-off; unseen attacks without excessive FPs | Concept drift on a modified technique |
| 419 | Upload a new regulation → extract, map, gaps, conflicts, explainable report | Genuinely conflicting obligations flagged |
| Bonus | One continuous five-step scenario; failure handling | Closed-loop evasion round |

### 1.4 Hidden or easy-to-miss requirements

| # | Requirement | Where | Why it matters |
|---|---|---|---|
| H1 | Blue must **validate virtual patches against Red JSON PoCs** | 411 §4-D | Not planned in the proposal → added as BLU-09 |
| H2 | 411 rubric **names Fortinet/Cisco** in the 30% core line | 411 §9 | Proposal made them optional → raised to INF-07 + parsers |
| H3 | Confusion matrix must be a **main result**, "not merely a screenshot in the appendix" | 411 §3 | Must be in the report body |
| H4 | A bare confidence score is **not** an explanation | 411 §3 | Explanation object with evidence is mandatory |
| H5 | RPO is a **separate** constraint from RTO + WRT ≤ MTD; "never left as an empty placeholder" | 419 Pillar IV | Two separate checks, both demonstrated |
| H6 | 419 report must show **at least one flagged framework conflict** | 419 §6-A | The conflict "stretch" is effectively required for the report |
| H7 | Repos must contain **mock peer-course JSON payloads**, prompt templates, payload dictionaries, sample datasets, attack scripts, sample regulatory documents | 418/411/419 §7-C | Easy to forget at the end |
| H8 | Demo uses "**peer** Blue Team and GRC pipelines" | 418 §8, 411 §8 | May mean **other teams'** systems → keep handout field names and endpoint paths exactly |
| H9 | AI-generated outputs must be distinguishable from verified observations and human-approved decisions | Bonus §3-D | Provenance label on every record |
| H10 | The instructor may inject an unseen variation during the bonus demo | Bonus §7 | Rehearse with surprise injects |
| H11 | Never send real or personal data to external AI services | 419 §5, Bonus §6 | Local LLM default; hosted only for public/synthetic text |

## 2. Analysis of our proposal (TRIAD)

### 2.1 What is strong (keep)

- **Clear service separation** per course with a shared integration layer — matches the bonus rule that each course stays identifiable.
- **Event envelope** with event_id, provenance, evidence_refs; idempotency, dead-letter queue, outbox, stale-context mode — these answer the bonus data-integrity questions directly.
- **Deterministic oracles** (browser callback, OOB listener, two-account BOLA, canaries) — exactly what 418 §4-C asks.
- **"Risk only decreases with evidence"** and "containment ≠ remediation" — strong governance arguments.
- **Rules for crisp signatures + ML for statistical patterns** with SHAP — matches 411 Q-B and reuses real team experience (HybridShield).
- **NIST OLIR relationship types** for mapping — a credible, citable vocabulary.
- **Policy-to-Proof** — a genuine differentiator.

### 2.2 Weaknesses and risks (change)

| # | Weakness | Impact | Recommendation |
|---|---|---|---|
| W1 | **Over-scoped infrastructure for laptops**: EVE-NG + Windows AD + Linux + OPNsense + FortiGate + Cisco + Suricata + Zeek + Wazuh + Ollama + Postgres + Redis + Next.js. Roughly 28–32 GB RAM. | Lab never fully runs together; demo fails | Drop EVE-NG and Wazuh by default (D-003, D-007); hardware plan in week 1 (INF-03); split hosts |
| W2 | **Fortinet/Cisco marked optional** although the 30% core rubric names them | Lost marks in 411 core | FortiGate-VM permanent trial + Cisco ASAv in CML-Free, or approved recorded-log fallback (D-008) |
| W3 | **Red web targets and Blue AD/Linux scenarios are disconnected** — Blue never sees Red's web attacks | Integrated scenario is fake | Instrumented reverse proxy (nginx + ModSecurity) in front of all web targets, logging X-Exercise-Run-ID into Blue (INF-09) |
| W4 | **Virtual-patch validation missing** (H1) | 411 interoperability marks | BLU-09 |
| W5 | **Copyrighted standards** (ISO 27001/42001, PCI DSS) planned to be "pre-loaded" | Licence violation in a graded repo | Store IDs, titles, team summaries only (D-015) |
| W6 | **Workload imbalance**: Blue had 2.5 people; Red and GRC had about 1 each | Red/GRC under-delivered; unfair contribution records | Re-balanced split (section 3) |
| W7 | **Too many components to defend**: separate Evidence Court service, separate event bus service, Next.js dashboard, LlamaIndex, LangGraph | More to build and explain | Evidence Court = module (D-012); REST + outbox instead of a broker for cross-course traffic (D-009); Streamlit console (D-014); own small RAG and planner (D-011, D-013) |
| W8 | **Development-environment table has swapped rows** ("Red tooling" lists Wazuh/Sysmon; "Blue tooling" lists FastAPI/pgvector; "GRC stack" lists Redis/OpenAPI) | Confusing for graders if copied into reports | Fixed in ARCHITECTURE.md; do not reuse that table |
| W9 | **HorusMart was abstract** — not tied to real lab assets | Red and Blue would not share real asset identities | Asset register lists the actual lab machines and targets (GRC-01) |
| W10 | **No timeline**; "progress gated by acceptance tests" only | No way to see slippage | Relative-week roadmap with milestones M1–M6 |
| W11 | **Possible cross-team "peer" integration** (H8) not considered | Our renamed fields could break with other teams | Keep handout field names/paths exactly; tolerant reader; accept bare payloads (D-010) |
| W12 | **Our own LLM components are injectable** (Blue reads attacker-controlled logs; GRC reads uploaded docs) | Obvious defense question; AI assurance marks | AI-04 injection tests + output validators |

### 2.3 Contradictions found

| Where | Contradiction | Resolution |
|---|---|---|
| Proposal §2.3 vs. contract task 6 | Proposal: OPNsense primary, FortiGate optional. Contract: "FortiGate-VM / OPNsense, Zeek + Suricata". | OPNsense primary; FortiGate as second vendor; Zeek dropped (D-007/D-008) |
| Proposal §3 vs. §2.1 | "Redis Streams or RabbitMQ as event bus" vs. REST endpoints mandated by the handout | REST is the contract (mandatory). Redis Streams only inside Blue (D-009) |
| Proposal MTTR definition | MTTR measured "from detection" — industry often measures from incident start | Keep proposal definition but write it explicitly in CONVENTIONS.md and the reports |
| Contract task 12 (M1+M4 integration) vs. leader load | Leader also owns the whole Red agent | Reliability library moved to Hamza, trace ledger to Ahmed |

## 3. Workload re-balance (summary)

| Member | Main ownership | Planned hours (P0+P1) |
|---|---|---|
| Yassin | Leadership (~23 h), Red core agent, contracts, Purple runner, 418 report | ~115 |
| Omar | Blue detection/triage/explanations/gate/incidents, AD lab, 3 Red domain modules, AI security | ~113 |
| Ganna | LLM serving, dataset, ML + SHAP, all evaluations, scenario scripts, retrieval, console, fault tests | ~105 |
| Hamza | Repo/CI/Compose/lab/vendors/targets, telemetry + normalizer, SOAR, reliability library, optimizer | ~114 |
| Ahmed | GRC platform end to end, trace ledger + audit log, 419 report | ~109 |

Exact numbers are computed in `pm/PROGRESS.md` from the task registry. Average ≈ 111 h per person over 8 weeks ≈ 14 h/week.

## 4. Assumptions

| ID | Assumption | Check with |
|---|---|---|
| A1 | About 8 weeks remain until submission and defenses. | Instructor (PM-02) |
| A2 | Each member can give about 14–15 hours per week. | Kick-off |
| A3 | At least one member has an NVIDIA GPU with ≥ 8 GB VRAM for local 7–8B models. | INF-03 |
| A4 | Hosted LLM APIs may be used for public regulation text and synthetic data only. | Instructor (PM-02) |
| A5 | The unseen 418 target and the unseen 419 regulation are provided at demo time. | Instructor |
| A6 | One monorepo with per-course folders is acceptable for three submissions. | Instructor |
| A7 | Free/evaluation licences (Windows Server eval, FortiGate-VM permanent trial, CML-Free) are acceptable for coursework. | Instructor; licence terms |

## 5. Mandatory vs. optional vs. recommended (quick view)

- **Mandatory (must work):** all items marked Mandatory, Graded challenge, Guardrail and Deliverable in `docs/REQUIREMENTS.md`.
- **Optional (handout stretch):** 418 WAF adaptation, 411 concept drift, 419 conflicts (but see H6 — effectively needed), bonus closed-loop round.
- **Our recommendations (not required):** Policy-to-Proof, Sigma-style rules, SARIF codeFlows for chains, hash-chained audit log, AI injection tests, Streamlit console.
