# TRIAD — Team Software Requirements Specification (Gate 1)

> **Status: DRAFT skeleton (6 Dec 2026).** Lead: Omar (task O-11). Each owner fills their module sections. Baseline: instructor SRS v2.0 "Enterprise Edition". Lines marked *Proposed* come from decisions already in the repo; the named owner must confirm or change them. Nothing here is a test result.

## 1. Purpose and scope

TRIAD is one platform with three subsystems: Red (CNC 418), Blue (CNC 411) and GRC (CNC 419). This document gives our concrete design for every mandatory feature (M01-M12) and our plan for the stretch/bonus features (E01-E08), traced to tasks in `pm/tasks/*.yaml`.

**Out of scope:** real organisations, real personal data, any target outside the lab allowlist, external LLM APIs for lab data (see OQ-01), production deployment.

## 2. Actors and workspaces (M01-06)

| Actor | Course | Workspace (H-11 console) | Main actions |
|---|---|---|---|
| Red Team Operator | 418 | Red Operator page | Set scope, start a run, review verified PoCs, download SARIF |
| SOC Analyst | 411 | SOC page (O-08) | Review XAI alerts, approve/reject containment, watch MTTD/MTTC/MTTR |
| CISO / Risk Owner | 419 | GRC pages (A-10) | Upload regulations, review mappings and conflicts, pick ISRM method, run optimizer, sign off |
| Admin / AI Governance | shared | Admin page (H-11) | Asset inventory, LLM routing, token budgets, audit trail |

## 3. Five-layer architecture

| Layer | TRIAD components | Modules |
|---|---|---|
| 1. User experience | Streamlit console with four role workspaces (H-11, O-08, A-10, G-10 trace view) | M01, M05, M09, M12 |
| 2. Business services | Red planner + chain engine (Y-09, Y-11); detection + triage + SOAR (O-03..O-06, H-07); GRC mapping, ISRM, optimizer, BIA, AAR (A-04..A-08, G-07) | M02, M03, M06, M07, M09-M11 |
| 3. Identity, safety & governance | Scope guard allowlist (Y-03); tiered approval gate + never-block list (O-05); CISO sign-off (A-08); AI register (A-09); prompt-injection hardening (O-09) | M01, M04, M08, M12 |
| 4. Intelligence & assets | Local Ollama LLMs (G-01); verifiers (Y-06..Y-08); ML + SHAP (G-04); RAG KB (G-06); deterministic BIA/optimizer math (A-07, G-07) | M02-M04, M06, M09-M11 |
| 5. Integration & persistence | REST API-01..04 (contracts/openapi.json); normalizer (H-06); SARIF exporter (Y-10); Postgres + pgvector (H-02); reliable delivery (H-08) | M01, M05, M09, M12 |

Diagram: add the data-flow diagram (GRC -> Red -> Blue -> GRC) here.

## 4. Assumptions and constraints

- **A-01 Synthetic data only.** HorusMart is fictional; no real PII reaches any LLM.
- **A-02 Isolated lab.** Red targets in Docker on Yassin's laptop; Blue lab in EVE-NG on Omar's laptop; nothing bridged to the university network (preflight check, H-02/H-09).
- **A-03 LLM is not an authority.** Verifiers decide if a vulnerability exists; code computes risk and BIA math; humans approve high-impact actions.
- **A-04 Dual mode.** `TRIAD_MODE=standalone` uses the G-02 mocks; `integrated` uses live peers.

## 5. Feature designs and traceability

For each row: write our design in 2-4 lines (replace "_owner fills_"). The task column is generated from the task registry on 6 Dec 2026.

### M01 — Shared enterprise context, identity & API gateway (owner: Yassin + Ahmed)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M01-01 | Mandatory (P0) | Synthetic enterprise asset & identity registry: web apps, APIs, LLM chatbots, AD servers, Linux hosts, firewalls; business owners; criticality tier 1-4; zero real PII. | _owner fills_ | A-01 (Ahmed, Not Started) |
| M01-02 | Mandatory (P0) | API-01 GET /api/v1/assets/profile returns asset_id, hostname, ip_or_url, criticality_tier, mtd_minutes, rpo_minutes, applicable_standards in < 500 ms. | _owner fills_ | A-02 (Ahmed, Not Started), G-12 (Ganna, Not Started), G-13 (Ganna, Not Started), Y-02 (Yassin, Not Started) |
| M01-03 | Mandatory (P0) | API-02 X-Exercise-Run-ID and X-Attack-Stage headers / syslog tags on Red traffic and Blue telemetry; used for correlation only, never as an ML feature. | _owner fills_ | Y-02 (Yassin, Not Started), Y-03 (Yassin, In Progress) |
| M01-04 | Mandatory (P0) | API-03 POST /api/v1/findings accepts standardized JSON and SARIF 2.1.0, validates the schema and rejects unverified findings. | _owner fills_ | A-02 (Ahmed, Not Started), G-12 (Ganna, Not Started), G-13 (Ganna, Not Started), Y-02 (Yassin, Not Started) |
| M01-05 | Mandatory (P0) | API-04 POST /api/v1/incidents accepts alerts, XAI explanation, MTTD/MTTC/MTTR and containment status into GRC. | _owner fills_ | A-02 (Ahmed, Not Started), G-12 (Ganna, Not Started), G-13 (Ganna, Not Started), O-01 (Omar, In Review), O-06 (Omar, Not Started), Y-02 (Yassin, Not Started) |
| M01-06 | Mandatory (P1) | Role-based workspaces for Red Operator, SOC Analyst, CISO/Risk Owner and Admin, with audited action logs. | _owner fills_ | A-10 (Ahmed, Not Started), H-11 (Hamza, Not Started), O-08 (Omar, Not Started) |

### M02 — Reconnaissance & offensive engine (owner: Yassin)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M02-01 | Mandatory (P0) | Rank targets by criticality_tier and applicable regulatory exposure from API-01. | _owner fills_ | Y-09 (Yassin, Not Started) |
| M02-02 | Mandatory (P1) | Web & session: context-aware XSS (HTML body, attribute, inline JS), SQLi (error, boolean, time), SSRF, session fixation/hijacking, SOP/CORS, clickjacking. | _owner fills_ | Y-06 (Yassin, In Review), Y-15 (Yassin, Not Started) |
| M02-03 | Mandatory (P1) | Business logic & access control: IDOR (horizontal and vertical), price/role tampering, workflow skipping, privilege escalation. | _owner fills_ | Y-07 (Yassin, In Review) |
| M02-04 | Mandatory (P1) | LLM & ML: direct/indirect prompt injection, system-prompt leakage, insecure output handling (LLM-generated XSS). | _owner fills_ | Y-08 (Yassin, Not Started) |
| M02-05 | Mandatory (P1) | Mobile backend & API: ingest captured REST/GraphQL traffic or OpenAPI; BOLA, weak JWT/bearer validation, exposed debug endpoints. | _owner fills_ | Y-05 (Yassin, In Review), Y-07 (Yassin, In Review), Y-15 (Yassin, Not Started) |

### M03 — Attack-chain orchestration (owner: Yassin)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M03-01 | Mandatory (P0) | Persistent session & memory store: cookies, JWTs, CSRF tokens, endpoints, failed payloads across agent loops. | _owner fills_ | Y-09 (Yassin, Not Started) |
| M03-02 | Mandatory (P1) | Reflection / parser context inspector: find sink context (HTML tag, JS string, SQL clause, URL) and mutate payloads. | _owner fills_ | Y-09 (Yassin, Not Started) |
| M03-03 | Mandatory (P1) | Multi-step attack chain planner (mandatory): 2+ interacting weaknesses end to end against an unseen target. | _owner fills_ | Y-11 (Yassin, Not Started) |
| M03-04 | Mandatory (P0) | Loop prevention & rate governor: max step budget, duplicate payload hashing, throttling; never DoS a lab target. | _owner fills_ | Y-09 (Yassin, Not Started) |

### M04 — Verification, sandboxing & SARIF (owner: Yassin)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M04-01 | Mandatory (P0) | Hard-coded target allowlist enforced before socket connection (127.0.0.1, localhost, lab subnets). | _owner fills_ | Y-03 (Yassin, In Progress) |
| M04-02 | Mandatory (P0) | Headless browser and OOB verifier: XSS via DOM execution, blind SSRF via local OOB HTTP/DNS listener, blind SQLi via statistical response diffs. | _owner fills_ | Y-06 (Yassin, In Review), Y-15 (Yassin, Not Started) |
| M04-03 | Mandatory (P0) | Anti-hallucination gate: 0% unverified findings exported. | _owner fills_ | Y-06 (Yassin, In Review), Y-10 (Yassin, Not Started) |
| M04-04 | Mandatory (P1) | Chained JSON & SARIF 2.1.0 export with CWE, STRIDE, ATT&CK, CVSS vector, reproducible PoC and ordered chain_steps array. | _owner fills_ | Y-10 (Yassin, Not Started) |

### M05 — Telemetry ingestion & normalization (owner: Hamza)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M05-01 | Mandatory (P0) | Multi-vendor perimeter collector: 2+ sources (e.g. FortiGate, Cisco, Suricata/pfSense). | _owner fills_ | H-04 (Hamza, Not Started), H-05 (Hamza, Not Started) |
| M05-02 | Mandatory (P0) | Windows & AD collector: 4624/4625, 4769, 4688, WMI/Registry persistence, without degrading host performance. | _owner fills_ | H-03 (Hamza, Not Started), H-05 (Hamza, Not Started) |
| M05-03 | Mandatory (P0) | Linux collector: auth.log, syslog, auditd (sudo, cron/systemd persistence, abnormal outbound sockets). | _owner fills_ | H-03 (Hamza, Not Started), H-05 (Hamza, Not Started) |
| M05-04 | Mandatory (P0) | Unified ECS/OCSF-aligned schema: timestamp_utc, src_ip, dst_ip, host_id, user, process, mitre_hint, raw_log. | _owner fills_ | H-06 (Hamza, Not Started) |

### M06 — Hybrid detection, XAI & confusion matrix (owner: Omar + Ganna)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M06-01 | Mandatory (P1) | Correlation rules across network and host logs (e.g. T1558.003, T1110.003, T1557.002). | _owner fills_ | O-02 (Omar, Not Started), O-03 (Omar, Not Started) |
| M06-02 | Mandatory (P1) | Behavioral ML on features such as auth burst rate, DNS query entropy, lateral-movement graph, with a balanced dataset. | _owner fills_ | G-03 (Ganna, Not Started), G-04 (Ganna, Not Started) |
| M06-03 | Mandatory (P0) | XAI rationale on every detection and response: contributing features (e.g. SHAP), log evidence, reasoning; not a bare score. | _owner fills_ | G-04 (Ganna, Not Started), O-05 (Omar, Not Started) |
| M06-04 | Mandatory (P1) | LLM/RAG triage with MITRE ATT&CK + GRC asset criticality; concise analyst incident briefs. | _owner fills_ | O-04 (Omar, Not Started) |
| M06-05 | Mandatory (P0) | Confusion matrix (TP/TN/FP/FN, P/R/F1/Accuracy) on a labelled mixed-OS test set + threshold trade-off. | _owner fills_ | G-05 (Ganna, Not Started) |

### M07 — Vendor-neutral SOAR (owner: Hamza + Omar)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M07-01 | Mandatory (P1) | Vendor-neutral action layer: Block IP / Isolate Host / Disable User mapped to vendor drivers. | _owner fills_ | H-07 (Hamza, Not Started) |
| M07-02 | Mandatory (P0) | Tiered autonomy: auto-contain Tier 3/4 assets when confidence >= threshold; Tier 1/2 pause for human approval with XAI rationale. | _owner fills_ | O-05 (Omar, Not Started) |
| M07-03 | Mandatory (P0) | Self-DoS guardrails: protected allowlist (DCs, gateways, SIEM/GRC servers). | _owner fills_ | H-07 (Hamza, Not Started), O-05 (Omar, Not Started) |
| M07-04 | Mandatory (P1) | Virtual patch validation by replaying Red PoCs; export mttd_sec, mttc_sec, mttr_sec to GRC. | _owner fills_ | O-06 (Omar, Not Started), O-07 (Omar, Not Started) |

### M08 — Regulatory RAG & AI governance (owner: Ahmed + Ganna)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M08-01 | Mandatory (P0) | Pre-loaded KB: ISO/IEC 27001, ISO/IEC 42001, PCI-DSS, GDPR, NIST SP 800-53/30, Egypt PDPL (Law 151/2020). | _owner fills_ | G-06 (Ganna, Not Started) |
| M08-02 | Mandatory (P1) | Upload any unseen regulation PDF; clauses -> obligations with page/article citations; indexed at once. | _owner fills_ | A-03 (Ahmed, Not Started) |
| M08-03 | Mandatory (P1) | Three-tier policy hierarchy: Executive Policy -> Control Standard -> SOP, traceable. | _owner fills_ | A-09 (Ahmed, Not Started) |
| M08-04 | Mandatory (P1) | AI model governance registry (ISO 42001 & PDPL): data minimization, autonomy limits, prompt-injection controls, privacy compliance. | _owner fills_ | A-09 (Ahmed, Not Started) |

### M09 — Cross-framework compliance engine (owner: Ahmed + Ganna)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M09-01 | Mandatory (P1) | Many-to-many mapping: Equivalent, Overlapping, Partially Overlapping, Framework-Specific. | _owner fills_ | A-04 (Ahmed, Not Started) |
| M09-02 | Mandatory (P0) | Rationale and clause evidence for every mapping; never similarity alone. | _owner fills_ | A-04 (Ahmed, Not Started), G-08 (Ganna, Not Started) |
| M09-03 | Mandatory (P1) | Gap & drift analyzer; flag compliance drift when Red exploits succeed. | _owner fills_ | A-04 (Ahmed, Not Started), A-06 (Ahmed, Not Started) |
| M09-04 | Mandatory (P1) | Traceability graph: clause -> control -> policy/SOP -> Red/Blue evidence -> risk item. | _owner fills_ | A-04 (Ahmed, Not Started) |

### M10 — Pluggable ISRM & threat modelling (owner: Ahmed)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M10-01 | Mandatory (P1) | Pluggable ISRM scoring: OCTAVE Allegro, CRAMM, MEHARI, EBIOS, ISO 27005 / NIST SP 800-30 with transparent weights. | _owner fills_ | A-05 (Ahmed, Not Started) |
| M10-02 | Mandatory (P1) | AI-assisted dependency, SPOF and STRIDE modelling from the asset graph. | _owner fills_ | A-05 (Ahmed, Not Started) |
| M10-03 | Mandatory (P0) | Live inherent-risk elevation from verified Red findings (API-03). | _owner fills_ | A-06 (Ahmed, Not Started) |
| M10-04 | Mandatory (P0) | Live residual-risk recalculation from Blue outcomes (API-04) with before/after deltas. | _owner fills_ | A-06 (Ahmed, Not Started) |

### M11 — Budget-constrained treatment optimizer (owner: Ganna + Ahmed)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M11-01 | Mandatory (P1) | Four-strategy workbench: Mitigate, Transfer, Avoid, Accept for every risk. | _owner fills_ | A-08 (Ahmed, Not Started) |
| M11-02 | Mandatory (P1) | Deterministic budget-constrained ROI optimizer (knapsack / ILP). | _owner fills_ | G-07 (Ganna, Not Started) |
| M11-03 | Mandatory (P0) | Risk acceptance / policy exception locked in PENDING_CISO_APPROVAL until a CISO records a signed rationale. | _owner fills_ | A-08 (Ahmed, Not Started) |

### M12 — BIA, contingency & AARs (owner: Ahmed)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M12-01 | Mandatory (P0) | BIA invariant RTO + WRT <= MTD; RPO tracked separately; invalid input rejected. | _owner fills_ | A-07 (Ahmed, Not Started) |
| M12-02 | Mandatory (P1) | Off-site resumption recommender (cold/warm/hot/mirrored/shared) and SLA auditor for vague clauses. | _owner fills_ | A-07 (Ahmed, Not Started) |
| M12-03 | Mandatory (P1) | CSIRT escalation matrix and live breach-notification countdown (GDPR 72 h, Egypt PDPL). | _owner fills_ | A-08 (Ahmed, Not Started) |
| M12-04 | Mandatory (P1) | Automated AAR from Blue timelines: MTTD/MTTC/MTTR vs SLA + policy-update recommendations. | _owner fills_ | A-08 (Ahmed, Not Started) |

### E01-E08 — Stretch & bonus modules E01-E08 (owner: see each row)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| E01-01 | Stretch (P2) | Adaptive WAF / rate-limit evasion (403/429 -> change timing, encoding or route). | _owner fills_ | Y-12 (Yassin, Not Started) |
| E02-01 | Stretch (P2) | Concept-drift detection and safe fallback on an unseen attack variant. | _owner fills_ | G-05 (Ganna, Not Started) |
| E03-01 | Stretch (P2) | Conflicting regulatory obligations detector with human legal review. | _owner fills_ | A-04 (Ahmed, Not Started) |
| E04-01 | Stretch (P2) | Unified RBAC & SSO simulation across portals with tamper-evident append-only audit log. | _owner fills_ | H-11 (Hamza, Not Started) |
| E05-01 | Stretch (P2) | FinOps: per-run LLM token usage, cost and latency per module; token budgets; unit economics on the Admin dashboard. | _owner fills_ | G-14 (Ganna, Not Started), H-11 (Hamza, Not Started) |
| E06-01 | Bonus (P3) | AI quality gates (citation validity, PoC precision, XAI completeness) and provider fallback / queuing on LLM timeout. | _owner fills_ | G-09 (Ganna, Not Started), G-14 (Ganna, Not Started) |
| E07-01 | Bonus (P3) | End-to-end trace timeline: asset -> exercise -> chain -> alert -> SOAR -> residual risk -> AAR. | _owner fills_ | G-10 (Ganna, Not Started) |
| E08-01 | Bonus (P3) | Chaos resilience (duplicates, out-of-order, malformed JSON -> 422, peer outage) and live closed-loop evasion round. | _owner fills_ | G-09 (Ganna, Not Started), H-08 (Hamza, Not Started), T-05 (Yassin, Not Started) |

## 6. Dependencies and open questions (answers due at Gate 1)

- **DEP-01** (owner: Yassin) — *Proposed:* JSON Schema 2020-12 files in `contracts/schemas` + OpenAPI 3.1 in `contracts/openapi.json` (3.1 uses the same schema dialect). Times: UTC ISO 8601 with milliseconds and `Z`. Every envelope has `schema_version`. Tag v1.0 at Gate 1; after that only additive changes.
- **DEP-02** (owner: Ganna) — *Proposed:* the normalizer puts `X-Exercise-Run-ID` and `X-Attack-Stage` only in `labels` (normalized_event schema, `additionalProperties: false`). Feature code builds the matrix from a fixed column list that excludes `labels`; a CI test (G-04) fails if a label column appears.
- **OQ-01** (owner: Ganna) — *Proposed:* all LLM work runs on local Ollama models (D-006: planner gemma4:e4b-it-qat, triage/GRC qwen3.5:4b, embeddings nomic-embed-text). No external API receives lab data. Budget = per-run token caps in the shared client (G-14); the Canvas shows what the same runs would cost on an API, from measured token counts.
- **OQ-02** (owner: Yassin) — *Proposed:* the planner sees a summary per response (status, key headers, first N characters, diff vs baseline), not the full body; the session store keeps the facts; hard step budget and duplicate-payload hashing stop loops (Y-09).
- **OQ-03** (owner: Hamza) — *Proposed:* FortiGate REST API, OPNsense API, iptables over SSH, AD account disable (LDAP/PowerShell); Cisco ASA log parsing only (licence, H-04). All behind one action interface with dry-run and rollback (H-07).
- **OQ-04** (owner: Ahmed) — *Proposed:* a conflict screen shows both obligations side by side with the exact quote, document, page and article, plus a decision box for the human reviewer (A-04).

## 7. Priorities and release gates

| SRS gate | Exit criteria | TRIAD target | Tasks |
|---|---|---|---|
| Gate 0 Kickoff & DevSecOps | Branch protection, PR template, .gitignore, secret scanning | Done (5 Dec) | H-01 |
| Gate 1 Architecture Review Board | This SRS + Business Canvas + frozen OpenAPI/JSON schemas; 10-min review | W2 (date to confirm with Dr. Hataba) | O-11, O-12, Y-02, Y-01 |
| Gate 2 Alpha smoke test | docker-compose up with mocks; API-01 -> API-03 -> API-04 without schema errors | End W3 | G-13 |
| Gate 3 Chaos QA | Fault tests, videos, reports with 3-4 ADRs | End W4 | G-09, Y-13, O-10, A-11 |
| Gate 4 Production & Purple demo | Live demos, joint Purple demo, oral defense | W5 | Y-14, G-12 |

Priority mapping: SRS P0/P1 = our P0/P1 (planned hours). SRS P2/P3 = our P2 stretch, except E05-01 FinOps and E07-01 trace view, which we plan as P1 because the report rubric and the bonus use them.
