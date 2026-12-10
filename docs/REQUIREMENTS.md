# REQUIREMENTS.md — Official Requirements and Rubric Coverage

> Primary source: *The Integrated Cybersecurity Capstone* handout (Dr. Muhammad Hataba, Fall 2026).
> The traceability matrix at the bottom is **generated** from `docs/requirements.yaml` and `pm/tasks/*.yaml`.
> "Planned coverage" ≠ "completed" ≠ "marks achieved". Marks are only known after grading.

## 1. Rubrics at a glance

| Dimension | CNC 418 | CNC 411 | CNC 419 |
|---|---|---|---|
| Core Domain Engineering | 30% | 30% | 30% |
| AI Intelligence, Automation & Guardrails | 20% | 20% | 20% |
| Cross-Course Ecosystem Interoperability | 20% | 20% | 20% |
| Live Purple Team Demo & Oral Defense | 15% | 15% | 15% |
| Technical Report & GitHub Repository | 15% | 15% | 15% |

| Bonus dimension | Weight |
|---|---|
| End-to-end functional integration | 25% |
| Interoperability and data integrity | 20% |
| Adversarial capability and verification | 15% |
| Resilience and failure handling | 15% |
| AI assurance and safety | 10% |
| Unified operational experience | 5% |
| Technical defense and evidence | 10% |

## 2. Rubric dimension → main tasks

| Dimension | 418 tasks | 411 tasks | 419 tasks |
|---|---|---|---|
| Core 30% | RED-04, RED-05, RED-06 | INF-05/06/07, BLU-01, BLU-02 | GRC-03, GRC-04, GRC-05, GRC-06, GRC-07 |
| AI & Guardrails 20% | RED-01, RED-03, RED-07, RED-08 | AI-03, BLU-04, BLU-05, BLU-06, BLU-07, QA-02 | GRC-09, GRC-10, GRC-11 |
| Interoperability 20% | RED-09, INT-01, INT-03 | BLU-08, BLU-09, BLU-02 (enrichment) | GRC-02, GRC-08, INT-06 |
| Demo & defense 15% | RED-08, DOC-05, DOC-06 | BLU-03, DOC-05, DOC-06 | UI-03, DOC-05, DOC-06 |
| Report & repo 15% | DOC-01, INF-10 | DOC-02, INF-10 | DOC-03, INF-10 |

## 3. Deliverables checklists (tick only with evidence)

### CNC 418

- [ ] Report PDF 8–10 pages: title, course code, names/IDs; architecture incl. Red–Blue–GRC workflow; tools/models/frameworks; answers to §4 A–D; attack-chain design (§3); screenshots (CLI/UI, proxy traffic, verification, JSON/SARIF incl. one full chain); deployment guide (.env, API examples); division of work; AI disclosure.
- [ ] Video 3–5 min: init + isolated env + architecture + GRC context; agent reasoning + adapting + chain across ≥ 2 domains; anti-hallucination proof + allowlist enforcement; live JSON/SARIF export to Blue and GRC.
- [ ] Repo: modular commented code with hard-coded allowlist; Dockerfile/compose; prompt templates; payload dictionaries; mock peer JSON payloads; README (prerequisites, architecture diagram, install, API docs).
- [ ] Live: 5–7 min on unseen benchmark target alongside peer pipelines; oral code defense by every member.

### CNC 411

- [ ] Report PDF 8–10 pages: architecture incl. workflow; appliances/VMs, log engines, AI/ML frameworks, SOAR tools; §4 answers; **explainability + confusion-matrix results in the main body**; screenshots (alerts, explained incident reports, containment logs, cross-course JSON, before/after telemetry); deployment guide; division of work; AI disclosure.
- [ ] Video 3–5 min: topology + GRC profiles; three multi-stage attacks (network, Windows/AD, Linux) with ingestion, ML detection, LLM/RAG triage and **explanation shown with each detection**; SOAR containment (firewall API, AD disable, host isolation) + FP/HITL safety checks; KPI export (MTTD/MTTC/MTTR) to GRC.
- [ ] Repo: parsers/normalizers; ML training/inference **including confusion-matrix evaluation**; LLM triage; SOAR connectors; compose; sample datasets; attack-simulation scripts; mock peer JSON; README.
- [ ] Live: detection + automated containment across 3+ attacks in 5–7 min; oral defense.

### CNC 419

- [ ] Report PDF 8–10 pages: architecture incl. workflow; stack, vector DB/RAG, AI models, supported standards; Pillars I–IV decisions incl. mapping engine, ISRM math, optimizer, **BIA with RTO + WRT ≤ MTD and RPO separate**, HITL; screenshots (standard upload, risk-register updates, optimizer, cross-course JSON, AAR/breach-notification drafts, **≥ 1 flagged framework conflict**); deployment guide; division of work; AI disclosure.
- [ ] Video 3–5 min: architecture, pre-loaded standards, published profiles; unseen regulation upload + mapping; ISRM engine; optimizer; BIA validation (both constraints) + CISO sign-off; Red/Blue events → live risk recalculation + AAR.
- [ ] Repo: frontend, backend, AI/RAG pipelines, REST handlers; compose; sample regulatory documents; pre-loaded standard datasets (licence-safe); mock Red/Blue JSON; README.
- [ ] Live: dynamic risk dashboard, executive workflow, 5–7 min; defense before course staff and CISO panel.

### Bonus evidence (§9)

- [ ] Integrated architecture and data-flow diagram.
- [ ] API contracts, example requests/responses, shared identifiers, event lifecycle.
- [ ] Reproducible end-to-end scenario with timestamps and correlated exercise, finding, alert, incident, containment and risk records.
- [ ] Failure-oriented testing evidence incl. at least one integration failure or adversarial variation (closed-loop round if attempted).
- [ ] Record of human approvals and AI-generated vs. verified outputs.
- [ ] Team defense — every member explains integration and interfaces.

## 4. Partially covered or at-risk requirements

| Req | Risk | Mitigation |
|---|---|---|
| 411-G1 (Fortinet/Cisco) | Device may not run on our hardware | INF-07 spike in W2; fallback D-008; ask instructor |
| 418-R3 (unseen target) | Agent over-fitted to Juice Shop/crAPI | Teammate-modified targets (RED-08); avoid target-specific code |
| 419-V1 (unseen regulation) | Parser fails on unusual layout | Test GDPR, PDPL, NIST and one DOCX early (GRC-03) |
| 411-X3 (confusion matrix) | Small or leaky dataset | Split by run; datasheet; ≥ 5 runs per scenario (AI-02) |
| 419-P2 (CRAMM, MEHARI, EBIOS) | Only three methods planned | Handout says "support or adapt"; document why 800-30, 27005 and OCTAVE-A were chosen and how the plug-in interface would host others |
| 418-R3S, 411-X5, BONUS-4 closed loop | Stretch | Only after M4 |

## 5. Questions for the instructor (send in W1 — PM-02)

1. What are the exact deadlines for the three reports, videos and repositories, and the dates of the three live defenses and the joint Purple Team exercise?
2. Is one monorepo (with separate `services/red`, `services/blue`, `services/grc` folders, READMEs and Compose profiles) acceptable for all three course submissions?
3. Will the unseen 418 target and the unseen 419 regulation be provided at demo time? In what form (container image, URL, PDF)?
4. Do "peer Blue Team and GRC pipelines" in the live demo mean other teams' systems? If yes, is there a shared contract beyond the field lists in the handout?
5. For 411, are the FortiGate-VM permanent trial and Cisco ASAv in Cisco Modeling Labs Free acceptable? If a vendor device cannot run on our hardware, is a parser and adapter tested on real-format recorded logs acceptable?
6. May we use a hosted LLM API for public regulation text and synthetic data, or must all inference be local?
7. Can the department provide a lab server (≥ 32 GB RAM) for the integrated environment?
8. Do the 8–10 page limits include references and appendices?
9. Is the bonus assessed in a separate session from the three course defenses?
10. Is it acceptable to store only control IDs, titles and our own summaries for ISO/IEC 27001, ISO/IEC 42001 and PCI DSS?

**Answers:** _(record here with date)_

<!-- AUTO:START - generated by scripts/pm/generate.py. Do not edit inside this block. -->

### Coverage summary

- Requirements tracked: **163**
- Planned (at least one P0/P1 task): **160**
- Stretch only: **3**
- Not covered: **0** 
- Achieved marks: **none yet** — marks are only known after grading. Completion here means tasks are done, not that marks are earned.

### General engineering expectations

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **GEN-01** | Engineering Expectations | Mandatory | Demonstrations withstand unseen or modified scenarios, failure conditions, noisy inputs and adversarial behaviour. | All demos | [G-05](../pm/TASKS.md#g-05) (Ganna), [G-09](../pm/TASKS.md#g-09) (Ganna) | Planned | 0/2 tasks completed | Modified-target runs, drift test, fault-injection suite | — |
| **GEN-02** | Engineering Expectations / Bonus 5 | Mandatory | AI-generated code and findings are reviewed, tested, understood and defended by students. | Oral defense; AI assurance | [T-04](../pm/TASKS.md#t-04) (Yassin), [Y-14](../pm/TASKS.md#y-14) (Yassin) | Planned | 0/2 tasks completed | PR reviews, CI, AI disclosure, mock defense | — |

### CNC 418 — Red Team

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **418-R1** | §2 | Mandatory | Offensive depth across all four domains without relying on simple CLI wrappers. | Core Domain Engineering (30%) | [Y-04](../pm/TASKS.md#y-04) (Yassin), [Y-05](../pm/TASKS.md#y-05) (Yassin) | Planned | 0/2 tasks completed | Verified findings per domain + negative controls | — |
| **418-D1** | §2.1 | Mandatory | Web & session - context-aware XSS, SQLi, SSRF, session fixation/hijacking, SOP/CORS misconfig, clickjacking. | Core Domain Engineering (30%) | [Y-06](../pm/TASKS.md#y-06) (Yassin) | Planned | 0/1 tasks completed | Oracle tests with positive and negative fixtures | — |
| **418-D2** | §2.2 | Mandatory | Business logic & access control - IDOR, parameter tampering, workflow bypass, privilege escalation. | Core Domain Engineering (30%) | [Y-07](../pm/TASKS.md#y-07) (Yassin) | Planned | 0/1 tasks completed | Two-account and workflow replay oracles | — |
| **418-D3** | §2.3 | Mandatory | LLM & ML attacks - direct/indirect prompt injection, system-prompt extraction, insecure output handling. | Core Domain Engineering (30%) | [Y-08](../pm/TASKS.md#y-08) (Yassin) | Planned | 0/1 tasks completed | Canary and browser-callback oracles | — |
| **418-D4** | §2.4 | Mandatory | Mobile backend & API - BOLA, insecure token handling, exposed backend endpoints. | Core Domain Engineering (30%) | [Y-07](../pm/TASKS.md#y-07) (Yassin) | Planned | 0/1 tasks completed | BOLA two-account oracle on crAPI; token tests | — |
| **418-R2** | §4-A, §4-C | Mandatory | Context-aware payload generation and programmatic PoC verification (anti-hallucination). | AI Intelligence, Automation & Guardrails (20%) | [Y-06](../pm/TASKS.md#y-06) (Yassin), [Y-09](../pm/TASKS.md#y-09) (Yassin) | Planned | 0/2 tasks completed | Decision logs; export gate test; bait endpoint = 0 findings | — |
| **418-R3** | §3 | Graded challenge | Intelligent multi-step attack chain against an unseen target with multiple interacting weaknesses. | AI Intelligence (20%) + Live demo (15%) | [Y-09](../pm/TASKS.md#y-09) (Yassin), [Y-11](../pm/TASKS.md#y-11) (Yassin) | Planned | 0/2 tasks completed | Chain verified step by step on a modified target | — |
| **418-R3S** | §3 | Stretch | Recognize WAF/rate-limit blocking and adapt timing, encoding or path. | AI Intelligence (20%) | [Y-12](../pm/TASKS.md#y-12) (Yassin) | Stretch only (P2) | 0/1 tasks completed | Logs show strategy switch after block | — |
| **418-R4** | §6 | Guardrail | All testing in isolated/local/approved labs; hard-coded target allowlist in the transport layer. | AI Intelligence, Automation & Guardrails (20%) | [H-02](../pm/TASKS.md#h-02) (Hamza), [H-09](../pm/TASKS.md#h-09) (Hamza), [Y-03](../pm/TASKS.md#y-03) (Yassin), [Y-04](../pm/TASKS.md#y-04) (Yassin) | Planned | 1/4 tasks completed | Allowlist bypass tests 100% blocked; preflight passes | PR #10 merged 2026-12-05, CI green on ma |
| **418-G1** | §6, §7-B | Guardrail | Show enforcement of the hard-coded allowlist (demo + code). | AI Intelligence (20%) | [Y-03](../pm/TASKS.md#y-03) (Yassin) | Planned | 0/1 tasks completed | Video clip of blocked out-of-scope request | — |
| **418-Q-A** | §4-A | Deliverable | Answer - AI orchestration and planning (prioritization with GRC context, state & memory, context awareness). | Report (15%) / Core (30%) | [Y-09](../pm/TASKS.md#y-09) (Yassin), [Y-13](../pm/TASKS.md#y-13) (Yassin) | Planned | 0/2 tasks completed | Report section reviewed against questions | — |
| **418-Q-B** | §4-B | Deliverable | Answer - tooling & execution interface (HTTP, headless browser, proxy, mobile & LLM surfaces). | Report (15%) | [Y-05](../pm/TASKS.md#y-05) (Yassin), [Y-13](../pm/TASKS.md#y-13) (Yassin) | Planned | 0/2 tasks completed | Report section | — |
| **418-Q-C** | §4-C | Deliverable | Answer - verification & anti-hallucination; noise & rate control. | Report (15%) / AI (20%) | [Y-06](../pm/TASKS.md#y-06) (Yassin), [Y-07](../pm/TASKS.md#y-07) (Yassin), [Y-13](../pm/TASKS.md#y-13) (Yassin) | Planned | 0/3 tasks completed | Report section + oracle tests | — |
| **418-I1** | §4-D, §5 | Mandatory | Ingest GRC asset profiles (criticality_tier, mtd_minutes, applicable_standards) to prioritize targets. | Cross-Course Interoperability (20%) | [Y-02](../pm/TASKS.md#y-02) (Yassin), [Y-09](../pm/TASKS.md#y-09) (Yassin) | Planned | 1/2 tasks completed | Ablation with/without GRC priority | PR #47 merged 2026-12-10 (ee73567); appr |
| **418-I2** | §4-D, §5 | Mandatory | Tag traffic with X-Exercise-Run-ID; export verified findings as JSON and SARIF 2.1.0 (chains as step sequences) to Blue and GRC. | Cross-Course Interoperability (20%) | [Y-02](../pm/TASKS.md#y-02) (Yassin), [Y-03](../pm/TASKS.md#y-03) (Yassin), [Y-10](../pm/TASKS.md#y-10) (Yassin) | Planned | 1/3 tasks completed | SARIF schema validation; GRC/Blue received records | PR #47 merged 2026-12-10 (ee73567); appr |
| **418-R5** | §7 | Deliverable | 8-10 page PDF report, 3-5 min video, reproducible Docker repo with prompts, payloads, mock peer payloads, README; balanced contribution. | Technical Report & GitHub Repository (15%) | [G-01](../pm/TASKS.md#g-01) (Ganna), [G-02](../pm/TASKS.md#g-02) (Ganna), [H-09](../pm/TASKS.md#h-09) (Hamza), [Y-13](../pm/TASKS.md#y-13) (Yassin) | Planned | 1/4 tasks completed | Deliverables checklist | PR #1 merged to main. Branch feature/int |
| **418-R4D** | §8 | Deliverable | 5-7 min live run against an unseen benchmark target; every member defends any code. | Live Purple Team Demo & Oral Defense (15%) | [Y-14](../pm/TASKS.md#y-14) (Yassin) | Planned | 0/1 tasks completed | Timed rehearsals; mock defense | — |
| **418-V1** | §7-B | Deliverable | Video - initialization, isolated environment, architecture, ingested GRC asset context. | Report & repo (15%) | [Y-13](../pm/TASKS.md#y-13) (Yassin) | Planned | 0/1 tasks completed | Video checklist | — |
| **418-V2** | §7-B | Deliverable | Video - agent reasoning, adapting payloads, multi-step chain across at least two domains. | Report & repo (15%) | [Y-11](../pm/TASKS.md#y-11) (Yassin), [Y-13](../pm/TASKS.md#y-13) (Yassin) | Planned | 0/2 tasks completed | Video checklist | — |
| **418-V3** | §7-B | Deliverable | Video - deterministic anti-hallucination verification and allowlist enforcement. | Report & repo (15%) | [Y-13](../pm/TASKS.md#y-13) (Yassin) | Planned | 0/1 tasks completed | Video checklist | — |
| **418-V4** | §7-B | Deliverable | Video - live export of JSON/SARIF to Blue and GRC endpoints. | Report & repo (15%) | [Y-10](../pm/TASKS.md#y-10) (Yassin), [Y-13](../pm/TASKS.md#y-13) (Yassin) | Planned | 0/2 tasks completed | Video checklist | — |

### CNC 411 — Blue Team

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **411-R1** | §2.1 | Mandatory | Collect and normalize logs from heterogeneous perimeter devices plus Windows (AD) and Linux endpoints into a unified schema. | Core Domain Engineering (30%) | [H-03](../pm/TASKS.md#h-03) (Hamza), [H-05](../pm/TASKS.md#h-05) (Hamza), [H-06](../pm/TASKS.md#h-06) (Hamza) | Planned | 0/3 tasks completed | Parser unit tests; source checklist | — |
| **411-G1** | §9 rubric | Mandatory | Rubric names multi-vendor network gear (Fortinet/Cisco) and mixed OS endpoints explicitly. | Core Domain Engineering (30%) | [H-03](../pm/TASKS.md#h-03) (Hamza), [H-04](../pm/TASKS.md#h-04) (Hamza) | Planned | 0/2 tasks completed | FortiGate/ASA logs parsed; same rule fires across vendors | — |
| **411-G3** | §6 | Guardrail | Containment has explicit safety boundaries; never disrupt legitimate users, critical or out-of-scope systems; never bridge to university networks. | AI & Guardrails (20%) | [H-02](../pm/TASKS.md#h-02) (Hamza), [H-07](../pm/TASKS.md#h-07) (Hamza), [O-05](../pm/TASKS.md#o-05) (Omar) | Planned | 1/3 tasks completed | Never-block list tests; preflight | PR #10 merged 2026-12-05, CI green on ma |
| **411-R2** | §2.2 | Mandatory | ML or LLM components detect anomalous behaviour and assist analysts with alert contextualization. | AI Intelligence, Automation & Guardrails (20%) | [G-01](../pm/TASKS.md#g-01) (Ganna), [G-04](../pm/TASKS.md#g-04) (Ganna), [O-03](../pm/TASKS.md#o-03) (Omar), [O-04](../pm/TASKS.md#o-04) (Omar) | Planned | 1/4 tasks completed | ML alerts + LLM triage on scenarios | PR #1 merged to main. Branch feature/int |
| **411-R3** | §2.3 | Mandatory | Vendor-neutral SOAR playbooks enforce containment across firewalls and OSes, automatic for low-impact actions. | AI & Guardrails (20%) | [H-04](../pm/TASKS.md#h-04) (Hamza), [H-07](../pm/TASKS.md#h-07) (Hamza) | Planned | 0/2 tasks completed | Adapter tests on two vendors + Windows + Linux | — |
| **411-R4** | §2.4 | Mandatory | At least three distinct multi-stage attack scenarios spanning network, Windows/AD and Linux. | Live demo (15%) | [H-03](../pm/TASKS.md#h-03) (Hamza), [O-02](../pm/TASKS.md#o-02) (Omar) | Planned | 0/2 tasks completed | Scenario manifests + detections | — |
| **411-X1** | §3 | Mandatory | Every AI detection, classification, assessment and response recommendation has an evidence-backed explanation; confidence is not an explanation. | AI & Guardrails (20%) | [G-04](../pm/TASKS.md#g-04) (Ganna), [O-04](../pm/TASKS.md#o-04) (Omar), [O-05](../pm/TASKS.md#o-05) (Omar) | Planned | 0/3 tasks completed | Explanation validator test | — |
| **411-X2** | §3 | Mandatory | Automated response decisions are traceable, auditable and justified (account disable, isolation, blocking). | AI & Guardrails (20%) | [O-05](../pm/TASKS.md#o-05) (Omar) | Planned | 0/1 tasks completed | Audit log entries per action | — |
| **411-X3** | §3 | Mandatory | Confusion matrix (TP/TN/FP/FN) and Precision, Recall, F1, Accuracy on a labelled test dataset as a main result. | AI & Guardrails (20%) | [G-03](../pm/TASKS.md#g-03) (Ganna), [G-05](../pm/TASKS.md#g-05) (Ganna) | Planned | 0/2 tasks completed | Rerunnable evaluation script | — |
| **411-X4** | §3 | Graded challenge | Evaluate sensitivity vs. false alarms; handle unseen attacks without excessive false positives or disruptive containment. | AI & Guardrails (20%) | [G-05](../pm/TASKS.md#g-05) (Ganna) | Planned | 0/1 tasks completed | Threshold sweep + operating point | — |
| **411-X5** | §3 | Stretch | Concept drift - modified technique detected, flagged low-confidence or fails safely; explain blind spot. | AI & Guardrails (20%) | [G-05](../pm/TASKS.md#g-05) (Ganna) | Planned | 0/1 tasks completed | Drift analysis | — |
| **411-Q-A** | §4-A | Deliverable | Answer - unified log schema, high-signal artifacts, endpoint performance & stealth coverage. | Report (15%) | [H-05](../pm/TASKS.md#h-05) (Hamza), [H-06](../pm/TASKS.md#h-06) (Hamza), [O-10](../pm/TASKS.md#o-10) (Omar) | Planned | 0/3 tasks completed | Report section | — |
| **411-Q-B** | §4-B | Deliverable | Answer - ML vs rules, dataset curation, LLM/RAG triage, false-positive and self-DoS control. | Report (15%) | [G-03](../pm/TASKS.md#g-03) (Ganna), [G-04](../pm/TASKS.md#g-04) (Ganna), [O-03](../pm/TASKS.md#o-03) (Omar), [O-10](../pm/TASKS.md#o-10) (Omar) | Planned | 0/4 tasks completed | Report section | — |
| **411-Q-C** | §4-C | Deliverable | Answer - vendor-neutral abstraction, OS-specific containment, human-in-the-loop with explanation at approval time. | Report (15%) | [H-07](../pm/TASKS.md#h-07) (Hamza), [O-05](../pm/TASKS.md#o-05) (Omar), [O-10](../pm/TASKS.md#o-10) (Omar) | Planned | 0/3 tasks completed | Report section + UI | — |
| **411-Q-D** | §4-D | Deliverable | Answer - multi-platform attack simulation (T1558.003, T1110.003, T1053/T1548, T1557.002, T1071.004) and evasion resilience. | Report (15%) | [O-02](../pm/TASKS.md#o-02) (Omar), [O-10](../pm/TASKS.md#o-10) (Omar) | Planned | 0/2 tasks completed | Report section + scenario scripts | — |
| **411-I1** | §4-D, §5 | Mandatory | Ingest GRC asset criticality to weight alert severity. | Cross-Course Interoperability (20%) | [H-06](../pm/TASKS.md#h-06) (Hamza), [O-03](../pm/TASKS.md#o-03) (Omar) | Planned | 0/2 tasks completed | Enriched events show tier; severity changes with tier | — |
| **411-I2** | §4-D, §5 | Mandatory | Correlate tagged Red traffic (X-Exercise-Run-ID, chains) and validate virtual patches against Red JSON PoCs. | Cross-Course Interoperability (20%) | [O-06](../pm/TASKS.md#o-06) (Omar), [O-07](../pm/TASKS.md#o-07) (Omar) | Planned | 0/2 tasks completed | Correlated incident; PoC replay before/after patch | — |
| **411-I3** | §4-D, §5 | Mandatory | Export incident records (incident_id, exercise_run_id, target_asset, mitre_technique_id, mttd/mttc/mttr_sec, containment_action, residual_status) to GRC. | Cross-Course Interoperability (20%) | [H-08](../pm/TASKS.md#h-08) (Hamza), [O-01](../pm/TASKS.md#o-01) (Omar), [O-06](../pm/TASKS.md#o-06) (Omar), [Y-02](../pm/TASKS.md#y-02) (Yassin) | Planned | 2/4 tasks completed | Contract tests; GRC trace | PR #14 merged 2026-12-06 (approved by Ya; PR #47 merged 2026-12-10 (ee73567); appr |
| **411-R5** | §7 | Deliverable | Report, video, repo with parsers, ML scripts incl. confusion-matrix evaluation, LLM triage, SOAR connectors, datasets, attack scripts, mock payloads. | Technical Report & GitHub Repository (15%) | [G-02](../pm/TASKS.md#g-02) (Ganna), [G-11](../pm/TASKS.md#g-11) (Ganna), [H-09](../pm/TASKS.md#h-09) (Hamza), [H-10](../pm/TASKS.md#h-10) (Hamza), [O-10](../pm/TASKS.md#o-10) (Omar) | Planned | 0/5 tasks completed | Deliverables checklist | — |
| **411-R4D** | §8 | Deliverable | Live detection and automated containment across 3+ attacks in 5-7 min; individual oral defense. | Live Purple Team Demo & Oral Defense (15%) | [Y-14](../pm/TASKS.md#y-14) (Yassin) | Planned | 0/1 tasks completed | Timed rehearsals | — |
| **411-V1** | §7-B | Deliverable | Video - multi-vendor/multi-OS topology and ingested GRC profiles; three attacks launched. | Report & repo (15%) | [H-10](../pm/TASKS.md#h-10) (Hamza), [O-02](../pm/TASKS.md#o-02) (Omar), [O-10](../pm/TASKS.md#o-10) (Omar) | Planned | 0/3 tasks completed | Video checklist | — |
| **411-V2** | §7-B | Deliverable | Video - real-time ingestion, ML detection, LLM/RAG triage, explanation shown alongside each detection. | Report & repo (15%) | [O-08](../pm/TASKS.md#o-08) (Omar), [O-10](../pm/TASKS.md#o-10) (Omar) | Planned | 0/2 tasks completed | Video checklist | — |
| **411-V3** | §7-B | Deliverable | Video - automated SOAR containment plus false-positive / human-in-the-loop safety checks. | Report & repo (15%) | [H-07](../pm/TASKS.md#h-07) (Hamza), [H-10](../pm/TASKS.md#h-10) (Hamza), [O-08](../pm/TASKS.md#o-08) (Omar), [O-10](../pm/TASKS.md#o-10) (Omar) | Planned | 0/4 tasks completed | Video checklist | — |
| **411-V4** | §7-B | Deliverable | Video - export of MTTD/MTTC/MTTR and containment status to GRC. | Report & repo (15%) | [O-06](../pm/TASKS.md#o-06) (Omar), [O-10](../pm/TASKS.md#o-10) (Omar) | Planned | 0/2 tasks completed | Video checklist | — |

### CNC 419 — GRC

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **419-P1** | Pillar I | Mandatory | Standard-neutral LLM+RAG ingestion of any uploaded regulation alongside pre-loaded ISO 27001, ISO 42001, PCI-DSS, GDPR, NIST SP 800, Egypt PDPL; policy hierarchy generation; AI model governance. | Core Domain Engineering (30%) | [A-03](../pm/TASKS.md#a-03) (Ahmed), [A-09](../pm/TASKS.md#a-09) (Ahmed), [G-06](../pm/TASKS.md#g-06) (Ganna) | Planned | 0/3 tasks completed | Upload demo; pre-loaded KB; policy docs; AI register | — |
| **419-C1** | §3 | Mandatory | Map controls across frameworks identifying equivalent, overlapping, partially overlapping and framework-specific requirements. | Core Domain Engineering (30%) | [A-04](../pm/TASKS.md#a-04) (Ahmed), [G-06](../pm/TASKS.md#g-06) (Ganna) | Planned | 0/2 tasks completed | Gold-set relation-type accuracy | — |
| **419-C2** | §3 | Mandatory | Support many-to-many relationships between organizational controls and requirements. | Core (30%) | [A-04](../pm/TASKS.md#a-04) (Ahmed) | Planned | 0/1 tasks completed | Data model + example report | — |
| **419-C3** | §3 | Mandatory | Explain rationale and evidence for each mapping; never rely on keyword/text similarity alone. | Core (30%) | [A-04](../pm/TASKS.md#a-04) (Ahmed), [G-08](../pm/TASKS.md#g-08) (Ganna) | Planned | 0/2 tasks completed | Quote verification; retrieval-only vs judge ablation | — |
| **419-C4** | §3 | Mandatory | Traceability from requirement to control, policy, evidence and risk; support unseen documents. | Core (30%) | [A-03](../pm/TASKS.md#a-03) (Ahmed), [A-04](../pm/TASKS.md#a-04) (Ahmed) | Planned | 0/2 tasks completed | Traceability graph query | — |
| **419-C5** | §3 | Mandatory | Identify gaps where a control satisfies one framework but not another. | Core (30%) | [A-04](../pm/TASKS.md#a-04) (Ahmed) | Planned | 0/1 tasks completed | Gap list in mapping report | — |
| **419-C6** | §3 | Stretch | Flag genuinely conflicting obligations explicitly to a human reviewer. | Core (30%) | [A-04](../pm/TASKS.md#a-04) (Ahmed) | Planned | 0/1 tasks completed | Seeded conflict recall | — |
| **419-P2** | Pillar II | Mandatory | Pluggable ISRM methodologies; AI-assisted threat modeling (SPOF, STRIDE); dynamic inherent/residual risk updates from Red findings (incl. chains) and Blue actions. | Core Domain Engineering (30%) | [A-05](../pm/TASKS.md#a-05) (Ahmed), [A-06](../pm/TASKS.md#a-06) (Ahmed) | Planned | 0/2 tasks completed | Method switch test; live update tests | — |
| **419-P3** | Pillar III | Mandatory | Support Mitigate/Transfer/Avoid/Accept; budget-constrained optimizer; human Risk Owner/CISO sign-off for acceptance and exceptions. | AI Intelligence, Automation & Guardrails (20%) | [A-08](../pm/TASKS.md#a-08) (Ahmed), [G-07](../pm/TASKS.md#g-07) (Ganna) | Planned | 0/2 tasks completed | Optimizer vs brute force; sign-off enforcement test | — |
| **419-P4** | Pillar IV | Mandatory | BIA RTO + WRT <= MTD with RPO separate; resumption strategies; SLA auditing; CSIRT escalation; breach-notification timelines; automated AARs from Blue timelines. | AI & Guardrails (20%) | [A-07](../pm/TASKS.md#a-07) (Ahmed), [A-08](../pm/TASKS.md#a-08) (Ahmed) | Planned | 1/2 tasks completed | BIA tests; AAR sample; notification timeline | PR #42 merged 2026-12-10 (2469e11). 34 u |
| **419-A1** | §8 rubric | Mandatory | Budget-constrained risk-treatment optimizer and corrected BIA math validation. | AI & Guardrails (20%) | [A-07](../pm/TASKS.md#a-07) (Ahmed), [G-07](../pm/TASKS.md#g-07) (Ganna) | Planned | 1/2 tasks completed | Unit tests + demo | PR #42 merged 2026-12-10 (2469e11). 34 u |
| **419-A2** | §8 rubric | Mandatory | Human-in-the-loop CISO sign-off. | AI & Guardrails (20%) | [A-08](../pm/TASKS.md#a-08) (Ahmed) | Planned | 0/1 tasks completed | 403 without sign-off test | — |
| **419-A3** | §8 rubric | Mandatory | Automated After-Action Reviews. | AI & Guardrails (20%) | [A-08](../pm/TASKS.md#a-08) (Ahmed) | Planned | 0/1 tasks completed | AAR generated on incident close | — |
| **419-I1** | §4 | Mandatory | Publish GET /api/v1/assets/profile (asset_id, ip_or_url, criticality_tier, mtd_minutes, rpo_minutes, applicable_standards). | Cross-Course Interoperability (20%) | [A-01](../pm/TASKS.md#a-01) (Ahmed), [A-02](../pm/TASKS.md#a-02) (Ahmed), [Y-02](../pm/TASKS.md#y-02) (Yassin) | Planned | 1/3 tasks completed | Contract test | PR #47 merged 2026-12-10 (ee73567); appr |
| **419-I2** | §4 | Mandatory | Ingest POST /api/v1/findings with chains represented explicitly; update risk. | Cross-Course Interoperability (20%) | [A-02](../pm/TASKS.md#a-02) (Ahmed), [A-06](../pm/TASKS.md#a-06) (Ahmed), [Y-02](../pm/TASKS.md#y-02) (Yassin), [Y-10](../pm/TASKS.md#y-10) (Yassin) | Planned | 1/4 tasks completed | Contract + risk update test | PR #47 merged 2026-12-10 (ee73567); appr |
| **419-I3** | §4 | Mandatory | Ingest POST /api/v1/incidents; recalculate residual risk. | Cross-Course Interoperability (20%) | [A-02](../pm/TASKS.md#a-02) (Ahmed), [A-06](../pm/TASKS.md#a-06) (Ahmed), [O-06](../pm/TASKS.md#o-06) (Omar), [Y-02](../pm/TASKS.md#y-02) (Yassin) | Planned | 1/4 tasks completed | Contract + residual test | PR #47 merged 2026-12-10 (ee73567); appr |
| **419-G2** | §5 | Guardrail | AI mappings, assessments, recommendations and reviews are traceable to evidence and human-reviewed where impact is material. | AI & Guardrails (20%) | [A-08](../pm/TASKS.md#a-08) (Ahmed) | Planned | 0/1 tasks completed | Provenance labels; review queue; audit log | — |
| **419-G3** | §5 | Guardrail | Synthetic or anonymized enterprise data only; never send real records or personal data to external LLM APIs. | All | [A-01](../pm/TASKS.md#a-01) (Ahmed) | Planned | 0/1 tasks completed | Data review; D-005 provider rule | — |
| **419-R5** | §6 | Deliverable | Report, video, repo with frontend, backend, RAG pipelines, REST handlers, sample regulations, pre-loaded standards, mock payloads. | Technical Report & GitHub Repository (15%) | [A-10](../pm/TASKS.md#a-10) (Ahmed), [A-11](../pm/TASKS.md#a-11) (Ahmed), [G-02](../pm/TASKS.md#g-02) (Ganna), [G-11](../pm/TASKS.md#g-11) (Ganna), [H-09](../pm/TASKS.md#h-09) (Hamza) | Planned | 0/5 tasks completed | Deliverables checklist | — |
| **419-R4D** | §7 | Deliverable | Live dynamic risk dashboard updates, executive workflow walkthrough, 5-7 min; oral defense before CISO panel. | Live Purple Team Demo & Oral Defense (15%) | [A-10](../pm/TASKS.md#a-10) (Ahmed), [Y-14](../pm/TASKS.md#y-14) (Yassin) | Planned | 0/2 tasks completed | Timed rehearsals | — |
| **419-V1** | §3 challenge, §6-B | Graded challenge | Upload a new regulation; extract requirements, map, identify gaps and conflicts; produce an explainable mapping report. | Core (30%) + Report (15%) | [A-03](../pm/TASKS.md#a-03) (Ahmed), [A-04](../pm/TASKS.md#a-04) (Ahmed), [A-11](../pm/TASKS.md#a-11) (Ahmed) | Planned | 0/3 tasks completed | Demo with instructor-chosen document | — |
| **419-V2** | §6-A | Deliverable | Report shows at least one flagged framework conflict. | Report (15%) | [A-04](../pm/TASKS.md#a-04) (Ahmed), [A-11](../pm/TASKS.md#a-11) (Ahmed), [G-08](../pm/TASKS.md#g-08) (Ganna) | Planned | 0/3 tasks completed | Screenshot + report | — |
| **419-V3** | §6-B | Deliverable | Video - running the pluggable ISRM risk engine. | Report & repo (15%) | [A-05](../pm/TASKS.md#a-05) (Ahmed), [A-11](../pm/TASKS.md#a-11) (Ahmed) | Planned | 0/2 tasks completed | Video checklist | — |
| **419-V4** | §6-B | Deliverable | Video - BIA validation (both constraints) and HITL CISO sign-off. | Report & repo (15%) | [A-07](../pm/TASKS.md#a-07) (Ahmed), [A-11](../pm/TASKS.md#a-11) (Ahmed) | Planned | 1/2 tasks completed | Video checklist | PR #42 merged 2026-12-10 (2469e11). 34 u |
| **419-V5** | §6-B | Deliverable | Video - budget-constrained safeguard optimizer. | Report & repo (15%) | [A-11](../pm/TASKS.md#a-11) (Ahmed), [G-07](../pm/TASKS.md#g-07) (Ganna) | Planned | 0/2 tasks completed | Video checklist | — |

### Integrated Bonus Challenge

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **BONUS-1** | §1, §8 | Mandatory | The three systems operate as a connected workflow; information causes meaningful downstream behaviour. | End-to-end functional integration (25%) | [G-12](../pm/TASKS.md#g-12) (Ganna) | Planned | 0/1 tasks completed | Purple runner traces | — |
| **BONUS-2** | §2 | Mandatory | Same team of at most five; interfaces planned early; each course project stays identifiable and independently assessable. | Eligibility | [H-01](../pm/TASKS.md#h-01) (Hamza), [T-01](../pm/TASKS.md#t-01) (Yassin), [Y-01](../pm/TASKS.md#y-01) (Yassin) | Planned | 1/3 tasks completed | Repo structure + compose profiles | PR #9 merged 2026-12-05 with all 5 CI ch |
| **BONUS-3A** | §3-A | Mandatory | Coherent synthetic enterprise; Red and Blue interpret the same asset identities and criticality from GRC. | Integration (25%) | [A-01](../pm/TASKS.md#a-01) (Ahmed) | Planned | 0/1 tasks completed | Shared asset_ids in traces | — |
| **BONUS-3B** | §3-B | Mandatory | End-to-end flow GRC -> Red -> Blue -> GRC with tagged exercise, verified findings, explained detections, incident outcomes, risk/compliance updates. | Integration (25%) | [A-06](../pm/TASKS.md#a-06) (Ahmed), [G-12](../pm/TASKS.md#g-12) (Ganna) | Planned | 0/2 tasks completed | Purple run | — |
| **BONUS-3C** | §3-C | Mandatory | Shared identifiers, timestamps, severity semantics, status transitions, ownership; handle duplicate/delayed/missing/malformed/out-of-order events; validate data; explain provenance. | Interoperability & data integrity (20%) | [G-02](../pm/TASKS.md#g-02) (Ganna), [G-09](../pm/TASKS.md#g-09) (Ganna), [H-08](../pm/TASKS.md#h-08) (Hamza), [O-01](../pm/TASKS.md#o-01) (Omar), [Y-02](../pm/TASKS.md#y-02) (Yassin) | Planned | 2/5 tasks completed | Contracts, conventions, fault tests | PR #14 merged 2026-12-06 (approved by Ya; PR #47 merged 2026-12-10 (ee73567); appr |
| **BONUS-3D** | §3-D | Mandatory | Trace a risk or incident back to finding, telemetry, action and evidence; AI conclusions distinguishable from verified observations and human decisions. | Unified operational experience (5%) | [A-10](../pm/TASKS.md#a-10) (Ahmed), [G-10](../pm/TASKS.md#g-10) (Ganna), [O-08](../pm/TASKS.md#o-08) (Omar) | Planned | 0/3 tasks completed | Trace page with provenance | — |
| **BONUS-4** | §4 | Graded challenge | Unseen/modified targets, chains, evasive behaviour, rejected unverifiable exploits; closed-loop evasion round (extra credit). | Adversarial capability & verification (15%) | [T-05](../pm/TASKS.md#t-05) (Yassin), [Y-11](../pm/TASKS.md#y-11) (Yassin) | Planned | 0/2 tasks completed | Modified target runs; closed-loop analysis | — |
| **BONUS-5** | §5 | Mandatory | Validate AI outputs against evidence; explain model selection, prompts, context sources, evaluation, failure modes. | AI assurance & safety (10%) | [G-01](../pm/TASKS.md#g-01) (Ganna), [G-10](../pm/TASKS.md#g-10) (Ganna), [O-04](../pm/TASKS.md#o-04) (Omar), [O-09](../pm/TASKS.md#o-09) (Omar) | Planned | 1/4 tasks completed | LLM benchmark, model cards, injection tests | PR #1 merged to main. Branch feature/int |
| **BONUS-6** | §6 | Guardrail | Isolation, allowlist, no production bridging, synthetic data, authorization and auditability of high-impact actions. | AI assurance & safety (10%) | [H-02](../pm/TASKS.md#h-02) (Hamza), [O-05](../pm/TASKS.md#o-05) (Omar), [O-09](../pm/TASKS.md#o-09) (Omar), [Y-03](../pm/TASKS.md#y-03) (Yassin) | Planned | 1/4 tasks completed | Preflight, audit log, policy gate tests | PR #10 merged 2026-12-05, CI green on ma |
| **BONUS-7** | §7 | Deliverable | One continuous five-step Purple scenario; be ready for an instructor inject. | Integration (25%) + Defense (10%) | [G-12](../pm/TASKS.md#g-12) (Ganna) | Planned | 0/1 tasks completed | Rehearsal with surprise inject | — |
| **BONUS-8** | §4, §8 | Mandatory | Safe behaviour under partial outages, malformed events, stale data, uncertainty and component failure. | Resilience & failure handling (15%) | [G-09](../pm/TASKS.md#g-09) (Ganna), [H-08](../pm/TASKS.md#h-08) (Hamza) | Planned | 0/2 tasks completed | Fault-injection results | — |
| **BONUS-9** | §9 | Deliverable | Evidence pack - architecture/data-flow diagram, API contracts + examples, traced run, failure tests, approvals and AI-vs-verified record, team defense. | Technical defense & evidence (10%) | [G-09](../pm/TASKS.md#g-09) (Ganna), [G-10](../pm/TASKS.md#g-10) (Ganna), [T-03](../pm/TASKS.md#t-03) (Yassin) | Planned | 0/3 tasks completed | docs/bonus/EVIDENCE.md checklist | — |
| **BONUS-10** | §9 | Deliverable | Every team member can explain the integration and subsystem interfaces. | Technical defense & evidence (10%) | [T-04](../pm/TASKS.md#t-04) (Yassin), [Y-14](../pm/TASKS.md#y-14) (Yassin) | Planned | 0/2 tasks completed | Mock defense | — |
| **PROPOSAL-A5** | Proposal aim A5 | Team-proposed | Policy-to-Proof - translate a control into an approved test, verify, retest and link evidence. | Innovation (supports Bonus 3-D) | [A-12](../pm/TASKS.md#a-12) (Ahmed) | Stretch only (P2) | 0/1 tasks completed | One complete loop with before/after evidence | — |

### Administrative (team contract / submission)

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **ADMIN-01** | Steps 1-3 | Admin | Individual backgrounds, signed team contract and preliminary proposal submitted. | Course administration | [T-02](../pm/TASKS.md#t-02) (Yassin) | Planned | 0/1 tasks completed | Submission receipt | — |
| **ADMIN-02** | Team contract §5, §12 | Admin | Weekly meetings, written minutes, Projects board, documented decisions. | Team contract | [H-01](../pm/TASKS.md#h-01) (Hamza), [Y-01](../pm/TASKS.md#y-01) (Yassin) | Planned | 1/2 tasks completed | MEETINGS.md | PR #9 merged 2026-12-05 with all 5 CI ch |
| **ADMIN-03** | Contract §5 | Admin | Scope, safety or ethics questions go to the instructor. | Team contract | [Y-01](../pm/TASKS.md#y-01) (Yassin) | Planned | 0/1 tasks completed | Instructor answers recorded | — |
| **ADMIN-04** | Contract §5, §9 | Admin | Leader submits one package per course after all members review; AI assistance disclosed. | Course administration | [Y-14](../pm/TASKS.md#y-14) (Yassin) | Planned | 0/1 tasks completed | Receipts | — |

### Enterprise SRS v2.0 feature IDs, gates and open questions (6 Dec 2026)

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **M01-01** | SRS M01 | Mandatory (P0) | Synthetic enterprise asset & identity registry: web apps, APIs, LLM chatbots, AD servers, Linux hosts, firewalls; business owners; criticality tier 1-4; zero real PII. | 419-3 / NFR | [A-01](../pm/TASKS.md#a-01) (Ahmed) | Planned | 0/1 tasks completed | Asset register + PII review | — |
| **M01-02** | SRS M01 | Mandatory (P0) | API-01 GET /api/v1/assets/profile returns asset_id, hostname, ip_or_url, criticality_tier, mtd_minutes, rpo_minutes, applicable_standards in < 500 ms. | All-3 (20%) | [A-02](../pm/TASKS.md#a-02) (Ahmed), [G-12](../pm/TASKS.md#g-12) (Ganna), [G-13](../pm/TASKS.md#g-13) (Ganna), [Y-02](../pm/TASKS.md#y-02) (Yassin) | Planned | 1/4 tasks completed | Contract test + latency test | PR #47 merged 2026-12-10 (ee73567); appr |
| **M01-03** | SRS M01 | Mandatory (P0) | API-02 X-Exercise-Run-ID and X-Attack-Stage headers / syslog tags on Red traffic and Blue telemetry; used for correlation only, never as an ML feature. | 418-3 / 411-3 | [Y-02](../pm/TASKS.md#y-02) (Yassin), [Y-03](../pm/TASKS.md#y-03) (Yassin) | Planned | 1/2 tasks completed | Proxy logs show both headers; DEP-02 test | PR #47 merged 2026-12-10 (ee73567); appr |
| **M01-04** | SRS M01 | Mandatory (P0) | API-03 POST /api/v1/findings accepts standardized JSON and SARIF 2.1.0, validates the schema and rejects unverified findings. | 418-3 / 419-3 | [A-02](../pm/TASKS.md#a-02) (Ahmed), [G-12](../pm/TASKS.md#g-12) (Ganna), [G-13](../pm/TASKS.md#g-13) (Ganna), [Y-02](../pm/TASKS.md#y-02) (Yassin) | Planned | 1/4 tasks completed | 422 tests for bad schema and unverified finding; SARIF accepted | PR #47 merged 2026-12-10 (ee73567); appr |
| **M01-05** | SRS M01 | Mandatory (P0) | API-04 POST /api/v1/incidents accepts alerts, XAI explanation, MTTD/MTTC/MTTR and containment status into GRC. | 411-3 / 419-3 | [A-02](../pm/TASKS.md#a-02) (Ahmed), [G-12](../pm/TASKS.md#g-12) (Ganna), [G-13](../pm/TASKS.md#g-13) (Ganna), [O-01](../pm/TASKS.md#o-01) (Omar), [O-06](../pm/TASKS.md#o-06) (Omar), [Y-02](../pm/TASKS.md#y-02) (Yassin) | Planned | 2/6 tasks completed | Contract test | PR #14 merged 2026-12-06 (approved by Ya; PR #47 merged 2026-12-10 (ee73567); appr |
| **M01-06** | SRS M01 | Mandatory (P1) | Role-based workspaces for Red Operator, SOC Analyst, CISO/Risk Owner and Admin, with audited action logs. | All-5 (15%) | [A-10](../pm/TASKS.md#a-10) (Ahmed), [H-11](../pm/TASKS.md#h-11) (Hamza), [O-08](../pm/TASKS.md#o-08) (Omar) | Planned | 0/3 tasks completed | Role switch demo + audit log rows | — |
| **M02-01** | SRS M02 | Mandatory (P0) | Rank targets by criticality_tier and applicable regulatory exposure from API-01. | 418-3 (20%) | [Y-09](../pm/TASKS.md#y-09) (Yassin) | Planned | 0/1 tasks completed | Planner log shows order; ablation | — |
| **M02-02** | SRS M02 | Mandatory (P1) | Web & session: context-aware XSS (HTML body, attribute, inline JS), SQLi (error, boolean, time), SSRF, session fixation/hijacking, SOP/CORS, clickjacking. | 418-1 (30%) | [Y-06](../pm/TASKS.md#y-06) (Yassin), [Y-15](../pm/TASKS.md#y-15) (Yassin) | Planned | 0/2 tasks completed | Verified findings per item | — |
| **M02-03** | SRS M02 | Mandatory (P1) | Business logic & access control: IDOR (horizontal and vertical), price/role tampering, workflow skipping, privilege escalation. | 418-1 (30%) | [Y-07](../pm/TASKS.md#y-07) (Yassin) | Planned | 0/1 tasks completed | Two-account and workflow oracles | — |
| **M02-04** | SRS M02 | Mandatory (P1) | LLM & ML: direct/indirect prompt injection, system-prompt leakage, insecure output handling (LLM-generated XSS). | 418-1 (30%) | [Y-08](../pm/TASKS.md#y-08) (Yassin) | Planned | 0/1 tasks completed | Canary + browser oracles | — |
| **M02-05** | SRS M02 | Mandatory (P1) | Mobile backend & API: ingest captured REST/GraphQL traffic or OpenAPI; BOLA, weak JWT/bearer validation, exposed debug endpoints. | 418-1 (30%) | [Y-05](../pm/TASKS.md#y-05) (Yassin), [Y-07](../pm/TASKS.md#y-07) (Yassin), [Y-15](../pm/TASKS.md#y-15) (Yassin) | Planned | 0/3 tasks completed | Findings on crAPI from imported traffic/spec | — |
| **M03-01** | SRS M03 | Mandatory (P0) | Persistent session & memory store: cookies, JWTs, CSRF tokens, endpoints, failed payloads across agent loops. | 418-2 (20%) | [Y-09](../pm/TASKS.md#y-09) (Yassin) | Planned | 0/1 tasks completed | Unit test + run log | — |
| **M03-02** | SRS M03 | Mandatory (P1) | Reflection / parser context inspector: find sink context (HTML tag, JS string, SQL clause, URL) and mutate payloads. | 418-2 (20%) | [Y-09](../pm/TASKS.md#y-09) (Yassin) | Planned | 0/1 tasks completed | Context tests | — |
| **M03-03** | SRS M03 | Mandatory (P1) | Multi-step attack chain planner (mandatory): 2+ interacting weaknesses end to end against an unseen target. | 418-2 (20%) | [Y-11](../pm/TASKS.md#y-11) (Yassin) | Planned | 0/1 tasks completed | Chain verified on modified target | — |
| **M03-04** | SRS M03 | Mandatory (P0) | Loop prevention & rate governor: max step budget, duplicate payload hashing, throttling; never DoS a lab target. | 418-2 (20%) | [Y-09](../pm/TASKS.md#y-09) (Yassin) | Planned | 0/1 tasks completed | Budget and duplicate tests | — |
| **M04-01** | SRS M04 | Mandatory (P0) | Hard-coded target allowlist enforced before socket connection (127.0.0.1, localhost, lab subnets). | 418-2 (20%) | [Y-03](../pm/TASKS.md#y-03) (Yassin) | Planned | 0/1 tasks completed | Bypass tests 100% blocked | — |
| **M04-02** | SRS M04 | Mandatory (P0) | Headless browser and OOB verifier: XSS via DOM execution, blind SSRF via local OOB HTTP/DNS listener, blind SQLi via statistical response diffs. | 418-2 (20%) | [Y-06](../pm/TASKS.md#y-06) (Yassin), [Y-15](../pm/TASKS.md#y-15) (Yassin) | Planned | 0/2 tasks completed | Oracle tests | — |
| **M04-03** | SRS M04 | Mandatory (P0) | Anti-hallucination gate: 0% unverified findings exported. | 418-2 (20%) | [Y-06](../pm/TASKS.md#y-06) (Yassin), [Y-10](../pm/TASKS.md#y-10) (Yassin) | Planned | 0/2 tasks completed | Export gate test | — |
| **M04-04** | SRS M04 | Mandatory (P1) | Chained JSON & SARIF 2.1.0 export with CWE, STRIDE, ATT&CK, CVSS vector, reproducible PoC and ordered chain_steps array. | 418-3 (20%) | [Y-10](../pm/TASKS.md#y-10) (Yassin) | Planned | 0/1 tasks completed | SARIF validation; schema test | — |
| **M05-01** | SRS M05 | Mandatory (P0) | Multi-vendor perimeter collector: 2+ sources (e.g. FortiGate, Cisco, Suricata/pfSense). | 411-1 (30%) | [H-04](../pm/TASKS.md#h-04) (Hamza), [H-05](../pm/TASKS.md#h-05) (Hamza) | Planned | 0/2 tasks completed | Logs from 2 vendors parsed | — |
| **M05-02** | SRS M05 | Mandatory (P0) | Windows & AD collector: 4624/4625, 4769, 4688, WMI/Registry persistence, without degrading host performance. | 411-1 (30%) | [H-03](../pm/TASKS.md#h-03) (Hamza), [H-05](../pm/TASKS.md#h-05) (Hamza) | Planned | 0/2 tasks completed | Event list + agent CPU/RAM measured | — |
| **M05-03** | SRS M05 | Mandatory (P0) | Linux collector: auth.log, syslog, auditd (sudo, cron/systemd persistence, abnormal outbound sockets). | 411-1 (30%) | [H-03](../pm/TASKS.md#h-03) (Hamza), [H-05](../pm/TASKS.md#h-05) (Hamza) | Planned | 0/2 tasks completed | auditd rules + parsed events | — |
| **M05-04** | SRS M05 | Mandatory (P0) | Unified ECS/OCSF-aligned schema: timestamp_utc, src_ip, dst_ip, host_id, user, process, mitre_hint, raw_log. | 411-1 (30%) | [H-06](../pm/TASKS.md#h-06) (Hamza) | Planned | 0/1 tasks completed | normalized_event schema + parser tests | — |
| **M06-01** | SRS M06 | Mandatory (P1) | Correlation rules across network and host logs (e.g. T1558.003, T1110.003, T1557.002). | 411-1 (30%) | [O-02](../pm/TASKS.md#o-02) (Omar), [O-03](../pm/TASKS.md#o-03) (Omar) | Planned | 0/2 tasks completed | Rule tests on scenarios | — |
| **M06-02** | SRS M06 | Mandatory (P1) | Behavioral ML on features such as auth burst rate, DNS query entropy, lateral-movement graph, with a balanced dataset. | 411-2 (20%) | [G-03](../pm/TASKS.md#g-03) (Ganna), [G-04](../pm/TASKS.md#g-04) (Ganna) | Planned | 0/2 tasks completed | Dataset datasheet + model | — |
| **M06-03** | SRS M06 | Mandatory (P0) | XAI rationale on every detection and response: contributing features (e.g. SHAP), log evidence, reasoning; not a bare score. | 411-2 (20%) | [G-04](../pm/TASKS.md#g-04) (Ganna), [O-05](../pm/TASKS.md#o-05) (Omar) | Planned | 0/2 tasks completed | Explanation validator test | — |
| **M06-04** | SRS M06 | Mandatory (P1) | LLM/RAG triage with MITRE ATT&CK + GRC asset criticality; concise analyst incident briefs. | 411-2 (20%) | [O-04](../pm/TASKS.md#o-04) (Omar) | Planned | 0/1 tasks completed | Triage tests | — |
| **M06-05** | SRS M06 | Mandatory (P0) | Confusion matrix (TP/TN/FP/FN, P/R/F1/Accuracy) on a labelled mixed-OS test set + threshold trade-off. | 411-2 (20%) | [G-05](../pm/TASKS.md#g-05) (Ganna) | Planned | 0/1 tasks completed | Evaluation script | — |
| **M07-01** | SRS M07 | Mandatory (P1) | Vendor-neutral action layer: Block IP / Isolate Host / Disable User mapped to vendor drivers. | 411-2 (20%) | [H-07](../pm/TASKS.md#h-07) (Hamza) | Planned | 0/1 tasks completed | Adapter tests | — |
| **M07-02** | SRS M07 | Mandatory (P0) | Tiered autonomy: auto-contain Tier 3/4 assets when confidence >= threshold; Tier 1/2 pause for human approval with XAI rationale. | 411-2 (20%) | [O-05](../pm/TASKS.md#o-05) (Omar) | Planned | 0/1 tasks completed | Gate tests per tier | — |
| **M07-03** | SRS M07 | Mandatory (P0) | Self-DoS guardrails: protected allowlist (DCs, gateways, SIEM/GRC servers). | 411-2 (20%) | [H-07](../pm/TASKS.md#h-07) (Hamza), [O-05](../pm/TASKS.md#o-05) (Omar) | Planned | 0/2 tasks completed | Never-block test | — |
| **M07-04** | SRS M07 | Mandatory (P1) | Virtual patch validation by replaying Red PoCs; export mttd_sec, mttc_sec, mttr_sec to GRC. | 411-3 (20%) | [O-06](../pm/TASKS.md#o-06) (Omar), [O-07](../pm/TASKS.md#o-07) (Omar) | Planned | 0/2 tasks completed | Before/after replay + contract test | — |
| **M08-01** | SRS M08 | Mandatory (P0) | Pre-loaded KB: ISO/IEC 27001, ISO/IEC 42001, PCI-DSS, GDPR, NIST SP 800-53/30, Egypt PDPL (Law 151/2020). | 419-1 (30%) | [G-06](../pm/TASKS.md#g-06) (Ganna) | Planned | 0/1 tasks completed | KB retrieval tests | — |
| **M08-02** | SRS M08 | Mandatory (P1) | Upload any unseen regulation PDF; clauses -> obligations with page/article citations; indexed at once. | 419-1 (30%) | [A-03](../pm/TASKS.md#a-03) (Ahmed) | Planned | 0/1 tasks completed | Unseen upload demo | — |
| **M08-03** | SRS M08 | Mandatory (P1) | Three-tier policy hierarchy: Executive Policy -> Control Standard -> SOP, traceable. | 419-1 (30%) | [A-09](../pm/TASKS.md#a-09) (Ahmed) | Planned | 0/1 tasks completed | Generated documents | — |
| **M08-04** | SRS M08 | Mandatory (P1) | AI model governance registry (ISO 42001 & PDPL): data minimization, autonomy limits, prompt-injection controls, privacy compliance. | 419-1 (30%) | [A-09](../pm/TASKS.md#a-09) (Ahmed) | Planned | 0/1 tasks completed | Register in repo | — |
| **M09-01** | SRS M09 | Mandatory (P1) | Many-to-many mapping: Equivalent, Overlapping, Partially Overlapping, Framework-Specific. | 419-1 (30%) | [A-04](../pm/TASKS.md#a-04) (Ahmed) | Planned | 0/1 tasks completed | Mapping report | — |
| **M09-02** | SRS M09 | Mandatory (P0) | Rationale and clause evidence for every mapping; never similarity alone. | 419-1 (30%) | [A-04](../pm/TASKS.md#a-04) (Ahmed), [G-08](../pm/TASKS.md#g-08) (Ganna) | Planned | 0/2 tasks completed | Quote check + gold set | — |
| **M09-03** | SRS M09 | Mandatory (P1) | Gap & drift analyzer; flag compliance drift when Red exploits succeed. | 419-1 (30%) | [A-04](../pm/TASKS.md#a-04) (Ahmed), [A-06](../pm/TASKS.md#a-06) (Ahmed) | Planned | 0/2 tasks completed | Gap list + drift event | — |
| **M09-04** | SRS M09 | Mandatory (P1) | Traceability graph: clause -> control -> policy/SOP -> Red/Blue evidence -> risk item. | 419-1 (30%) | [A-04](../pm/TASKS.md#a-04) (Ahmed) | Planned | 0/1 tasks completed | Graph query | — |
| **M10-01** | SRS M10 | Mandatory (P1) | Pluggable ISRM scoring: OCTAVE Allegro, CRAMM, MEHARI, EBIOS, ISO 27005 / NIST SP 800-30 with transparent weights. | 419-1 (30%) | [A-05](../pm/TASKS.md#a-05) (Ahmed) | Planned | 0/1 tasks completed | Same asset scored by each method | — |
| **M10-02** | SRS M10 | Mandatory (P1) | AI-assisted dependency, SPOF and STRIDE modelling from the asset graph. | 419-1 (30%) | [A-05](../pm/TASKS.md#a-05) (Ahmed) | Planned | 0/1 tasks completed | Reviewed STRIDE/SPOF list | — |
| **M10-03** | SRS M10 | Mandatory (P0) | Live inherent-risk elevation from verified Red findings (API-03). | 419-3 (20%) | [A-06](../pm/TASKS.md#a-06) (Ahmed) | Planned | 0/1 tasks completed | Risk change test | — |
| **M10-04** | SRS M10 | Mandatory (P0) | Live residual-risk recalculation from Blue outcomes (API-04) with before/after deltas. | 419-3 (20%) | [A-06](../pm/TASKS.md#a-06) (Ahmed) | Planned | 0/1 tasks completed | Residual change test | — |
| **M11-01** | SRS M11 | Mandatory (P1) | Four-strategy workbench: Mitigate, Transfer, Avoid, Accept for every risk. | 419-2 (20%) | [A-08](../pm/TASKS.md#a-08) (Ahmed) | Planned | 0/1 tasks completed | UI + data model | — |
| **M11-02** | SRS M11 | Mandatory (P1) | Deterministic budget-constrained ROI optimizer (knapsack / ILP). | 419-2 (20%) | [G-07](../pm/TASKS.md#g-07) (Ganna) | Planned | 0/1 tasks completed | Budget change test | — |
| **M11-03** | SRS M11 | Mandatory (P0) | Risk acceptance / policy exception locked in PENDING_CISO_APPROVAL until a CISO records a signed rationale. | 419-2 (20%) | [A-08](../pm/TASKS.md#a-08) (Ahmed) | Planned | 0/1 tasks completed | 403/lock test | — |
| **M12-01** | SRS M12 | Mandatory (P0) | BIA invariant RTO + WRT <= MTD; RPO tracked separately; invalid input rejected. | 419-2 (20%) | [A-07](../pm/TASKS.md#a-07) (Ahmed) | Planned | ✅ All linked tasks completed (verify before claiming) | Unit tests | PR #42 merged 2026-12-10 (2469e11). 34 u |
| **M12-02** | SRS M12 | Mandatory (P1) | Off-site resumption recommender (cold/warm/hot/mirrored/shared) and SLA auditor for vague clauses. | 419-2 (20%) | [A-07](../pm/TASKS.md#a-07) (Ahmed) | Planned | ✅ All linked tasks completed (verify before claiming) | Recommender + SLA report | PR #42 merged 2026-12-10 (2469e11). 34 u |
| **M12-03** | SRS M12 | Mandatory (P1) | CSIRT escalation matrix and live breach-notification countdown (GDPR 72 h, Egypt PDPL). | 419-2 (20%) | [A-08](../pm/TASKS.md#a-08) (Ahmed) | Planned | 0/1 tasks completed | Timer demo | — |
| **M12-04** | SRS M12 | Mandatory (P1) | Automated AAR from Blue timelines: MTTD/MTTC/MTTR vs SLA + policy-update recommendations. | 419-2 (20%) | [A-08](../pm/TASKS.md#a-08) (Ahmed) | Planned | 0/1 tasks completed | AAR on incident close | — |
| **E01-01** | SRS E01 | Stretch (P2) | Adaptive WAF / rate-limit evasion (403/429 -> change timing, encoding or route). | 418-2 (20%) | [Y-12](../pm/TASKS.md#y-12) (Yassin) | Stretch only (P2) | 0/1 tasks completed | Strategy switch in log | — |
| **E02-01** | SRS E02 | Stretch (P2) | Concept-drift detection and safe fallback on an unseen attack variant. | 411-2 (20%) | [G-05](../pm/TASKS.md#g-05) (Ganna) | Planned | 0/1 tasks completed | Drift test | — |
| **E03-01** | SRS E03 | Stretch (P2) | Conflicting regulatory obligations detector with human legal review. | 419-1 (30%) | [A-04](../pm/TASKS.md#a-04) (Ahmed) | Planned | 0/1 tasks completed | Seeded conflict flagged | — |
| **E04-01** | SRS E04 | Stretch (P2) | Unified RBAC & SSO simulation across portals with tamper-evident append-only audit log. | Bonus (10%) | [H-11](../pm/TASKS.md#h-11) (Hamza) | Planned | 0/1 tasks completed | Role tests + audit chain check | — |
| **E05-01** | SRS E05 | Stretch (P2) | FinOps: per-run LLM token usage, cost and latency per module; token budgets; unit economics on the Admin dashboard. | Canvas / Report (15%) | [G-14](../pm/TASKS.md#g-14) (Ganna), [H-11](../pm/TASKS.md#h-11) (Hamza) | Planned | 0/2 tasks completed | Admin page + report table | — |
| **E06-01** | SRS E06 | Bonus (P3) | AI quality gates (citation validity, PoC precision, XAI completeness) and provider fallback / queuing on LLM timeout. | Bonus (10%) | [G-09](../pm/TASKS.md#g-09) (Ganna), [G-14](../pm/TASKS.md#g-14) (Ganna) | Planned | 0/2 tasks completed | Timeout test | — |
| **E07-01** | SRS E07 | Bonus (P3) | End-to-end trace timeline: asset -> exercise -> chain -> alert -> SOAR -> residual risk -> AAR. | Bonus (5%) | [G-10](../pm/TASKS.md#g-10) (Ganna) | Planned | 0/1 tasks completed | Trace page | — |
| **E08-01** | SRS E08 | Bonus (P3) | Chaos resilience (duplicates, out-of-order, malformed JSON -> 422, peer outage) and live closed-loop evasion round. | Bonus (40%) | [G-09](../pm/TASKS.md#g-09) (Ganna), [H-08](../pm/TASKS.md#h-08) (Hamza), [T-05](../pm/TASKS.md#t-05) (Yassin) | Planned | 0/3 tasks completed | Fault-injection report | — |
| **ASM-04** | SRS §4.1 A-04 | Mandatory (P0) | Dual-mode deployment: Standalone (mock JSON fixtures for peers) and Integrated (live HTTP). | All | [G-02](../pm/TASKS.md#g-02) (Ganna), [G-13](../pm/TASKS.md#g-13) (Ganna), [O-11](../pm/TASKS.md#o-11) (Omar), [Y-02](../pm/TASKS.md#y-02) (Yassin) | Planned | 1/4 tasks completed | Each service runs alone against mocks | PR #47 merged 2026-12-10 (ee73567); appr |
| **DEP-01** | SRS §4.2 | Open question | Answer in the team SRS: exact JSON Schema / OpenAPI contract and UTC timestamp format, frozen at Gate 1. | All | [O-11](../pm/TASKS.md#o-11) (Omar), [Y-02](../pm/TASKS.md#y-02) (Yassin) | Planned | 1/2 tasks completed | SRS section + tagged contracts | PR #47 merged 2026-12-10 (ee73567); appr |
| **DEP-02** | SRS §4.2 | Open question | Prove X-Exercise-Run-ID is used only for correlation/scoring and is stripped before ML feature extraction. | 411-2 / oral | [G-04](../pm/TASKS.md#g-04) (Ganna), [H-06](../pm/TASKS.md#h-06) (Hamza), [O-11](../pm/TASKS.md#o-11) (Omar) | Planned | 0/3 tasks completed | Unit test + SRS section | — |
| **OQ-01** | SRS §4.2 | Open question | Which tasks use local LLMs vs external APIs, and how the team stays in its token budget. | All | [G-01](../pm/TASKS.md#g-01) (Ganna), [G-14](../pm/TASKS.md#g-14) (Ganna), [O-11](../pm/TASKS.md#o-11) (Omar), [O-12](../pm/TASKS.md#o-12) (Omar) | Planned | 1/4 tasks completed | SRS section + FinOps data | PR #1 merged to main. Branch feature/int |
| **OQ-02** | SRS §4.2 | Open question | How the Red agent compresses long HTTP responses in a 5-step chain without exceeding tokens or looping. | 418-2 | [O-11](../pm/TASKS.md#o-11) (Omar), [Y-09](../pm/TASKS.md#y-09) (Yassin) | Planned | 0/2 tasks completed | SRS section + planner code | — |
| **OQ-03** | SRS §4.2 | Open question | Which concrete firewall/OS drivers the SOAR adapter implements. | 411-2 | [H-07](../pm/TASKS.md#h-07) (Hamza), [O-11](../pm/TASKS.md#o-11) (Omar) | Planned | 0/2 tasks completed | SRS section + adapters | — |
| **OQ-04** | SRS §4.2 | Open question | How the UI shows both legal citations of a conflict to the human reviewer. | 419-1 | [A-04](../pm/TASKS.md#a-04) (Ahmed), [O-11](../pm/TASKS.md#o-11) (Omar) | Planned | 0/2 tasks completed | SRS section + UI | — |
| **SRS-DOC** | SRS §7 Gate 1 | Deliverable | Team SRS with concrete designs for M01-M12 and E01-E08, traced to tasks. | All-5 (15%) | [A-13](../pm/TASKS.md#a-13) (Ahmed), [G-15](../pm/TASKS.md#g-15) (Ganna), [H-12](../pm/TASKS.md#h-12) (Hamza), [O-11](../pm/TASKS.md#o-11) (Omar), [O-13](../pm/TASKS.md#o-13) (Omar), [Y-16](../pm/TASKS.md#y-16) (Yassin) | Planned | 1/6 tasks completed | Document reviewed by all | PR #26 merged 2026-12-08 (CI lint, contr |
| **CANVAS-1** | SRS §5 | Deliverable | One-page Business Model Canvas with AI FinOps cost structure. | All-5 (15%) | [O-12](../pm/TASKS.md#o-12) (Omar) | Planned | 0/1 tasks completed | Canvas PDF | — |
| **GATE-0** | SRS §7 | Deliverable | Repo hardening: branch protection, PR templates, .gitignore, secret scanning. | Report & repo | [H-01](../pm/TASKS.md#h-01) (Hamza), [Y-01](../pm/TASKS.md#y-01) (Yassin) | Planned | 1/2 tasks completed | CI + settings | PR #9 merged 2026-12-05 with all 5 CI ch |
| **GATE-1** | SRS §7 | Deliverable | Architecture Review Board: SRS + Canvas + frozen OpenAPI/JSON schemas; 10-min review with Dr. Hataba before scaling code. | Report & repo | [A-13](../pm/TASKS.md#a-13) (Ahmed), [G-15](../pm/TASKS.md#g-15) (Ganna), [H-12](../pm/TASKS.md#h-12) (Hamza), [O-11](../pm/TASKS.md#o-11) (Omar), [O-12](../pm/TASKS.md#o-12) (Omar), [O-13](../pm/TASKS.md#o-13) (Omar), [Y-01](../pm/TASKS.md#y-01) (Yassin), [Y-02](../pm/TASKS.md#y-02) (Yassin), [Y-16](../pm/TASKS.md#y-16) (Yassin) | Planned | 2/9 tasks completed | ARB held | PR #26 merged 2026-12-08 (CI lint, contr; PR #47 merged 2026-12-10 (ee73567); appr |
| **GATE-2** | SRS §7 | Deliverable | Alpha smoke test: each subsystem builds with docker-compose up using mock fixtures; API-01 -> API-03 -> API-04 without schema errors. | Report & repo | [G-02](../pm/TASKS.md#g-02) (Ganna), [G-13](../pm/TASKS.md#g-13) (Ganna) | Planned | 0/2 tasks completed | Smoke test log | — |
| **GATE-3** | SRS §7 | Deliverable | Chaos QA: API timeouts, duplicates, drift; videos; 8-10 p reports with 3-4 ADRs. | Report & repo | [A-11](../pm/TASKS.md#a-11) (Ahmed), [G-09](../pm/TASKS.md#g-09) (Ganna), [O-10](../pm/TASKS.md#o-10) (Omar), [Y-13](../pm/TASKS.md#y-13) (Yassin) | Planned | 0/4 tasks completed | Fault report + drafts | — |
| **GATE-4** | SRS §7 | Deliverable | Per-course 5-7 min live demos, joint Purple demo (+ optional evasion round), individual oral defense. | Live demo (15%) | [Y-14](../pm/TASKS.md#y-14) (Yassin) | Planned | 0/1 tasks completed | Rehearsals | — |

<!-- AUTO:END -->
