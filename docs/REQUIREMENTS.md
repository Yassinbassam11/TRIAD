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

- Requirements tracked: **90**
- Planned (at least one P0/P1 task): **88**
- Stretch only: **2**
- Not covered: **0** 
- Achieved marks: **none yet** — marks are only known after grading. Completion here means tasks are done, not that marks are earned.

### General engineering expectations

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **GEN-01** | Engineering Expectations | Mandatory | Demonstrations withstand unseen or modified scenarios, failure conditions, noisy inputs and adversarial behaviour. | All demos | [QA-03](../pm/TASKS.md#qa-03) (Ganna), [QA-05](../pm/TASKS.md#qa-05) (Ganna), [RED-08](../pm/TASKS.md#red-08) (Yassin) | Planned | 0/3 tasks completed | Modified-target runs, drift test, fault-injection suite | — |
| **GEN-02** | Engineering Expectations / Bonus 5 | Mandatory | AI-generated code and findings are reviewed, tested, understood and defended by students. | Oral defense; AI assurance | [AI-04](../pm/TASKS.md#ai-04) (Omar), [DOC-05](../pm/TASKS.md#doc-05) (Yassin), [INF-02](../pm/TASKS.md#inf-02) (Hamza) | Planned | 0/3 tasks completed | PR reviews, CI, AI disclosure, mock defense | — |

### CNC 418 — Red Team

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **418-R1** | §2 | Mandatory | Offensive depth across all four domains without relying on simple CLI wrappers. | Core Domain Engineering (30%) | [INF-09](../pm/TASKS.md#inf-09) (Hamza), [RED-02](../pm/TASKS.md#red-02) (Yassin), [RED-04](../pm/TASKS.md#red-04) (Omar), [RED-05](../pm/TASKS.md#red-05) (Omar), [RED-06](../pm/TASKS.md#red-06) (Omar) | Planned | 0/5 tasks completed | Verified findings per domain + negative controls | — |
| **418-D1** | §2.1 | Mandatory | Web & session - context-aware XSS, SQLi, SSRF, session fixation/hijacking, SOP/CORS misconfig, clickjacking. | Core Domain Engineering (30%) | [RED-06](../pm/TASKS.md#red-06) (Omar) | Planned | 0/1 tasks completed | Oracle tests with positive and negative fixtures | — |
| **418-D2** | §2.2 | Mandatory | Business logic & access control - IDOR, parameter tampering, workflow bypass, privilege escalation. | Core Domain Engineering (30%) | [RED-05](../pm/TASKS.md#red-05) (Omar) | Planned | 0/1 tasks completed | Two-account and workflow replay oracles | — |
| **418-D3** | §2.3 | Mandatory | LLM & ML attacks - direct/indirect prompt injection, system-prompt extraction, insecure output handling. | Core Domain Engineering (30%) | [RED-04](../pm/TASKS.md#red-04) (Omar) | Planned | 0/1 tasks completed | Canary and browser-callback oracles | — |
| **418-D4** | §2.4 | Mandatory | Mobile backend & API - BOLA, insecure token handling, exposed backend endpoints. | Core Domain Engineering (30%) | [RED-05](../pm/TASKS.md#red-05) (Omar) | Planned | 0/1 tasks completed | BOLA two-account oracle on crAPI; token tests | — |
| **418-R2** | §4-A, §4-C | Mandatory | Context-aware payload generation and programmatic PoC verification (anti-hallucination). | AI Intelligence, Automation & Guardrails (20%) | [RED-03](../pm/TASKS.md#red-03) (Yassin), [RED-07](../pm/TASKS.md#red-07) (Yassin) | Planned | 0/2 tasks completed | Decision logs; export gate test; bait endpoint = 0 findings | — |
| **418-R3** | §3 | Graded challenge | Intelligent multi-step attack chain against an unseen target with multiple interacting weaknesses. | AI Intelligence (20%) + Live demo (15%) | [RED-03](../pm/TASKS.md#red-03) (Yassin), [RED-08](../pm/TASKS.md#red-08) (Yassin) | Planned | 0/2 tasks completed | Chain verified step by step on a modified target | — |
| **418-R3S** | §3 | Stretch | Recognize WAF/rate-limit blocking and adapt timing, encoding or path. | AI Intelligence (20%) | [RED-10](../pm/TASKS.md#red-10) (Yassin) | Stretch only (P2) | 0/1 tasks completed | Logs show strategy switch after block | — |
| **418-R4** | §6 | Guardrail | All testing in isolated/local/approved labs; hard-coded target allowlist in the transport layer. | AI Intelligence, Automation & Guardrails (20%) | [INF-03](../pm/TASKS.md#inf-03) (Hamza), [INF-04](../pm/TASKS.md#inf-04) (Hamza), [INF-08](../pm/TASKS.md#inf-08) (Hamza), [INF-09](../pm/TASKS.md#inf-09) (Hamza), [RED-01](../pm/TASKS.md#red-01) (Yassin) | Planned | 0/5 tasks completed | Allowlist bypass tests 100% blocked; preflight passes | — |
| **418-G1** | §6, §7-B | Guardrail | Show enforcement of the hard-coded allowlist (demo + code). | AI Intelligence (20%) | [RED-01](../pm/TASKS.md#red-01) (Yassin) | Planned | 0/1 tasks completed | Video clip of blocked out-of-scope request | — |
| **418-Q-A** | §4-A | Deliverable | Answer - AI orchestration and planning (prioritization with GRC context, state & memory, context awareness). | Report (15%) / Core (30%) | [RED-03](../pm/TASKS.md#red-03) (Yassin) | Planned | 0/1 tasks completed | Report section reviewed against questions | — |
| **418-Q-B** | §4-B | Deliverable | Answer - tooling & execution interface (HTTP, headless browser, proxy, mobile & LLM surfaces). | Report (15%) | [RED-02](../pm/TASKS.md#red-02) (Yassin) | Planned | 0/1 tasks completed | Report section | — |
| **418-Q-C** | §4-C | Deliverable | Answer - verification & anti-hallucination; noise & rate control. | Report (15%) / AI (20%) | [RED-04](../pm/TASKS.md#red-04) (Omar), [RED-05](../pm/TASKS.md#red-05) (Omar), [RED-06](../pm/TASKS.md#red-06) (Omar), [RED-07](../pm/TASKS.md#red-07) (Yassin) | Planned | 0/4 tasks completed | Report section + oracle tests | — |
| **418-I1** | §4-D, §5 | Mandatory | Ingest GRC asset profiles (criticality_tier, mtd_minutes, applicable_standards) to prioritize targets. | Cross-Course Interoperability (20%) | [GRC-02](../pm/TASKS.md#grc-02) (Ahmed), [INT-01](../pm/TASKS.md#int-01) (Yassin), [RED-03](../pm/TASKS.md#red-03) (Yassin) | Planned | 0/3 tasks completed | Ablation with/without GRC priority | — |
| **418-I2** | §4-D, §5 | Mandatory | Tag traffic with X-Exercise-Run-ID; export verified findings as JSON and SARIF 2.1.0 (chains as step sequences) to Blue and GRC. | Cross-Course Interoperability (20%) | [INT-01](../pm/TASKS.md#int-01) (Yassin), [INT-03](../pm/TASKS.md#int-03) (Hamza), [RED-09](../pm/TASKS.md#red-09) (Yassin) | Planned | 0/3 tasks completed | SARIF schema validation; GRC/Blue received records | — |
| **418-R5** | §7 | Deliverable | 8-10 page PDF report, 3-5 min video, reproducible Docker repo with prompts, payloads, mock peer payloads, README; balanced contribution. | Technical Report & GitHub Repository (15%) | [AI-01](../pm/TASKS.md#ai-01) (Ganna), [DOC-01](../pm/TASKS.md#doc-01) (Yassin), [INF-01](../pm/TASKS.md#inf-01) (Hamza), [INF-02](../pm/TASKS.md#inf-02) (Hamza), [INF-04](../pm/TASKS.md#inf-04) (Hamza), [INF-10](../pm/TASKS.md#inf-10) (Hamza), [INT-04](../pm/TASKS.md#int-04) (Ganna), [PM-04](../pm/TASKS.md#pm-04) (Yassin), [QA-01](../pm/TASKS.md#qa-01) (Ganna) | Planned | 0/9 tasks completed | Deliverables checklist | — |
| **418-R4D** | §8 | Deliverable | 5-7 min live run against an unseen benchmark target; every member defends any code. | Live Purple Team Demo & Oral Defense (15%) | [DOC-05](../pm/TASKS.md#doc-05) (Yassin), [DOC-06](../pm/TASKS.md#doc-06) (Yassin) | Planned | 0/2 tasks completed | Timed rehearsals; mock defense | — |
| **418-V1** | §7-B | Deliverable | Video - initialization, isolated environment, architecture, ingested GRC asset context. | Report & repo (15%) | [DOC-01](../pm/TASKS.md#doc-01) (Yassin), [QA-06](../pm/TASKS.md#qa-06) (Ganna), [UI-04](../pm/TASKS.md#ui-04) (Yassin) | Planned | 0/3 tasks completed | Video checklist | — |
| **418-V2** | §7-B | Deliverable | Video - agent reasoning, adapting payloads, multi-step chain across at least two domains. | Report & repo (15%) | [DOC-01](../pm/TASKS.md#doc-01) (Yassin), [QA-06](../pm/TASKS.md#qa-06) (Ganna), [RED-08](../pm/TASKS.md#red-08) (Yassin) | Planned | 0/3 tasks completed | Video checklist | — |
| **418-V3** | §7-B | Deliverable | Video - deterministic anti-hallucination verification and allowlist enforcement. | Report & repo (15%) | [DOC-01](../pm/TASKS.md#doc-01) (Yassin), [QA-06](../pm/TASKS.md#qa-06) (Ganna), [UI-04](../pm/TASKS.md#ui-04) (Yassin) | Planned | 0/3 tasks completed | Video checklist | — |
| **418-V4** | §7-B | Deliverable | Video - live export of JSON/SARIF to Blue and GRC endpoints. | Report & repo (15%) | [DOC-01](../pm/TASKS.md#doc-01) (Yassin), [RED-09](../pm/TASKS.md#red-09) (Yassin) | Planned | 0/2 tasks completed | Video checklist | — |

### CNC 411 — Blue Team

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **411-R1** | §2.1 | Mandatory | Collect and normalize logs from heterogeneous perimeter devices plus Windows (AD) and Linux endpoints into a unified schema. | Core Domain Engineering (30%) | [BLU-01](../pm/TASKS.md#blu-01) (Hamza), [BLU-02](../pm/TASKS.md#blu-02) (Hamza), [INF-03](../pm/TASKS.md#inf-03) (Hamza), [INF-05](../pm/TASKS.md#inf-05) (Hamza), [INF-06](../pm/TASKS.md#inf-06) (Omar), [INF-07](../pm/TASKS.md#inf-07) (Hamza) | Planned | 0/6 tasks completed | Parser unit tests; source checklist | — |
| **411-G1** | §9 rubric | Mandatory | Rubric names multi-vendor network gear (Fortinet/Cisco) and mixed OS endpoints explicitly. | Core Domain Engineering (30%) | [BLU-01](../pm/TASKS.md#blu-01) (Hamza), [BLU-02](../pm/TASKS.md#blu-02) (Hamza), [INF-05](../pm/TASKS.md#inf-05) (Hamza), [INF-06](../pm/TASKS.md#inf-06) (Omar), [INF-07](../pm/TASKS.md#inf-07) (Hamza) | Planned | 0/5 tasks completed | FortiGate/ASA logs parsed; same rule fires across vendors | — |
| **411-G3** | §6 | Guardrail | Containment has explicit safety boundaries; never disrupt legitimate users, critical or out-of-scope systems; never bridge to university networks. | AI & Guardrails (20%) | [BLU-06](../pm/TASKS.md#blu-06) (Omar), [BLU-07](../pm/TASKS.md#blu-07) (Hamza), [INT-06](../pm/TASKS.md#int-06) (Ahmed) | Planned | 0/3 tasks completed | Never-block list tests; preflight | — |
| **411-R2** | §2.2 | Mandatory | ML or LLM components detect anomalous behaviour and assist analysts with alert contextualization. | AI Intelligence, Automation & Guardrails (20%) | [AI-01](../pm/TASKS.md#ai-01) (Ganna), [AI-03](../pm/TASKS.md#ai-03) (Ganna), [BLU-04](../pm/TASKS.md#blu-04) (Omar), [BLU-05](../pm/TASKS.md#blu-05) (Omar) | Planned | 0/4 tasks completed | ML alerts + LLM triage on scenarios | — |
| **411-R3** | §2.3 | Mandatory | Vendor-neutral SOAR playbooks enforce containment across firewalls and OSes, automatic for low-impact actions. | AI & Guardrails (20%) | [BLU-06](../pm/TASKS.md#blu-06) (Omar), [BLU-07](../pm/TASKS.md#blu-07) (Hamza), [INF-07](../pm/TASKS.md#inf-07) (Hamza) | Planned | 0/3 tasks completed | Adapter tests on two vendors + Windows + Linux | — |
| **411-R4** | §2.4 | Mandatory | At least three distinct multi-stage attack scenarios spanning network, Windows/AD and Linux. | Live demo (15%) | [BLU-03](../pm/TASKS.md#blu-03) (Ganna), [INF-05](../pm/TASKS.md#inf-05) (Hamza), [INF-06](../pm/TASKS.md#inf-06) (Omar), [INF-08](../pm/TASKS.md#inf-08) (Hamza), [INF-09](../pm/TASKS.md#inf-09) (Hamza) | Planned | 0/5 tasks completed | Scenario manifests + detections | — |
| **411-X1** | §3 | Mandatory | Every AI detection, classification, assessment and response recommendation has an evidence-backed explanation; confidence is not an explanation. | AI & Guardrails (20%) | [AI-03](../pm/TASKS.md#ai-03) (Ganna), [BLU-05](../pm/TASKS.md#blu-05) (Omar), [BLU-06](../pm/TASKS.md#blu-06) (Omar), [UI-02](../pm/TASKS.md#ui-02) (Omar) | Planned | 0/4 tasks completed | Explanation validator test | — |
| **411-X2** | §3 | Mandatory | Automated response decisions are traceable, auditable and justified (account disable, isolation, blocking). | AI & Guardrails (20%) | [AI-03](../pm/TASKS.md#ai-03) (Ganna), [BLU-06](../pm/TASKS.md#blu-06) (Omar) | Planned | 0/2 tasks completed | Audit log entries per action | — |
| **411-X3** | §3 | Mandatory | Confusion matrix (TP/TN/FP/FN) and Precision, Recall, F1, Accuracy on a labelled test dataset as a main result. | AI & Guardrails (20%) | [AI-02](../pm/TASKS.md#ai-02) (Ganna), [QA-02](../pm/TASKS.md#qa-02) (Ganna) | Planned | 0/2 tasks completed | Rerunnable evaluation script | — |
| **411-X4** | §3 | Graded challenge | Evaluate sensitivity vs. false alarms; handle unseen attacks without excessive false positives or disruptive containment. | AI & Guardrails (20%) | [QA-02](../pm/TASKS.md#qa-02) (Ganna) | Planned | 0/1 tasks completed | Threshold sweep + operating point | — |
| **411-X5** | §3 | Stretch | Concept drift - modified technique detected, flagged low-confidence or fails safely; explain blind spot. | AI & Guardrails (20%) | [QA-03](../pm/TASKS.md#qa-03) (Ganna) | Planned | 0/1 tasks completed | Drift analysis | — |
| **411-Q-A** | §4-A | Deliverable | Answer - unified log schema, high-signal artifacts, endpoint performance & stealth coverage. | Report (15%) | [BLU-01](../pm/TASKS.md#blu-01) (Hamza), [BLU-02](../pm/TASKS.md#blu-02) (Hamza) | Planned | 0/2 tasks completed | Report section | — |
| **411-Q-B** | §4-B | Deliverable | Answer - ML vs rules, dataset curation, LLM/RAG triage, false-positive and self-DoS control. | Report (15%) | [AI-02](../pm/TASKS.md#ai-02) (Ganna), [AI-03](../pm/TASKS.md#ai-03) (Ganna), [BLU-04](../pm/TASKS.md#blu-04) (Omar), [BLU-05](../pm/TASKS.md#blu-05) (Omar) | Planned | 0/4 tasks completed | Report section | — |
| **411-Q-C** | §4-C | Deliverable | Answer - vendor-neutral abstraction, OS-specific containment, human-in-the-loop with explanation at approval time. | Report (15%) | [BLU-06](../pm/TASKS.md#blu-06) (Omar), [BLU-07](../pm/TASKS.md#blu-07) (Hamza), [UI-02](../pm/TASKS.md#ui-02) (Omar) | Planned | 0/3 tasks completed | Report section + UI | — |
| **411-Q-D** | §4-D | Deliverable | Answer - multi-platform attack simulation (T1558.003, T1110.003, T1053/T1548, T1557.002, T1071.004) and evasion resilience. | Report (15%) | [BLU-03](../pm/TASKS.md#blu-03) (Ganna) | Planned | 0/1 tasks completed | Report section + scenario scripts | — |
| **411-I1** | §4-D, §5 | Mandatory | Ingest GRC asset criticality to weight alert severity. | Cross-Course Interoperability (20%) | [BLU-02](../pm/TASKS.md#blu-02) (Hamza), [GRC-02](../pm/TASKS.md#grc-02) (Ahmed), [INT-01](../pm/TASKS.md#int-01) (Yassin) | Planned | 0/3 tasks completed | Enriched events show tier; severity changes with tier | — |
| **411-I2** | §4-D, §5 | Mandatory | Correlate tagged Red traffic (X-Exercise-Run-ID, chains) and validate virtual patches against Red JSON PoCs. | Cross-Course Interoperability (20%) | [BLU-08](../pm/TASKS.md#blu-08) (Omar), [BLU-09](../pm/TASKS.md#blu-09) (Omar), [RED-09](../pm/TASKS.md#red-09) (Yassin) | Planned | 0/3 tasks completed | Correlated incident; PoC replay before/after patch | — |
| **411-I3** | §4-D, §5 | Mandatory | Export incident records (incident_id, exercise_run_id, target_asset, mitre_technique_id, mttd/mttc/mttr_sec, containment_action, residual_status) to GRC. | Cross-Course Interoperability (20%) | [BLU-08](../pm/TASKS.md#blu-08) (Omar), [INT-01](../pm/TASKS.md#int-01) (Yassin), [INT-02](../pm/TASKS.md#int-02) (Yassin), [INT-03](../pm/TASKS.md#int-03) (Hamza) | Planned | 0/4 tasks completed | Contract tests; GRC trace | — |
| **411-R5** | §7 | Deliverable | Report, video, repo with parsers, ML scripts incl. confusion-matrix evaluation, LLM triage, SOAR connectors, datasets, attack scripts, mock payloads. | Technical Report & GitHub Repository (15%) | [DOC-02](../pm/TASKS.md#doc-02) (Omar), [INF-01](../pm/TASKS.md#inf-01) (Hamza), [INF-02](../pm/TASKS.md#inf-02) (Hamza), [INF-04](../pm/TASKS.md#inf-04) (Hamza), [INF-10](../pm/TASKS.md#inf-10) (Hamza), [INT-04](../pm/TASKS.md#int-04) (Ganna), [PM-04](../pm/TASKS.md#pm-04) (Yassin), [QA-01](../pm/TASKS.md#qa-01) (Ganna) | Planned | 0/8 tasks completed | Deliverables checklist | — |
| **411-R4D** | §8 | Deliverable | Live detection and automated containment across 3+ attacks in 5-7 min; individual oral defense. | Live Purple Team Demo & Oral Defense (15%) | [DOC-05](../pm/TASKS.md#doc-05) (Yassin), [DOC-06](../pm/TASKS.md#doc-06) (Yassin) | Planned | 0/2 tasks completed | Timed rehearsals | — |
| **411-V1** | §7-B | Deliverable | Video - multi-vendor/multi-OS topology and ingested GRC profiles; three attacks launched. | Report & repo (15%) | [BLU-03](../pm/TASKS.md#blu-03) (Ganna), [BLU-04](../pm/TASKS.md#blu-04) (Omar), [DOC-02](../pm/TASKS.md#doc-02) (Omar) | Planned | 0/3 tasks completed | Video checklist | — |
| **411-V2** | §7-B | Deliverable | Video - real-time ingestion, ML detection, LLM/RAG triage, explanation shown alongside each detection. | Report & repo (15%) | [AI-02](../pm/TASKS.md#ai-02) (Ganna), [DOC-02](../pm/TASKS.md#doc-02) (Omar), [QA-02](../pm/TASKS.md#qa-02) (Ganna), [QA-03](../pm/TASKS.md#qa-03) (Ganna) | Planned | 0/4 tasks completed | Video checklist | — |
| **411-V3** | §7-B | Deliverable | Video - automated SOAR containment plus false-positive / human-in-the-loop safety checks. | Report & repo (15%) | [BLU-07](../pm/TASKS.md#blu-07) (Hamza), [DOC-02](../pm/TASKS.md#doc-02) (Omar), [UI-02](../pm/TASKS.md#ui-02) (Omar) | Planned | 0/3 tasks completed | Video checklist | — |
| **411-V4** | §7-B | Deliverable | Video - export of MTTD/MTTC/MTTR and containment status to GRC. | Report & repo (15%) | [BLU-08](../pm/TASKS.md#blu-08) (Omar), [DOC-02](../pm/TASKS.md#doc-02) (Omar) | Planned | 0/2 tasks completed | Video checklist | — |

### CNC 419 — GRC

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **419-P1** | Pillar I | Mandatory | Standard-neutral LLM+RAG ingestion of any uploaded regulation alongside pre-loaded ISO 27001, ISO 42001, PCI-DSS, GDPR, NIST SP 800, Egypt PDPL; policy hierarchy generation; AI model governance. | Core Domain Engineering (30%) | [AI-01](../pm/TASKS.md#ai-01) (Ganna), [AI-04](../pm/TASKS.md#ai-04) (Omar), [GRC-03](../pm/TASKS.md#grc-03) (Ahmed), [GRC-04](../pm/TASKS.md#grc-04) (Ganna), [GRC-12](../pm/TASKS.md#grc-12) (Ahmed), [GRC-13](../pm/TASKS.md#grc-13) (Ahmed) | Planned | 0/6 tasks completed | Upload demo; pre-loaded KB; policy docs; AI register | — |
| **419-C1** | §3 | Mandatory | Map controls across frameworks identifying equivalent, overlapping, partially overlapping and framework-specific requirements. | Core Domain Engineering (30%) | [GRC-03](../pm/TASKS.md#grc-03) (Ahmed), [GRC-04](../pm/TASKS.md#grc-04) (Ganna), [GRC-05](../pm/TASKS.md#grc-05) (Ahmed) | Planned | 0/3 tasks completed | Gold-set relation-type accuracy | — |
| **419-C2** | §3 | Mandatory | Support many-to-many relationships between organizational controls and requirements. | Core (30%) | [GRC-05](../pm/TASKS.md#grc-05) (Ahmed) | Planned | 0/1 tasks completed | Data model + example report | — |
| **419-C3** | §3 | Mandatory | Explain rationale and evidence for each mapping; never rely on keyword/text similarity alone. | Core (30%) | [GRC-05](../pm/TASKS.md#grc-05) (Ahmed), [QA-04](../pm/TASKS.md#qa-04) (Ganna) | Planned | 0/2 tasks completed | Quote verification; retrieval-only vs judge ablation | — |
| **419-C4** | §3 | Mandatory | Traceability from requirement to control, policy, evidence and risk; support unseen documents. | Core (30%) | [GRC-05](../pm/TASKS.md#grc-05) (Ahmed) | Planned | 0/1 tasks completed | Traceability graph query | — |
| **419-C5** | §3 | Mandatory | Identify gaps where a control satisfies one framework but not another. | Core (30%) | [GRC-06](../pm/TASKS.md#grc-06) (Ahmed) | Planned | 0/1 tasks completed | Gap list in mapping report | — |
| **419-C6** | §3 | Stretch | Flag genuinely conflicting obligations explicitly to a human reviewer. | Core (30%) | [GRC-06](../pm/TASKS.md#grc-06) (Ahmed) | Planned | 0/1 tasks completed | Seeded conflict recall | — |
| **419-P2** | Pillar II | Mandatory | Pluggable ISRM methodologies; AI-assisted threat modeling (SPOF, STRIDE); dynamic inherent/residual risk updates from Red findings (incl. chains) and Blue actions. | Core Domain Engineering (30%) | [GRC-07](../pm/TASKS.md#grc-07) (Ahmed), [GRC-08](../pm/TASKS.md#grc-08) (Ahmed) | Planned | 0/2 tasks completed | Method switch test; live update tests | — |
| **419-P3** | Pillar III | Mandatory | Support Mitigate/Transfer/Avoid/Accept; budget-constrained optimizer; human Risk Owner/CISO sign-off for acceptance and exceptions. | AI Intelligence, Automation & Guardrails (20%) | [GRC-10](../pm/TASKS.md#grc-10) (Ahmed), [GRC-11](../pm/TASKS.md#grc-11) (Hamza) | Planned | 0/2 tasks completed | Optimizer vs brute force; sign-off enforcement test | — |
| **419-P4** | Pillar IV | Mandatory | BIA RTO + WRT <= MTD with RPO separate; resumption strategies; SLA auditing; CSIRT escalation; breach-notification timelines; automated AARs from Blue timelines. | AI & Guardrails (20%) | [GRC-09](../pm/TASKS.md#grc-09) (Ahmed), [GRC-10](../pm/TASKS.md#grc-10) (Ahmed) | Planned | 0/2 tasks completed | BIA tests; AAR sample; notification timeline | — |
| **419-A1** | §8 rubric | Mandatory | Budget-constrained risk-treatment optimizer and corrected BIA math validation. | AI & Guardrails (20%) | [GRC-09](../pm/TASKS.md#grc-09) (Ahmed), [GRC-11](../pm/TASKS.md#grc-11) (Hamza) | Planned | 0/2 tasks completed | Unit tests + demo | — |
| **419-A2** | §8 rubric | Mandatory | Human-in-the-loop CISO sign-off. | AI & Guardrails (20%) | [GRC-10](../pm/TASKS.md#grc-10) (Ahmed), [UI-03](../pm/TASKS.md#ui-03) (Ahmed) | Planned | 0/2 tasks completed | 403 without sign-off test | — |
| **419-A3** | §8 rubric | Mandatory | Automated After-Action Reviews. | AI & Guardrails (20%) | [GRC-10](../pm/TASKS.md#grc-10) (Ahmed) | Planned | 0/1 tasks completed | AAR generated on incident close | — |
| **419-I1** | §4 | Mandatory | Publish GET /api/v1/assets/profile (asset_id, ip_or_url, criticality_tier, mtd_minutes, rpo_minutes, applicable_standards). | Cross-Course Interoperability (20%) | [GRC-01](../pm/TASKS.md#grc-01) (Ahmed), [GRC-02](../pm/TASKS.md#grc-02) (Ahmed), [INT-01](../pm/TASKS.md#int-01) (Yassin) | Planned | 0/3 tasks completed | Contract test | — |
| **419-I2** | §4 | Mandatory | Ingest POST /api/v1/findings with chains represented explicitly; update risk. | Cross-Course Interoperability (20%) | [GRC-02](../pm/TASKS.md#grc-02) (Ahmed), [GRC-08](../pm/TASKS.md#grc-08) (Ahmed), [INT-01](../pm/TASKS.md#int-01) (Yassin), [INT-03](../pm/TASKS.md#int-03) (Hamza), [RED-09](../pm/TASKS.md#red-09) (Yassin) | Planned | 0/5 tasks completed | Contract + risk update test | — |
| **419-I3** | §4 | Mandatory | Ingest POST /api/v1/incidents; recalculate residual risk. | Cross-Course Interoperability (20%) | [GRC-02](../pm/TASKS.md#grc-02) (Ahmed), [GRC-08](../pm/TASKS.md#grc-08) (Ahmed), [INT-01](../pm/TASKS.md#int-01) (Yassin), [INT-03](../pm/TASKS.md#int-03) (Hamza) | Planned | 0/4 tasks completed | Contract + residual test | — |
| **419-G2** | §5 | Guardrail | AI mappings, assessments, recommendations and reviews are traceable to evidence and human-reviewed where impact is material. | AI & Guardrails (20%) | [INT-06](../pm/TASKS.md#int-06) (Ahmed) | Planned | 0/1 tasks completed | Provenance labels; review queue; audit log | — |
| **419-G3** | §5 | Guardrail | Synthetic or anonymized enterprise data only; never send real records or personal data to external LLM APIs. | All | [GRC-01](../pm/TASKS.md#grc-01) (Ahmed) | Planned | 0/1 tasks completed | Data review; D-005 provider rule | — |
| **419-R5** | §6 | Deliverable | Report, video, repo with frontend, backend, RAG pipelines, REST handlers, sample regulations, pre-loaded standards, mock payloads. | Technical Report & GitHub Repository (15%) | [DOC-03](../pm/TASKS.md#doc-03) (Ahmed), [INF-01](../pm/TASKS.md#inf-01) (Hamza), [INF-02](../pm/TASKS.md#inf-02) (Hamza), [INF-04](../pm/TASKS.md#inf-04) (Hamza), [INF-10](../pm/TASKS.md#inf-10) (Hamza), [INT-04](../pm/TASKS.md#int-04) (Ganna), [PM-04](../pm/TASKS.md#pm-04) (Yassin), [QA-01](../pm/TASKS.md#qa-01) (Ganna), [UI-01](../pm/TASKS.md#ui-01) (Ganna), [UI-03](../pm/TASKS.md#ui-03) (Ahmed) | Planned | 0/10 tasks completed | Deliverables checklist | — |
| **419-R4D** | §7 | Deliverable | Live dynamic risk dashboard updates, executive workflow walkthrough, 5-7 min; oral defense before CISO panel. | Live Purple Team Demo & Oral Defense (15%) | [DOC-05](../pm/TASKS.md#doc-05) (Yassin), [DOC-06](../pm/TASKS.md#doc-06) (Yassin) | Planned | 0/2 tasks completed | Timed rehearsals | — |
| **419-V1** | §3 challenge, §6-B | Graded challenge | Upload a new regulation; extract requirements, map, identify gaps and conflicts; produce an explainable mapping report. | Core (30%) + Report (15%) | [DOC-03](../pm/TASKS.md#doc-03) (Ahmed), [GRC-03](../pm/TASKS.md#grc-03) (Ahmed), [GRC-05](../pm/TASKS.md#grc-05) (Ahmed), [QA-04](../pm/TASKS.md#qa-04) (Ganna), [UI-03](../pm/TASKS.md#ui-03) (Ahmed) | Planned | 0/5 tasks completed | Demo with instructor-chosen document | — |
| **419-V2** | §6-A | Deliverable | Report shows at least one flagged framework conflict. | Report (15%) | [DOC-03](../pm/TASKS.md#doc-03) (Ahmed), [GRC-06](../pm/TASKS.md#grc-06) (Ahmed), [QA-04](../pm/TASKS.md#qa-04) (Ganna) | Planned | 0/3 tasks completed | Screenshot + report | — |
| **419-V3** | §6-B | Deliverable | Video - running the pluggable ISRM risk engine. | Report & repo (15%) | [DOC-03](../pm/TASKS.md#doc-03) (Ahmed), [GRC-07](../pm/TASKS.md#grc-07) (Ahmed) | Planned | 0/2 tasks completed | Video checklist | — |
| **419-V4** | §6-B | Deliverable | Video - BIA validation (both constraints) and HITL CISO sign-off. | Report & repo (15%) | [DOC-03](../pm/TASKS.md#doc-03) (Ahmed), [GRC-09](../pm/TASKS.md#grc-09) (Ahmed) | Planned | 0/2 tasks completed | Video checklist | — |
| **419-V5** | §6-B | Deliverable | Video - budget-constrained safeguard optimizer. | Report & repo (15%) | [DOC-03](../pm/TASKS.md#doc-03) (Ahmed), [GRC-11](../pm/TASKS.md#grc-11) (Hamza) | Planned | 0/2 tasks completed | Video checklist | — |

### Integrated Bonus Challenge

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **BONUS-1** | §1, §8 | Mandatory | The three systems operate as a connected workflow; information causes meaningful downstream behaviour. | End-to-end functional integration (25%) | [INT-05](../pm/TASKS.md#int-05) (Yassin), [INT-08](../pm/TASKS.md#int-08) (Yassin) | Planned | 0/2 tasks completed | Purple runner traces | — |
| **BONUS-2** | §2 | Mandatory | Same team of at most five; interfaces planned early; each course project stays identifiable and independently assessable. | Eligibility | [INF-01](../pm/TASKS.md#inf-01) (Hamza), [PM-01](../pm/TASKS.md#pm-01) (Yassin) | Planned | 0/2 tasks completed | Repo structure + compose profiles | — |
| **BONUS-3A** | §3-A | Mandatory | Coherent synthetic enterprise; Red and Blue interpret the same asset identities and criticality from GRC. | Integration (25%) | [GRC-01](../pm/TASKS.md#grc-01) (Ahmed) | Planned | 0/1 tasks completed | Shared asset_ids in traces | — |
| **BONUS-3B** | §3-B | Mandatory | End-to-end flow GRC -> Red -> Blue -> GRC with tagged exercise, verified findings, explained detections, incident outcomes, risk/compliance updates. | Integration (25%) | [BLU-08](../pm/TASKS.md#blu-08) (Omar), [BLU-09](../pm/TASKS.md#blu-09) (Omar), [GRC-06](../pm/TASKS.md#grc-06) (Ahmed), [GRC-08](../pm/TASKS.md#grc-08) (Ahmed), [INF-09](../pm/TASKS.md#inf-09) (Hamza), [INT-05](../pm/TASKS.md#int-05) (Yassin), [INT-08](../pm/TASKS.md#int-08) (Yassin) | Planned | 0/7 tasks completed | Purple run | — |
| **BONUS-3C** | §3-C | Mandatory | Shared identifiers, timestamps, severity semantics, status transitions, ownership; handle duplicate/delayed/missing/malformed/out-of-order events; validate data; explain provenance. | Interoperability & data integrity (20%) | [INF-02](../pm/TASKS.md#inf-02) (Hamza), [INT-01](../pm/TASKS.md#int-01) (Yassin), [INT-02](../pm/TASKS.md#int-02) (Yassin), [INT-03](../pm/TASKS.md#int-03) (Hamza), [QA-05](../pm/TASKS.md#qa-05) (Ganna) | Planned | 0/5 tasks completed | Contracts, conventions, fault tests | — |
| **BONUS-3D** | §3-D | Mandatory | Trace a risk or incident back to finding, telemetry, action and evidence; AI conclusions distinguishable from verified observations and human decisions. | Unified operational experience (5%) | [INT-06](../pm/TASKS.md#int-06) (Ahmed), [INT-10](../pm/TASKS.md#int-10) (Ahmed), [UI-01](../pm/TASKS.md#ui-01) (Ganna) | Planned | 0/3 tasks completed | Trace page with provenance | — |
| **BONUS-4** | §4 | Graded challenge | Unseen/modified targets, chains, evasive behaviour, rejected unverifiable exploits; closed-loop evasion round (extra credit). | Adversarial capability & verification (15%) | [INT-03](../pm/TASKS.md#int-03) (Hamza), [INT-07](../pm/TASKS.md#int-07) (Ganna), [INT-09](../pm/TASKS.md#int-09) (Yassin), [QA-05](../pm/TASKS.md#qa-05) (Ganna), [RED-08](../pm/TASKS.md#red-08) (Yassin) | Planned | 0/5 tasks completed | Modified target runs; closed-loop analysis | — |
| **BONUS-5** | §5 | Mandatory | Validate AI outputs against evidence; explain model selection, prompts, context sources, evaluation, failure modes. | AI assurance & safety (10%) | [AI-01](../pm/TASKS.md#ai-01) (Ganna), [AI-04](../pm/TASKS.md#ai-04) (Omar), [GRC-13](../pm/TASKS.md#grc-13) (Ahmed), [RED-07](../pm/TASKS.md#red-07) (Yassin) | Planned | 0/4 tasks completed | LLM benchmark, model cards, injection tests | — |
| **BONUS-6** | §6 | Guardrail | Isolation, allowlist, no production bridging, synthetic data, authorization and auditability of high-impact actions. | AI assurance & safety (10%) | [AI-04](../pm/TASKS.md#ai-04) (Omar), [BLU-06](../pm/TASKS.md#blu-06) (Omar), [GRC-10](../pm/TASKS.md#grc-10) (Ahmed), [INF-03](../pm/TASKS.md#inf-03) (Hamza), [INF-08](../pm/TASKS.md#inf-08) (Hamza), [INT-06](../pm/TASKS.md#int-06) (Ahmed), [RED-01](../pm/TASKS.md#red-01) (Yassin) | Planned | 0/7 tasks completed | Preflight, audit log, policy gate tests | — |
| **BONUS-7** | §7 | Deliverable | One continuous five-step Purple scenario; be ready for an instructor inject. | Integration (25%) + Defense (10%) | [DOC-06](../pm/TASKS.md#doc-06) (Yassin), [GRC-08](../pm/TASKS.md#grc-08) (Ahmed), [INT-08](../pm/TASKS.md#int-08) (Yassin) | Planned | 0/3 tasks completed | Rehearsal with surprise inject | — |
| **BONUS-8** | §4, §8 | Mandatory | Safe behaviour under partial outages, malformed events, stale data, uncertainty and component failure. | Resilience & failure handling (15%) | [INT-07](../pm/TASKS.md#int-07) (Ganna), [QA-05](../pm/TASKS.md#qa-05) (Ganna), [UI-01](../pm/TASKS.md#ui-01) (Ganna) | Planned | 0/3 tasks completed | Fault-injection results | — |
| **BONUS-9** | §9 | Deliverable | Evidence pack - architecture/data-flow diagram, API contracts + examples, traced run, failure tests, approvals and AI-vs-verified record, team defense. | Technical defense & evidence (10%) | [DOC-04](../pm/TASKS.md#doc-04) (Yassin), [INF-10](../pm/TASKS.md#inf-10) (Hamza), [INT-01](../pm/TASKS.md#int-01) (Yassin), [INT-06](../pm/TASKS.md#int-06) (Ahmed), [INT-08](../pm/TASKS.md#int-08) (Yassin), [QA-01](../pm/TASKS.md#qa-01) (Ganna), [QA-05](../pm/TASKS.md#qa-05) (Ganna) | Planned | 0/7 tasks completed | docs/bonus/EVIDENCE.md checklist | — |
| **BONUS-10** | §9 | Deliverable | Every team member can explain the integration and subsystem interfaces. | Technical defense & evidence (10%) | [DOC-05](../pm/TASKS.md#doc-05) (Yassin) | Planned | 0/1 tasks completed | Mock defense | — |
| **PROPOSAL-A5** | Proposal aim A5 | Team-proposed | Policy-to-Proof - translate a control into an approved test, verify, retest and link evidence. | Innovation (supports Bonus 3-D) | [INT-10](../pm/TASKS.md#int-10) (Ahmed) | Stretch only (P2) | 0/1 tasks completed | One complete loop with before/after evidence | — |

### Administrative (team contract / submission)

| Req | Ref | Type | Requirement | Rubric | Tasks (owner) | Planned coverage | Completion | Verification | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| **ADMIN-01** | Steps 1-3 | Admin | Individual backgrounds, signed team contract and preliminary proposal submitted. | Course administration | [PM-00](../pm/TASKS.md#pm-00) (Yassin) | Planned | 0/1 tasks completed | Submission receipt | — |
| **ADMIN-02** | Team contract §5, §12 | Admin | Weekly meetings, written minutes, Projects board, documented decisions. | Team contract | [PM-01](../pm/TASKS.md#pm-01) (Yassin), [PM-03](../pm/TASKS.md#pm-03) (Yassin) | Planned | 0/2 tasks completed | MEETINGS.md | — |
| **ADMIN-03** | Contract §5 | Admin | Scope, safety or ethics questions go to the instructor. | Team contract | [PM-02](../pm/TASKS.md#pm-02) (Yassin) | Planned | 0/1 tasks completed | Instructor answers recorded | — |
| **ADMIN-04** | Contract §5, §9 | Admin | Leader submits one package per course after all members review; AI assistance disclosed. | Course administration | [DOC-06](../pm/TASKS.md#doc-06) (Yassin) | Planned | 0/1 tasks completed | Receipts | — |

<!-- AUTO:END -->
