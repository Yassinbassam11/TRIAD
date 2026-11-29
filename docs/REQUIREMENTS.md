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
_Generated content is added by the PM generate workflow._
<!-- AUTO:END -->
