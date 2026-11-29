# DELIVERABLES.md — Report Outlines, Video Scripts and Defense Plan

> Each course needs: 8–10 page PDF report, 3–5 minute narrated video, GitHub repository, 5–7 minute live demo + oral defense. Start outlines in W6; fill as features finish.

## 1. Report outline (same skeleton for all three, ≈ pages)

1. Title page — course code, project name, full names + IDs of all five members (0.5)
2. Overview & architecture — course system + Red–Blue–GRC integration diagram (1.5)
3. Tools, models & frameworks — with versions and why (1)
4. Engineering decisions — **answer every handout question explicitly, using its label** (3)
5. Results & evaluation — tables/plots from `docs/evidence/` (2)
6. Screenshots & telemetry artifacts (1)
7. Deployment & user guide — `.env`, commands, API examples (0.5)
8. Limitations, failures and lessons (0.5)
9. Division of work (table from `pm/PROGRESS.md`) + AI-assistance disclosure (0.5)

Tip: reuse `docs/ARCHITECTURE.md` diagrams; do not copy the proposal's development-environment table (rows are mixed up — see ANALYSIS.md W8).

## 2. Course-specific content

### CNC 418 (lead Yassin; Omar writes domain/verifier sections)

- §4-A planning: scoring formula, GRC tier/MTD use, state model, context classifier.
- §4-B adapters: HTTP, browser, OpenAPI, mitm flows, chat.
- §4-C oracles per domain + negative controls + noise control.
- §4-D GRC ingest, run-ID tagging, JSON + SARIF (codeFlows for chains).
- §3 chain design + the modified-target result.
- Results: QA-06 tables; bait = 0 findings evidence; allowlist test table.

### CNC 411 (Omar + Hamza; Ganna writes dataset/evaluation)

- §4-A schema, high-signal artifacts (event IDs table), Fluent Bit overhead measurement.
- §4-B rules vs. ML table per technique; dataset curation; LLM/RAG triage + validator; FP/self-DoS thresholds.
- §4-C adapter interface, OS-specific containment, policy gate table, approval screen with explanation.
- §4-D scenarios mapped to ATT&CK; evasion notes; GRC/Red integration.
- **Section 3 results in the main body:** confusion matrix per technique, P/R/F1/Accuracy, threshold sweep, operating point, drift analysis.

### CNC 419 (Ahmed; Hamza writes optimizer; Ganna writes mapping evaluation)

- Pillar I ingestion, KB (licence-safe), policy hierarchy, AI governance register.
- §3 mapping engine: OLIR relation types, quotes, many-to-many, review queue, gold-set results, **flagged conflict screenshot**.
- Pillar II risk plug-ins with worked example; STRIDE; SPOF; live update rules table.
- Pillar III optimizer model (variables, constraints, objective) + brute-force check + budget sweep; sign-off flow.
- Pillar IV BIA (both constraints, table with the two seeded violations), site recommendation, SLA audit, AAR + notification timeline.

## 3. Video scripts (≤ 5:00 each)

### CNC 418

| Time | Show | Say |
|---|---|---|
| 0:00–0:30 | Architecture slide; `make preflight` passing | Isolated lab, allowlist, GRC context |
| 0:30–1:00 | GRC asset profiles pulled; planner decision log | Why the tier-1 asset is tested first |
| 1:00–3:00 | Chain run on modified target; verdicts per step | Reasoning, adaptation, oracles |
| 3:00–3:40 | Bait endpoint rejected; out-of-scope request blocked | Anti-hallucination + allowlist |
| 3:40–4:30 | SARIF in viewer; GRC + Blue receiving the finding | Machine-readable export incl. chain |
| 4:30–5:00 | Summary + limitations | — |

### CNC 411

| Time | Show | Say |
|---|---|---|
| 0:00–0:40 | Topology (vendors, OSes); GRC profiles in enrichment | Vendor-agnostic design |
| 0:40–2:40 | Three scenarios (AD, Linux, network): alert → explanation → triage narrative | Explanation with each detection |
| 2:40–3:40 | Auto block (tier 3) vs. approval required (tier 1); never-block denial | Safety and HITL |
| 3:40–4:30 | Confusion matrix + trade-off plot; KPI export to GRC | Measured performance |
| 4:30–5:00 | Summary | — |

### CNC 419

| Time | Show | Say |
|---|---|---|
| 0:00–0:30 | Architecture; pre-loaded standards; asset profiles API | Governance hub |
| 0:30–1:50 | Upload unseen regulation → mapping report with quotes, gaps, conflict | Explainable mapping |
| 1:50–2:40 | Risk engine method switch; optimizer with budget slider | ISRM + optimization |
| 2:40–3:30 | BIA table (both constraints); CISO sign-off required | Corrected BIA math, HITL |
| 3:30–4:30 | Red finding + Blue incident arrive → risk timeline + AAR | Live governance |
| 4:30–5:00 | Summary | — |

## 4. Live demo plan (5–7 min each)

- One person drives, one narrates, one watches the clock; rotate roles between courses.
- Pre-run `make preflight` and `make reset`; keep a recorded backup video if the lab fails (show it only if the live run fails, and say so).
- Prepare for an instructor inject: know how to change a target, upload their document, or stop a service and explain the safe behaviour.

## 5. Oral defense preparation

- `docs/DEFENSE_QA.md` — shared question bank (≥ 10 questions per module).
- Teach-backs in W4 and W7 (DOC-05). Mock defenses with the leader picking who answers.
- Everyone must be able to explain: the contracts, the trace of one run, the allowlist, the policy gate, the risk update rules, and one ML/LLM limitation.
