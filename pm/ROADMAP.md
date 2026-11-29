# ROADMAP.md — Development Phases, Timeline and Milestones

> Deadlines are **unknown** (B-1). The plan uses relative weeks **W1–W8** starting at the kick-off. When the instructor gives dates, write them in the "Date" column and keep the week numbers.
> Rule: a functional integrated system that meets the mandatory requirements comes **before** any stretch feature.

## 1. Timeline overview

| Workstream | W1 | W2 | W3 | W4 | W5 | W6 | W7 | W8 |
|---|---|---|---|---|---|---|---|---|
| Management | Kick-off, instructor Qs | Audit 1 | | Audit 2, teach-back 1 | | Audit 3 | Teach-back 2, mock defense | Submit |
| Repo / CI / Compose | ███ | ██ | | | | | ██ reproducible deploy | |
| Contracts & integration | ███ contracts v1 | ███ skeleton (M2) | ██ reliability lib, trace | █ stale mode | ███ Purple runner | ███ (M4) | ██ faults, closed loop | |
| Lab (VMs, vendors, targets) | ███ | ███ | ██ vendors | | | | | |
| Red agent | █ scope guard | ██ adapters | ███ planner, oracles | ███ domains, SARIF (M3) | ███ chains | █ WAF (P2) | █ eval | |
| Blue pipeline | █ AD lab | ██ collectors | ███ normalizer, rules | ███ scenarios, ML (M3) | ███ triage, gate, SOAR | ██ incidents, v-patch | ██ metrics, drift | |
| GRC platform | ██ HorusMart, API | ██ ingestion | ███ retrieval, mapping, risk | ███ conflicts, BIA, optimizer (M3) | ███ live risk, sign-off, AAR | ██ policy, AI register | | |
| AI / QA | ██ LLM serving | ██ benchmark, test harness | ██ dataset | ███ ML, gold set | ██ console | ███ evaluations, faults | ██ | |
| Reports & defense | | | | █ teach-back | | ██ outlines | ███ drafts, videos, rehearsal (M5) | ███ final (M6) |

█ = effort intensity in that week.

## 2. Phases

### Phase 0 — Proposal package (done, awaiting confirmation)

| Item | Value |
|---|---|
| Objective | Submit backgrounds, signed contract, preliminary proposal |
| Tasks | PM-00 |
| Completion criteria | Submission receipt and five signatures recorded |

### Phase 1 — Foundations (W1–W2) → milestones **M1** (end W1) and **M2** (end W2)

| Item | Value |
|---|---|
| Objectives | Approved plan; repo/CI; frozen contracts; hardware plan; lab and targets running; LLM endpoint; stub flow across all three systems |
| Tasks | PM-01, PM-02, INF-01–06, INF-08, INF-09, INT-01, INT-02, INT-04, INT-05, GRC-01, GRC-02, AI-01, QA-01, RED-01 |
| Assigned | All (see member files) |
| Dependencies | Kick-off → repo → Compose → skeleton; hardware plan → VMs/LLM; contracts → mocks → skeleton |
| Duration | 2 weeks |
| Deliverables | Protected repo with board; `contracts v1.0.0`; `docs/integration/CONVENTIONS.md` approved; lab VMs + targets with snapshots; LLM benchmark draft; passing `tests/integration/test_skeleton.py` |
| Completion criteria (M2) | Stub finding and incident linked under one run ID in GRC's trace endpoint; preflight passes; CI green |

### Phase 2 — Core engines (W2–W5) → milestone **M3** (end W4)

| Item | Value |
|---|---|
| Objectives | Each course system works alone against mocks and the lab |
| Tasks | Red: RED-02–07, RED-09. Blue: BLU-01–04, AI-02, AI-03, INF-07. GRC: GRC-03–07, GRC-09, GRC-11. Shared: INT-03, INT-06, INT-07 |
| Dependencies | Normalizer → rules/ML/dataset; adapters → domains/oracles; ingestion → retrieval → mapping → conflicts; risk engine → optimizer |
| Duration | 3 weeks (overlaps W5 with Phase 3) |
| Deliverables | Red: verified findings in ≥ 2 domains + SARIF. Blue: one scenario detected + explained (rule and ML). GRC: upload → mapping report with quotes; risk register; BIA report; optimizer API |
| Completion criteria (M3) | Each subsystem demo (5 min, with mocks) passes in the teach-back session (DOC-05 round 1) |

### Phase 3 — Integration and evaluation (W5–W7) → milestones **M4** (end W6) and **M5** (end W7)

| Item | Value |
|---|---|
| Objectives | Chains, triage, gate, SOAR, live risk, AARs, console; full Purple scenario; measured results; failure handling |
| Tasks | RED-08, BLU-05–09, GRC-08, GRC-10, GRC-12, GRC-13, AI-04, UI-01–04, INT-08, QA-02–06, INF-10; stretch RED-10, INT-09, INT-10 |
| Dependencies | Red export + Blue incidents + GRC live updates → Purple runner → fault tests and rehearsals |
| Duration | 3 weeks |
| Deliverables | Three saved Purple traces; metrics tables/plots; fault matrix results; drift analysis; console |
| Completion criteria (M4) | Purple runner passes 3 consecutive times; all P0 tasks Completed |
| Completion criteria (M5) | All evaluation scripts produce committed results; fault matrix complete; report drafts exist; rehearsal 1 done |

### Phase 4 — Deliverables and defense (W6–W8) → milestone **M6**

| Item | Value |
|---|---|
| Objectives | Three reports, three videos, three READMEs, bonus evidence, rehearsed demos, prepared defense |
| Tasks | DOC-01–06, INF-10 |
| Duration | 3 weeks (writing starts W6 in parallel with Phase 3) |
| Deliverables | PDFs, MP4s, `v1.0.0` tag, `docs/bonus/EVIDENCE.md`, `docs/DEFENSE_QA.md` |
| Completion criteria (M6) | All packages submitted with receipts; every member passed a mock defense |

## 3. What runs in parallel vs. in sequence

**In parallel from W1:** Red (Yassin + Omar), Blue lab/telemetry (Hamza + Omar), GRC (Ahmed), AI/QA (Ganna). This works because contracts (INT-01) and mocks (INT-04) remove waiting.

**Strict sequence (critical path):**

```mermaid
flowchart LR
  K[PM-01 kick-off] --> C[INT-01 contracts] --> M[INT-04 mocks] --> S[INT-05 skeleton]
  K --> R[INF-01 repo] --> D[INF-04 compose] --> S
  H[INF-03 hardware] --> L[INF-05/06 lab] --> T[BLU-01 collectors] --> N[BLU-02 normalizer] --> DS[AI-02 dataset] --> ML[AI-03 ML] --> EV[QA-02 metrics] --> R411[DOC-02]
  H --> LLM[AI-01 LLM] --> P[RED-03 planner] --> CH[RED-08 chains] --> PR[INT-08 Purple runner]
  N --> RU[BLU-04 rules] --> TR[BLU-05 triage] --> G[BLU-06 gate] --> SO[BLU-07 SOAR] --> IM[BLU-08 incidents] --> PR
  G2[GRC-02 API] --> G7[GRC-07 risk] --> G8[GRC-08 live risk] --> PR
  PR --> F[QA-05 faults] --> RH[DOC-06 rehearsals]
```

The longest chain is the **Blue data path** (lab → collectors → normalizer → dataset → ML → metrics). Start lab work on day 1.

## 4. Feature tiers

| Tier | Contents | Rule |
|---|---|---|
| **Essential (P0)** | Everything needed for each course's mandatory requirements, graded challenges, guardrails, deliverables, and the basic integrated scenario | Must be done by M4 |
| **Recommended (P1)** | Multi-vendor real devices, virtual patch validation, stale mode, policy hierarchy, AI register, AI injection tests, drift test, Red evaluation, reproducible deployment, evidence pack | Done by M5 if possible |
| **Optional advanced (P2)** | WAF adaptation (RED-10), closed-loop evasion round (INT-09), Policy-to-Proof (INT-10), React UI, extra risk methods (CRAMM/MEHARI/EBIOS), Zeek | Only after M4 and only if all P0 are green |

## 5. If time is shorter than 8 weeks (compression plan)

| Weeks available | Cut / merge |
|---|---|
| 7 | Merge M4 and M5; one rehearsal only; QA-06 reduced to one table |
| 6 | Drop all P2; Cisco = recorded logs; GRC-12/13 as report sections with a small demo; console only Trace + approvals + GRC register |
| 5 or fewer | Talk to the instructor immediately. Keep: each course's core 30% items, graded challenges, guardrails, interoperability endpoints, confusion matrix, BIA, sign-off, reports. Bonus becomes a minimal end-to-end run. |

## 6. Milestone dates (fill when known)

| Milestone | Week | Date | Status |
|---|---|---|---|
| M0 Proposal package | before W1 | 2026-11-24 (dated) | 🟨 awaiting confirmation |
| M1 Foundations ready | end W1 | | ⬜ |
| M2 Walking skeleton | end W2 | | ⬜ |
| M3 Standalone MVPs | end W4 | | ⬜ |
| M4 Integrated, feature-complete | end W6 | | ⬜ |
| M5 Evaluated & rehearsed | end W7 | | ⬜ |
| M6 Submitted & defended | W8 | | ⬜ |
