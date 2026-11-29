# FIRST_WEEK.md — Week 1 Action Plan

> Goal of week 1: a **strong foundation**, not features. By Friday: approved plan, protected repo with board, frozen contracts, hardware plan, first lab VMs, LLM serving, GRC asset register. Everyone has something useful to do from day 1, and nobody has more than 3–4 tasks.

## Day-by-day overview

| Day | Whole team | Key outputs |
|---|---|---|
| Day 1 | Read own file + ARCHITECTURE.md; post hardware details; start big downloads (ISOs, models) | Hardware table filled (INF-03) |
| Day 2 | **Kick-off (90 min)** | Decisions approved; owners confirmed (PM-01) |
| Day 3 | Repo created and backlog imported; instructor email sent | INF-01, PM-02 |
| Day 3–4 | **Contract review (45 min: Yassin, Ahmed, Omar)** | Contracts v1.0.0 frozen (INT-01), conventions approved (INT-02) |
| Day 5 | Everyone opens their first PR; CI green | INF-02 |
| Day 6–7 | Weekly sync #1 (end of W1) | M1 check |

## Per member

### Yassin — Team Leader & Red Lead

| What | Details |
|---|---|
| Start immediately | Share package; book kick-off; draft instructor email |
| Learn | JSON Schema + Pydantic; httpx event hooks; Playwright routing |
| Prepare | Kick-off agenda; list of decisions to discuss |
| Tasks | PM-01, PM-02, INT-01, INT-02, start RED-01 |
| Deliver | Approved decisions; frozen contracts v1.0.0; scope-guard tests (first draft PR) |
| Share with team | Kick-off minutes; contract freeze announcement; instructor answers when they arrive |
| Collaboration | Contract review with Ahmed + Omar; repo setup with Hamza |

### Omar — Blue Co-Lead & AI Security

| What | Details |
|---|---|
| Start immediately | Download Windows Server + client evaluation ISOs |
| Learn | Windows security event IDs, Sysmon basics, Sigma rule format |
| Prepare | One-page design of the HorusMart Assistant chatbot target (3 weaknesses, canary method) |
| Tasks | Review INT-01 as Blue consumer; INF-06 (Windows AD domain) |
| Deliver | DC + client installed and joined; audit policy and Sysmon running (finish early W2 if needed) |
| Share with team | Event-ID list you will rely on (for Hamza's parsers and Ganna's dataset) |
| Collaboration | Hamza (host and network for VMs); Yassin (contracts) |

### Ganna — AI/ML, Data & QA Lead

| What | Details |
|---|---|
| Start immediately | Post GPU details; start model downloads |
| Learn | Ollama API + structured outputs; FastAPI basics |
| Prepare | 10 labelled test items for each benchmark task (Red planning JSON, Blue triage JSON, GRC obligation extraction) |
| Tasks | AI-01 (start), INT-04 (mock GRC server) |
| Deliver | Ollama running with 3–4 candidate models; mock GRC serving asset profiles |
| Share with team | Ollama endpoint URL and model names; how to run the mocks |
| Collaboration | Omar (AI security view on the benchmark); Yassin (mocks for the skeleton) |

### Hamza — Blue Co-Lead & Infrastructure

| What | Details |
|---|---|
| Start immediately | Post hardware form in chat (day 1); install `gh` CLI |
| Learn | Branch protection + Actions; Compose profiles and internal networks; OPNsense basics |
| Prepare | Placement proposal for hosts A/B/C |
| Tasks | INF-03, INF-01, INF-02, start INF-04 and INF-05 |
| Deliver | Repo + board + issues; green CI; Compose skeleton with Postgres/Redis; host-only networks + OPNsense installed |
| Share with team | Repo link; how to clone and run `make check`; IP plan draft |
| Collaboration | Everyone (hardware); Yassin (repo setup); Omar (Windows VMs on your host); Ahmed (IP plan) |

### Ahmed — GRC Lead

| What | Details |
|---|---|
| Start immediately | Collect public regulation texts (GDPR, Egypt PDPL translation, NIST CSF 2.0, an SP 800-53 excerpt) with source URLs |
| Learn | FastAPI + SQLAlchemy; NIST OLIR relationship types; SP 800-30 tables |
| Prepare | Asset list draft using the example in `contracts/examples/valid/asset_profiles.json` |
| Tasks | GRC-01, review INT-01/INT-02 as GRC consumer, start GRC-02 |
| Deliver | `data/horusmart/assets.yaml` reviewed by Red and Blue; GRC service returns asset profiles on a laptop |
| Share with team | Asset IDs everyone must use; licence rule for standards (D-015) |
| Collaboration | Hamza (IP plan), Yassin + Omar (contract review) |

## What must be done before moving to Phase 1's second half (M1 gate, end of W1)

- [ ] PM-01 kick-off done; decisions marked in DECISIONS.md.
- [ ] Repo protected; board populated; CI green (INF-01, INF-02).
- [ ] Contracts v1.0.0 frozen; conventions approved (INT-01, INT-02).
- [ ] Hardware placement decided (INF-03, D-021).
- [ ] Asset register drafted with real lab IPs (GRC-01).
- [ ] LLM endpoint reachable from at least one other laptop (AI-01 partial).
- [ ] Instructor questions sent (PM-02).

If any item slips, it moves to the first two days of W2 and the leader notes it in PROGRESS.md.

---

## Leader's first-week checklist (Yassin)

- [ ] Day 1 — Send the package and the "read your file" message. Ask for hardware details and weekly hours.
- [ ] Day 1 — Confirm PM-00 (submission receipt + signatures) and record evidence.
- [ ] Day 2 — Run the kick-off. Update DECISIONS.md statuses live during the meeting. Rotate note-taker.
- [ ] Day 2 — Record the kick-off in MEETINGS.md; add "Plan v1.0 approved" to CHANGELOG.md.
- [ ] Day 3 — Send the instructor email (PM-02).
- [ ] Day 3 — With Hamza: repo created, issues imported, everyone has write access.
- [ ] Day 3–4 — Chair the contract review; merge contracts v1.0.0 with three approvals.
- [ ] Day 5 — Check every member has opened at least one PR or issue comment.
- [ ] Day 5 — First Monday-style update: YAML statuses → generator → PROGRESS.md manual parts.
- [ ] End of W1 — Weekly sync #1; M1 gate review; update RISKS.md (especially R-01, R-03); update AI_CONTEXT.md "Current state".
