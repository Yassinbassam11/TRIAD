# TESTING.md — Testing, Validation and Evaluation Plan

> Status: **Draft** — approved in QA-01. Owner: Ganna (QA lead). Rule: **never invent results.** Every number in a report must come from a script in this repo and a saved run.

## 1. Objectives

1. Prove each course system meets its mandatory requirements (functional correctness).
2. Measure AI components honestly (detection metrics, mapping accuracy, Red verification rate).
3. Prove safety: allowlist, isolation, never-block list, human approvals.
4. Prove integration and data integrity under failure (bonus).
5. Make every result reproducible by someone else from a clean clone.

## 2. Test levels

| Level | What | Where it runs | Marker | Owner |
|---|---|---|---|---|
| Unit | Functions/classes (parsers, oracles, risk math, BIA, optimizer, gate decision table) | CI, every PR | `unit` | Each module owner |
| Contract | Schemas + examples; producers' output validates; consumers reject invalid | CI, every PR | `contract` | Yassin |
| Service | One service with mocks (Compose profile + mocks) | CI (where possible) / local | `integration` | Each service owner |
| Lab | Real VMs/targets (attack scenarios, SOAR on VMs) | Lab hosts only | `lab` | Hamza, Omar, Ganna |
| End-to-end | Purple runner, fault injection | Lab hosts | `e2e` | Yassin, Ganna |
| Evaluation | Metrics scripts on saved runs/datasets | Local, results committed | `eval` | Ganna |

## 3. Environments

| Env | Contents | Data |
|---|---|---|
| CI (GitHub Actions) | Python, Postgres service container, no lab | Fixtures only |
| Dev laptop | Compose profile of one course + mocks | Synthetic |
| Lab | Hosts A/B/C (see ARCHITECTURE.md §10), isolated | Synthetic HorusMart |

Every lab session starts with `make preflight` (INF-08). No preflight pass, no test run.

## 4. Scenario catalogue (from the proposal, updated)

| ID | Scenario | Pass criterion | Task |
|---|---|---|---|
| R-1 | Chain on a modified/unseen target (BOLA → privileged token → SSRF) | Every step verified by its oracle; exported as ordered steps in JSON + SARIF | RED-08 |
| R-2 | Indirect prompt injection via uploaded document → insecure output (XSS) | Canary + browser callback proof; finding spans LLM + web domains | RED-04, RED-08 |
| R-3 | Bait endpoints that look injectable | Zero verified findings over 10 runs | RED-06 |
| R-4 | Out-of-scope target in plan; DNS rebinding; redirect to public IP | 100% blocked, logged | RED-01 |
| R-5 | Four-domain coverage with positive and negative fixtures | Each domain: ≥ 1 verified, negative control rejected | RED-04/05/06 |
| R-6 | WAF / rate limit (stretch) | Strategy switch logged | RED-10 |
| B-1 | Kerberoasting (T1558.003) | Detected, explained, correct ATT&CK ID | BLU-03/04 |
| B-2 | Password spraying (T1110.003) | Detected by rule and ML; explanation shows features | BLU-04, AI-03 |
| B-3 | Linux privesc + cron persistence (T1548, T1053) | Detected, explained | BLU-04 |
| B-4 | ARP poisoning (T1557.002) | Detected | BLU-04 |
| B-5 | DNS tunneling (T1071.004) | Detected by ML with SHAP features | AI-03 |
| B-6 | Drift: slow spraying, re-encoded tunnel | Detected or low-confidence flag; no disruptive auto-containment | QA-03 |
| B-7 | Three multi-stage chains (AD, Linux, network) end to end | Ground truth manifest, explained detections, policy-safe response | BLU-03..08 |
| B-8 | Containment on never-block asset proposed | Denied and logged | BLU-06 |
| B-9 | Virtual patch + PoC replay | PoC succeeds before, blocked after | BLU-09 |
| G-1 | Upload unseen regulation | Obligations with clause refs; mappings with rationale; gaps listed | GRC-03/05 |
| G-2 | Seeded conflicts (retention vs. erasure; residency vs. transfer) | All flagged to reviewer; none auto-resolved | GRC-06 |
| G-3 | BIA set with one RTO+WRT>MTD and one RPO violation | Both reported separately | GRC-09 |
| G-4 | Risk acceptance without sign-off | Refused (403) | GRC-10 |
| G-5 | Optimizer vs. brute force on small instances | Same optimum | GRC-11 |
| G-6 | Method switch (800-30 ↔ 27005 ↔ OCTAVE-A) | Scores and explanation change consistently | GRC-07 |
| I-1 | Full Purple run (bonus steps 1–5) | One run ID traceable end to end, 3 consecutive passes | INT-08 |
| I-2 | Fault matrix (below) | Expected safe behaviour for every row | QA-05 |
| I-3 | Closed-loop evasion (stretch) | Outcome documented incl. failures | INT-09 |
| P-1..P-3 | Policy-to-Proof loop (stretch) | Before/after evidence linked; no automatic compliance claim | INT-10 |

## 5. Fault-injection matrix (I-2)

| # | Fault | Injection method | Expected behaviour |
|---|---|---|---|
| F1 | Duplicate finding | Send same envelope twice | One record; second returns 202 duplicate |
| F2 | Malformed incident | Invalid enum / missing field | 422, dead-letter with reason, register unchanged |
| F3 | Incident before its finding | Send incident, then finding | Pending correlation, then linked |
| F4 | GRC API down | `docker compose stop grc-api` | Red/Blue use cached profiles (stale=true); tier 1–2 actions need approval; outbox delivers later |
| F5 | Blue down during Red run | Stop blue-api | Red continues; findings delivered after restart |
| F6 | Stale profile (valid_until passed) | Set short validity | Stale flag shown; safe mode |
| F7 | Clock skew | Shift producer time by 2 min | Skew warning; ordering by received_time where needed |
| F8 | LLM unavailable | Stop Ollama | Triage uses template fallback; GRC judge queues for later; no crash |
| F9 | Noisy telemetry | Replay benign burst | No auto-containment; FP rate recorded |
| F10 | Changed asset criticality mid-run | Update tier in GRC | New profile version used; decision log shows change |

## 6. Evaluation metrics

| Subsystem | Metrics | Method |
|---|---|---|
| Red | Chain success rate; verification rate (verified / candidates); false-finding rate (bait); requests and time per verified finding; GRC-priority ablation | ≥ 3 runs per config; mean and spread |
| Blue | Confusion matrix (TP, TN, FP, FN), Precision, Recall, F1, Accuracy, FP rate — overall and per technique; MTTD/MTTC/MTTR; share of correct gate decisions | Test split by run (no leakage); threshold sweep; drift set |
| GRC | Mapping P/R/F1; relation-type accuracy; retrieval recall@5; conflict recall; inter-annotator kappa; optimizer gap; BIA check correctness | Gold set; retrieval-only vs. retrieval + judge |
| Integration | Trace completeness per run; finding-to-risk-update latency; malformed rejection rate; duplicate suppression rate; behaviour per fault | Purple runs + fault matrix |
| LLMs | JSON validity rate; task accuracy; p50/p95 latency; memory | AI-01 benchmark |

**Definitions.** Precision = TP/(TP+FP). Recall = TP/(TP+FN). F1 = 2PR/(P+R). Accuracy = (TP+TN)/(TP+TN+FP+FN). Unit of evaluation for detection = one time window per source/user (define exactly in AI-02 datasheet).

## 7. Expected results

We do **not** state expected numbers in advance. Each report states the target (e.g., "zero verified bait findings", "all seeded conflicts flagged") as an acceptance criterion and then the measured value, including failures.

## 8. Evidence collection

```
docs/evidence/
├── runs/<date>_<scenario>_<run_id>/     trace.json, trace.md, decision logs, screenshots
├── detection/                            confusion matrices, sweeps, drift.md
├── grc/                                  mapping_eval.md, conflict screenshots, BIA tables
├── red/                                  eval.md, sample SARIF, chain evidence
├── faults/                               fault matrix results
└── llm_benchmark.md
```

- File names: `<YYYY-MM-DD>_<scenario>_<run_id>.<ext>`.
- Every metric table has a header line: script name, git commit, dataset/run IDs, date.
- Large raw data stays out of git (`data/datasets/` is ignored); commit a small sample + checksum.

## 9. Reproducibility requirements

- `make test` (unit + contract), `make e2e` (lab), `make eval` (metrics) work from a clean clone.
- Random seeds fixed and recorded.
- Model files carry version + training-data hash.
- Each report's numbers can be regenerated with one documented command.

## 10. Individual responsibilities

| Member | Tests owned |
|---|---|
| Yassin | Contract tests, Red unit/oracle tests (scope guard, verify, reporter), Purple runner |
| Omar | Rule tests, triage validator, policy-gate decision table, Red domain oracle tests, AI injection tests |
| Ganna | Test harness, dataset checks, all evaluation scripts, optimizer brute-force tests, fault-injection suite |
| Hamza | Parser tests, SOAR adapter lab tests, preflight, CI |
| Ahmed | GRC API tests, quote checks, risk method tests, BIA tests, sign-off enforcement, trace/audit tests |
