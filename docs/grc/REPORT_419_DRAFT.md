# CNC 419 report: draft text (A-11)

**The final report is [docs/reports/419/](../reports/419/Team_TRIAD_CNC419_Report.pdf); this draft is kept as history.**

Draft by Ahmed (GRC lead), 2026-12-24. This is the report **text**; the plan for it is [REPORT_419.md](REPORT_419.md).
Target: 8–10 page PDF, sections as in [DELIVERABLES.md](../DELIVERABLES.md) §1.

How to read this draft:

- Every sentence is something the code, the data files or `docs/evidence/` show. The source is in brackets.
- `[main]` means it is merged on `main`.
- `TODO(result)` is a number or screenshot nobody has produced yet. `TODO(team)` is a fact only the team has.
  Nothing marked TODO is guessed here.
- Standards and laws are cited by clause or article number only; no standard text is in the repository (D-015).
- Before the PDF is made: delete this box and resolve every TODO.

---

## 1. Title page

CNC 419, Information Security Governance, Risk and Compliance. Project **TRIAD** (Red, Blue and GRC).
Course part: the GRC platform for the fictional company HorusMart. Dr. M. Hataba.
Team: Yassin Bassam (320230141), Omar Sameh (320230044), Ganna Mokhtar (320230197), Hamza Ahmed (320230173) and
Ahmed Mohammed (320230157), the CNC 419 lead. `TODO(team)`: confirm full names as the university lists them.

## 2. Overview and architecture

TRIAD has three parts that talk only through REST contracts: a Red agent that attacks an isolated lab (CNC 418), a Blue
pipeline that detects and contains attacks (CNC 411), and the GRC platform described here (CNC 419). GRC sits in the
middle of the loop [ARCHITECTURE.md]:

1. GRC publishes what matters: the asset profiles, with each asset's criticality tier and business-impact numbers
   (`GET /api/v1/assets/profile`) [main].
2. Red sends verified findings (`POST /api/v1/findings`) and Blue sends incidents (`POST /api/v1/incidents`)
   [main]. Both use the same envelope with event IDs, so a repeated message changes nothing.
3. GRC turns them into risk changes, compliance flags and decisions for the CISO, and shows the whole chain of one
   exercise run on one screen (`GET /api/v1/trace/{exercise_run_id}`) [main].

Inside GRC there is one FastAPI service (`services/grc`), a PostgreSQL schema `grc`, and a CISO workspace in the
shared Streamlit console (`services/console`). Contract routes live under `/api/v1/` and are frozen (D-025). Routes
only the console uses live under `/internal/v1/` and are not part of the contract (D-029).

One principle runs through everything: **the AI proposes, deterministic code decides.** A language model may read a
regulation, suggest a mapping or suggest threats. It never changes a number, a link or a decision on its own:

- model output must match a JSON schema, with fixed words for the fields that matter;
- a quote from a regulation is accepted only if it is found word for word in the source text (D-027);
- a refusal is kept with its reason, so a reviewer can see what was rejected and why;
- a treatment of a risk needs a CISO signature, and nobody can sign their own proposal.

`TODO(team)`: insert the GRC diagram from [ARCHITECTURE.md](../ARCHITECTURE.md) section 8 here. (It already shows that the
knowledge base and its retrieval are built and tested but not used by the mapping.)

## 3. Tools, models and frameworks

| Item | What we use | Why | Source |
|---|---|---|---|
| Service | Python 3.12, FastAPI, Pydantic v2 | Typed input at every border; the contracts are JSON Schemas | `services/grc` [main] |
| Database | PostgreSQL 16 with pgvector, schema `grc` | One instance for all three parts (D-004); vectors for the knowledge base | `docker-compose.yml` [main] |
| Console | Streamlit | One page per role, quick to build and test (D-014) | `services/console` [main] |
| Language model | A local model through Ollama, role `grc` (`LLM_MODEL_GRC`; `.env.example` lists `qwen3.5:4b`, `TODO(team)`: confirm the final choice) | No company data leaves the machine (D-005); used only to propose | `libs/triad_common/llm` [main] |
| Embeddings | `nomic-embed-text` is the default in `.env.example`; `qwen3` embeddings were compared with it on 14 questions | qwen3 found a counted clause in the top 5 for 12 of 14 questions, nomic for 10 of 14. `TODO(team)`: which one the final system uses | `docs/evidence/grc/kb_retrieval_comparison.md`, `.env.example` [main] |
| Optimizer | Exact dynamic programming, our own code, no solver library | Small problem, answer can be checked against brute force, no new dependency (D-033) | `grc/optimizer/` [main] |

Frameworks and laws in the control catalog (27 controls, each with clause IDs): ISO/IEC 27001, NIST SP 800-53, PCI DSS
and GDPR [main] (`data/horusmart/controls.yaml`). The Egyptian Personal Data Protection Law (Law 151 of 2020) is used for
the breach rules and the conflict screen [main]. Our copy is an **unofficial English translation**; the
Executive Regulations were not read. ISO/IEC 42001: `TODO(team)`: not used so far (no text available); say so, or
remove it from the handout list.

**Model versions and token use**

All real runs used `qwen3.5:4b` through Ollama on one team laptop. No data left the machine.

| Run | Calls | Cut off at the length limit | Prompt tokens | Output tokens |
|---|---|---|---|---|
| GDPR obligation extraction | 179 | 39 | 117,319 | 35,150 |
| GDPR control mapping | 201 | 13 | 297,679 | 74,769 |
| PDPL obligation extraction | 61 | 6 | 20,479 | 7,452 |
| STRIDE, 8 assets | 8 | 0 | 1,242 | 3,180 |

A cut-off answer is retried; a text part is skipped when its tries fail. Sources:
`docs/evidence/grc/2026-12-25_real-model-runs_gdpr-pdpl.md` and
`docs/evidence/grc/2026-12-25_stride_real-model-run.md`.

## 4. Engineering decisions (answers by handout label)

### Pillar I: governance, ingestion and mapping

**419-P1, ingestion.** A user uploads a PDF or DOCX of a regulation (`POST /internal/v1/regulations`) [main]. The
reader keeps the page numbers, a splitter cuts the text into clauses (articles, sections or, if there is no heading,
paragraphs), and the model proposes obligations per clause. An obligation is kept **only if its quote is found word for
word** in the clause (D-027). On GDPR (88 pages) the splitter found all 99 articles once each; on NIST SP 800-53
(an unseen document, 492 pages) the paragraph fallback gave 1,012 clauses [`docs/evidence/grc/2026-12-12_a03-unseen-regulation_split-and-quote-check.md`].
That run used a stand-in that copies its quote from the text, so it shows the reader, splitter and quote check work,
and that all 154 invented rules were rejected; it does **not** show how well a real model quotes.
With a real local model (`qwen3.5:4b`): GDPR gave 188 obligations kept, 22 refused and 14 text parts skipped; PDPL
(unofficial translation) gave 55, 1 and 3 [`docs/evidence/grc/2026-12-25_real-model-runs_gdpr-pdpl.md`]. Neither is a held-out test.
On a law that played no part in building the pipeline, the Saudi Personal Data Protection Law (16 pages): 43 clauses,
71 obligations kept, 5 refused, no part skipped. One article heading was not in the PDF's text, so that article was read
as part of the one before it [`docs/evidence/grc/2026-12-25_unseen-law_saudi-pdpl.md`].

**Policy hierarchy.** One policy, 13 standards (one per domain) and 27 SOPs, generated from the control catalog so
every line traces back to clauses (`grc/governance/policies.py`, [POLICY_HIERARCHY.md](POLICY_HIERARCHY.md)) [main].
The GRC lead, acting as CISO of the synthetic company, approved version 0.1 on 2026-12-25.

**AI governance.** A register of 7 AI systems with oversight, limits and a drift check against `.env` (`data/grc/ai_register.yaml`,
`grc/governance/ai_register.py`) [main].

**Knowledge base.** Clauses of the pre-loaded standards are indexed for retrieval; text of the licensed standards (ISO 27001, ISO 42001, PCI DSS) is accepted only as our own summary, which
the code enforces (D-015, `grc/kb/models.py`) [main].

**419-C1 to C3, mapping.** A link between an obligation and a control uses the four relation types the handout names
(equivalent, overlapping, partially overlapping, framework-specific). One obligation may link to up to 5 controls and a
control to many obligations. Every link needs a rationale and two exact quotes, one from the law and one from the
control, of at least 3 words each (`grc/mapping/links.py`) [main]. The model only proposes; a link that fails these
checks is refused with a reason. Two fixed rules then limit the verdict "met": a duty of a public body (for example
the European Commission) is *not applicable* to HorusMart, and a general policy alone gives *partly met* at most
(`grc/mapping/scope.py`, `grc/mapping/gaps.py`). The mapping does **not** use retrieval (RAG): each call sends the
obligation with all 27 controls (`grc/mapping/propose.py`). The knowledge base above is built and tested on its own.
The CISO then reads each link on the Regulations tab, with both texts side by side, and approves or rejects it
(`grc/mapping/review.py`). A rejection needs a written reason and the link stops counting; there is no "approve all".
A link that still waits is counted, so the verdicts stay a draft until the review is finished. The GDPR run has 546
links that passed the automatic checks, and no systematic review was done: 2 links of a random sample of 20 were judged,
which is too few for an accuracy figure.

**419-C4, traceability.** From a SOP to its control, standard, policy and clauses [main]; and from one control to its
test and evidence (A-12) [main]. A direct link from a requirement to a risk is **not built**.

**419-C5, gaps.** The report lists controls that satisfy one framework but not another, and assets missing a framework
(`grc/mapping/gaps.py`) [main].

**419-C6, conflicts.** A person compares a pair of articles of two laws on one screen and records a decision:
*conflict*, *no conflict* or *unsure*, with a reason of at least 10 characters. Only the CISO and the admin may decide.
Five candidate pairs are listed by article number with our own one-line reason: GDPR Art. 33 against PDPL Art. 7
(who must be told and when), GDPR Art. 34 against PDPL Art. 7, GDPR Art. 45 against PDPL Art. 14 (moving data abroad),
GDPR Art. 17 against PDPL Art. 3 (erasure, read only briefly), and GDPR Art. 45 against Saudi PDPL Art. 29
[`data/horusmart/conflict_candidates.yaml`, main]. The code **proposes nothing**: it shows the quotes, and a human
decides. Decisions are kept in memory for now.

**The flagged conflict (419-V2):** moving data abroad, GDPR Art. 45 against the Egyptian PDPL Art. 14, was marked a
real conflict: the same transfer without a licence is lawful under one law and not under the other. A company that
gets the licence can obey both. The GDPR sentence that matters (Art. 45(1), a permission) is not among the quotes on
screen, because extraction keeps duties only. The Saudi candidate was marked *not sure*, because its Regulations were
not read [`docs/evidence/grc/2026-12-25_conflict-decision_store-abroad.md`, `..._conflict-decision_transfer-ksa.md`].

### Pillar II: risk

**419-P2, methods.** Risk methods are plug-ins chosen in configuration: ISO 27005 with NIST 800-30 (a 0–5 likelihood and
five impact areas, scale from Lecture 3, slides 15–17) and OCTAVE Allegro [main]; EBIOS RM and adapted CRAMM and
MEHARI [main]. All methods read the same 8 HorusMart scenarios (`data/horusmart/risks.yaml`), and each one shows its working.
CRAMM and MEHARI are **adapted**: we did not have their full text, so we kept only their published structure (to confirm
with the instructor). Single points of failure (an asset others depend on with no recorded backup, most critical first)
and STRIDE (the model proposes threats per asset, a human decides) are in `grc/risk/spof.py` and `stride.py` [main].
The CISO asks for threats and accepts or rejects each one on the Risk register tab; an accepted threat changes no
risk score. One real run on the 8 assets gave 39 threats: 36 accepted and 3 rejected. Numbers 1-16 were reviewed by
the GRC lead; for 17-39 the lead confirmed a recommendation made by Claude. Two of the 3 rejected reasons misread the
`never_block` flag (`docs/evidence/grc/2026-12-25_stride_real-model-run.md`, `..._stride-review.md`).

**Live updates (D-026, status: Proposed).** Rules, per risk on the asset, with the 0–5 likelihood scale:

| Event | Effect |
|---|---|
| Red finding `verified` | inherent and residual likelihood go to 5 (a chain does it for every verified step) |
| Blue `contained` | residual goes back to the estimate in `risks.yaml` (blocked, not fixed) |
| Blue `monitoring` | ends a containment: residual goes back to inherent [main; decision D-036 is Proposed] |
| Blue `remediated` | residual goes to 1 |
| Other outcomes | no change; Blue never raises risk and never changes inherent |

Order is decided by when things happened (`verified_at` against `contained_at`), not by arrival, because Red's retries
often make Blue's message arrive first. Stored events are the record and the live values are rebuilt by replaying them
(D-028), so the same events always give the same history. Every change is stored with its reason and source event.
These are a team assumption, not a standard. Clocks of different hosts may differ by up to 2 s (LAB_SETUP P7), so two
events less than 2 s apart on different hosts can be ordered wrongly.

### Pillar III: treatment and optimization

**419-P3, treatments.** Mitigate, transfer, avoid or accept. Each needs a CISO sign-off, and *accept* needs a longer
rationale (`grc/risk/treatment.py`) [main]. The proposer and the approver must be different people; the GRC service
refuses a self-approval with 403, and the console writes an audit entry **before** it sends the action, so an action
that cannot be audited is not carried out.

**Optimizer.** Given a budget in EGP and a list of safeguards (cost and risk reduction), choose at most one safeguard
per risk to reduce risk most: exact dynamic programming, with a fixed tie-break (most reduction, then lower cost, then
lower IDs) and a brute-force test on small random cases (D-033, `grc/optimizer/`) [main]. The data file `data/horusmart/safeguards.yaml` holds 14
safeguards for the 8 risks (one to three alternatives per risk). It is **synthetic**: every cost and every after-likelihood
is a team assumption, stated in the file [main]. Example for 200,000 EGP: the optimizer picks SG-01, SG-09, SG-11 and
SG-14 (four safeguards, 29 risk points, nothing left), and as the budget grows the chosen set changes at 19 of 28 budgets
[`docs/evidence/grc/2026-12-24_optimizer-sweep_safeguards.md`]. Ganna reviewed the values on
25 December 2026 and found them reasonable as stated assumptions. The weakest one is SG-10: it is a detective control (an
alert), so its likelihood reduction is the least certain. Two limits: costs are one-time only (no running cost), and only
one safeguard is chosen per risk, so combined effects are not modelled. The CISO page has an **Optimizer** tab that asks
for a budget and shows the chosen set and why the others were left out (`services/console`, screenshots in section 6).

### Pillar IV: business impact and incidents

**419-P4, BIA, both rules.** Rule 1: RTO + WRT ≤ MTD. Rule 2: backup interval ≤ RPO. The two rules are checked
separately, so an asset can break one, both or none (`grc/bia/validator.py`) [main]. Bad input (missing, negative or not a
whole number) is rejected with a message, not checked. The real register of 8 assets breaks neither rule. To show both
failing we use a **synthetic what-if copy** that changes three assets and never reaches Red or Blue [main]:

| Asset | Change | Rule 1 | Rule 2 |
|---|---|---|---|
| AST-SHOP-WEB | WRT 60 → 150 | 120 + 150 = 270 > 240: fails by 30 | 10 ≤ 15: passes |
| AST-MOBILE-API | backup every 30 → 120 min | 240 + 120 = 360 ≤ 480: passes | 120 > 60: fails by 60 |
| AST-DC01 | RTO 60 → 90, WRT 30 → 60, backup 60 → 240 | 90 + 60 = 150 > 120: fails by 30 | 240 > 60: fails by 180 |

Source: `docs/evidence/grc/2026-12-24_bia-what-if_bia_what_if.md` [main]. The report must call this a what-if
wherever it uses it.

**Resumption sites.** The cheapest site (cold, shared, warm, hot, mirrored) that meets the RTO; if it is over the budget
level, the CISO decides (`grc/bia/sites.py`) [main]. The recovery times and cost order are our own planning values,
stated in the code.

**SLA audit.** Flags vague third-party SLA clauses (no number, no remedy) (`grc/bia/sla_audit.py`) [main].

**419-A1.** BIA and the optimizer are built; the optimizer runs on synthetic data (above).

**CSIRT escalation.** Who must be told for an incident of a given type, by role, with a deadline, from a file
(`grc/csirt.py`) [main]. The roles are synthetic job titles (IR duty officer, CSIRT lead, CISO, data protection officer, asset owner), not people, and the minutes to notify each role are our own estimates, not from a standard (`data/horusmart/csirt.yaml`).

**Breach notification.** A countdown for each law that applies, started when the incident is detected: GDPR Art. 33
(72 hours) and PDPL Art. 7 (72 hours, to the Personal Data Protection Center), a draft notice per law with the
sections the law asks for and gaps left for the data-protection officer, and a "who must be told" table [main].
The PDPL text is the unofficial translation (see section 3). The draft notice is not sent anywhere.

**419-A2, human in the loop.** No treatment without a CISO signature; nobody signs their own proposal; the console and
GRC both write to the audit log [main].

**419-A3, after-action review.** For a finished incident: the timeline, MTTD and MTTC against targets per tier, MTTR
against the RTO and the SLA, and suggestions that come from rules, not from a model. Status stays *draft*. A false
positive gets no timing checks; an incident still open returns 409 "still open" (`grc/aar.py`) [main].

### Integration

**419-I1 to I3.** `GET /api/v1/assets/profile`, `POST /api/v1/findings` (JSON, envelope or SARIF, chains explicit) and
`POST /api/v1/incidents`, with the handout's field names [main]. A repeated event returns `duplicate`.

**Bonus, traced run.** `GET /api/v1/trace/{exercise_run_id}` shows asset, finding, detection, incident, containment,
risk update and CISO decision on one screen; each step says who concluded it: verified, rule, AI (not checked) or human
(`grc/trace.py`) [main].

**Proposal, Policy-to-Proof.** For control CTL-ACC-03 on AST-MOBILE-API: a test is proposed, Red's verified finding
shows it failed, Blue's replay of the same proof of concept shows it blocked, so the control is *proven*, each step
with its evidence (`grc/proof.py`, `data/horusmart/control_tests.yaml`) [main]. CISO approval of the test request and
the console tab [main]. Blue's virtual patch stops the attack at the WAF; it does not mean the API's own check
was fixed.

**Compliance drift.** A verified finding flags the implemented and partial controls on the attacked asset, and the
clauses in doubt (`grc/mapping/drift.py`) [main]; endpoint and console tab [main].

### Decision records (ADRs)

| ID | Decision | Status |
|---|---|---|
| D-026 | Live risk rules: fixed likelihood values, ordered by event time | Proposed `TODO(team)` approve |
| D-027 | LLM quote kept only if found word for word; no similarity | Proposed `TODO(team)` approve |
| D-028 | Stored events are the record; live risk rebuilt by replay | Proposed `TODO(team)` approve |
| D-029 | Console-only endpoints under `/internal/v1/`, outside the frozen contract | Proposed `TODO(team)` approve |
| D-033 | Dynamic programming, not OR-Tools, for the optimizer | Proposed `TODO(team)` approve |

The report may call these "decisions" only after the team approves them in `docs/DECISIONS.md`.

## 5. Results and evaluation

Only results that exist are listed; everything else is a gap, not a number.

| Result | Value | Source |
|---|---|---|
| Reader and splitter on a seen and an unseen regulation | GDPR 88 pages, 99 articles; NIST 800-53 492 pages, 1,012 clauses; 0 invented rules kept of 1,136 tried (stand-in model) | `docs/evidence/grc/2026-12-12_a03-...md` [main] |
| Knowledge-base retrieval | recall@5: qwen3 12/14, nomic 10/14; 14 questions, so one question moves a score by 0.07 | `docs/evidence/grc/kb_retrieval_comparison.md` [main] |
| Knowledge-base on held-out questions | see the file; a very small set, so read the numbers as a hint only | `docs/evidence/grc/kb_retrieval_heldout.md` [main] |
| BIA, both rules failing | 3 of 8 assets fail in the what-if (rule 1 only, rule 2 only, both); the real register fails 0 of 8 | `docs/evidence/grc/2026-12-24_bia-what-if_...md` [main] |
| Live risk update | `TODO(result)`: re-run on the live stack and attach the history; in a hand-run walk-through on 2026-12-24 RSK-MOBILE-API-001 went likelihood 4 → 5 (score 16 → 20) after Red's verified finding, and residual 5 → 4 after Blue's contained incident; the walk-through used a local GRC with an in-memory audit log, was not on Docker and is not committed | rehearsal notes; `docs/grc/DEMO_419.md` [main] |
| Breach clocks | Clocks read "running" with about 72 h left when the incident is recent; stale examples read "overdue". Screenshot: `docs/evidence/ui/2026-12-25_a08-breach-clocks_local.png` | `scripts/demo_events.py` [main] |
| Mapping quality against the gold set | `qwen3.5:4b`, 20 synthetic pairs, labels drafted by Claude and reviewed by Ganna. Expected link found: 10 of 15 (the other 5 were proposed but refused by the exact-quote check). Relation type correct: 2 of the 10 found. No link where none is expected: 3 of 4. Framework-specific: 0 of 1. Conflicts: not measured. A small sample; the test sends the whole clause, while the product sends one extracted sentence | `docs/evidence/grc/2026-12-25_gold_score.md` [main] |
| Mapping of GDPR with a real model | GDPR, local `qwen3.5:4b`, 24–25 December 2026. Obligations: 188 kept, 22 refused, 14 text parts skipped (a person must read them). Links: 546 accepted, 135 refused. Verdicts with the two rules above: 58 met, 44 partly met, 2 not reviewed, 84 not applicable. **No link has been reviewed by a person**, so "met" is a proposal, not compliance. The splitter was written with GDPR in view, so this is not a held-out test | `docs/evidence/grc/2026-12-25_real-model-runs_gdpr-pdpl.md` |
| Mapping of an unseen law with a real model | Saudi PDPL: 71 obligations; 193 links kept, 57 refused; 45 met, 26 partly met, 0 not met with the current verdict rules. No link reviewed. "Met" is probably too generous: one general security policy control took 46 of the 193 links | `docs/evidence/grc/2026-12-25_unseen-law_saudi-pdpl.md` |
| Optimizer budget sweep | 4 budgets and a 28-budget sweep on **synthetic** costs; the optimizer matches brute force on the real file at 13 budgets | `docs/evidence/grc/2026-12-24_optimizer-sweep_safeguards.md` [main] |
| Risk methods compared on the same 8 scenarios | SHOP-WEB SQL injection is top (or tied top) in 4 of 5; OCTAVE Allegro, which ignores likelihood, puts the domain controller first. CRAMM and MEHARI are GRC adaptations | `docs/evidence/grc/2026-12-25_risk-methods_comparison.md` |
| Automated tests | GRC and console on `main` (commit `9a7a555`): 1,426 passed, 15 skipped. On the same day the `grc` Docker profile started healthy. Red and Blue tests were not part of this run; GitHub Actions is blocked (D-035) | local run, 2026-12-25 |

**Risk methods on the same 8 scenarios**

| Method | Highest risk | Different scores for 8 risks |
|---|---|---|
| ISO 27005 / NIST SP 800-30 | RSK-SHOP-WEB-001 | 6 |
| OCTAVE Allegro | RSK-DC01-001 | 7 |
| EBIOS RM | RSK-SHOP-WEB-001 | 6 |
| CRAMM (adapted) | RSK-SHOP-WEB-001 | 6 |
| MEHARI (adapted) | SHOP-WEB, MOBILE-API and DC01 (equal) | 3 |

The scales differ, so compare levels and ranks, not scores. The largest difference in rank is 3 places
(RSK-LNX-APP01-001). CRAMM and MEHARI are our adaptations, not the published methods. Inputs are synthetic estimates.
Source: `docs/evidence/grc/2026-12-25_risk-methods_comparison.md`.

## 6. Screenshots and telemetry artifacts

All in `docs/evidence/ui/`, names starting `2026-12-25_`. Cross-course JSON is in
`contracts/examples/valid/envelope_finding.json` and `envelope_incident.json`.

| Handout item | File (after `2026-12-25_`) |
|---|---|
| Standard upload | `a03-upload-obligations_local.png` |
| Mapping and human review | `a04-link-review_local.png` |
| Risk-register updates | `a06-risk-register-updates_local.png` |
| Optimizer, budgets 100,000 and 200,000 EGP | `g07-optimizer-tab-100000_local.png`, `g07-optimizer-tab-200000_local.png` |
| After-action review | `a08-after-action-review_local.png` |
| Breach clocks and notification draft | `a08-breach-clocks_local.png`, `a08-breach-draft_local.png` |
| One flagged framework conflict (419-V2) | `a04-conflict-list_local.png`, `a04-conflict-decision_local.png` |
| BIA with both rules failing (what-if) | `a07-bia-what-if_local.png` |
| Traced run (bonus) | `bonus-trace_local.png` |

> The screenshots show synthetic data on a local setup. The finding and incident are the contract example events
> with new dates (`scripts/demo_events.py`), **not a lab run**, and the uploaded regulation in the upload and review
> pictures is a short fictional one written for the demo.

The link review picture also shows a model mistake worth saying out loud: it calls "give each user a unique account"
**equivalent** to the account life-cycle control, which does not say that accounts are unique.

## 7. Deployment and user guide

```
docker compose --profile grc up -d
```

Settings in `.env` (see `.env.example`): `GRC_DATABASE_URL`, `GRC_API_KEY` (console), `RED_API_KEY`, `BLUE_API_KEY`,
`LLM_MODEL_GRC` (local Ollama model for role `grc`). The console is at `http://127.0.0.1:8501` and the GRC API at
`http://127.0.0.1:8003`. Contract routes use the Red or Blue key; console routes use the console key and a user and
role header. Roles: red operator, SOC analyst, CISO, admin.

Example (PowerShell), sending fresh demo events to a local GRC [main]:

```
python scripts/demo_events.py --send http://127.0.0.1:8003
```

Contract routes that GRC serves:

| Route | Who | Purpose |
|---|---|---|
| `GET /api/v1/assets/profile` | open (no key yet) | asset criticality for Red and Blue |
| `POST /api/v1/findings` | Red key | verified findings (JSON, envelope or SARIF 2.1.0) |
| `POST /api/v1/incidents` | Blue key | incidents |
| `GET /api/v1/trace/{exercise_run_id}` | console key | the whole chain of one exercise |

`GET /healthz` is for the container health check.

Console routes (console key, user and role; outside the contract, D-029), all under `/internal/v1/`:

| Area | Routes |
|---|---|
| Regulations | `POST regulations`, `GET regulations/{code}` |
| Mapping | `POST` and `GET regulations/{code}/mapping`, `POST regulations/{code}/mapping/decisions` |
| Conflicts | `GET conflicts`, `POST conflicts/{pair_id}/decision` |
| Risk | `GET risks`, `GET risks/history`, `GET risks/treatments`, `POST risks/{risk_id}/treatment`, `POST risks/{risk_id}/treatment/signoff` |
| STRIDE | `GET` and `POST assets/{asset_id}/stride`, `POST assets/{asset_id}/stride/{proposal_id}/review` |
| Optimizer | `POST optimizer` |
| BIA and incidents | `GET bia`, `GET incidents/{incident_id}/aar`, `GET incidents/{incident_id}/breach` |
| Control proof and drift | `GET proof`, `POST proof/requests`, `POST proof/requests/{request_id}/decision`, `GET drift` |

One `curl` example per contract route. Run them from the repository root in Git Bash, with the keys from `.env` set as
variables. They were tried on a local GRC with the in-memory store (not on Docker) and answered 200, 202, 202 and 200.

```bash
curl "http://127.0.0.1:8003/api/v1/assets/profile?asset_id=AST-SHOP-WEB"

curl -X POST http://127.0.0.1:8003/api/v1/findings -H "X-TRIAD-Key: $RED_API_KEY" \
  -H "Content-Type: application/json" --data-binary @contracts/examples/valid/envelope_finding.json

curl -X POST http://127.0.0.1:8003/api/v1/incidents -H "X-TRIAD-Key: $BLUE_API_KEY" \
  -H "Content-Type: application/json" --data-binary @contracts/examples/valid/envelope_incident.json

curl http://127.0.0.1:8003/api/v1/trace/EXR-20261215-001 -H "X-TRIAD-Key: $GRC_API_KEY"
```

## 8. Limitations, failures and lessons

- **The small local model maps weakly.** On the gold set it found 10 of 15 expected links and gave the right relation type
  for only 2 of those 10. On GDPR nobody has reviewed its links yet. This is why a person must decide.
- **Real-model mapping was run on GDPR and the Saudi law only** (the Egyptian PDPL was only extracted). 14 GDPR and 3
  PDPL text parts were skipped. No link from either run has had a systematic review.
- **The PDPL source is an unofficial translation** and the Executive Regulations were not read. The breach deadline and
  notice sections are our reading of it. A lawyer or the instructor must confirm.
- **Conflicts are decided by people.** The four candidates are our guesses at where the laws might disagree. We do not claim
  any of them is a real conflict until a reviewer decides. One was marked real and one not sure; three are undecided.
- **The optimizer runs on made-up costs.** The code is tested against brute force, but every cost and risk
  reduction in `safeguards.yaml` is a team assumption, so the results show how it behaves, not what a real company would pay.
  Costs are one-time only (no running cost), and one safeguard per risk means combined effects are not modelled.
- **Live risk changes likelihood only**, never impact, and the rules are a team assumption (D-026).
- **Drift is coarse.** A verified finding flags every implemented or partial control on the asset, not only the one that failed.
- **"Proven" by Blue's virtual patch** means the attack is stopped at the WAF, not that the API's own check was fixed.
- **Anyone who holds `GRC_API_KEY` can claim any console role**; roles are checked, but not authenticated (stated in
  `grc/api/treatments.py`). Fine for the lab, not for production.
- **Some data lives in memory:** conflict decisions and STRIDE proposals are lost when GRC restarts.
- **Real register passes both BIA rules**; the failing numbers are a what-if.
- **CI was unavailable** (account billing, D-035). Every check was run locally; this is stated in each pull request.

**Lessons** (`TODO(team)`: keep at least two)

- **One bad answer must not lose a long run.** The first real GDPR extraction stopped after about 28 minutes because
  one answer was cut at the length limit twice. Now the part is skipped and listed for a person.
- **A high "met" count was a warning.** The first mapping said 159 of 188 obligations were met. 143 of the 159 linked
  to the general security policy, and some were duties of public bodies. Two fixed rules bring it to 58.
- **A field name is not its meaning.** Blue's automatic block has a timer, and GRC read its end as repair time. A
  teammate noticed it in review.
- **Passing tests did not mean it ran.** A file path that worked on a laptop made `grc-api` crash at start inside its
  container. Starting the real containers is now part of the check.

## 9. Division of work and AI-assistance disclosure

`TODO(team)`: table of members and areas from `pm/PROGRESS.md` (generated, so copy it rather than retyping).
CNC 419: Ahmed (GRC lead: ingestion, mapping, risk, BIA, AAR, breach, report), Ganna (knowledge base, optimizer, mapping
evaluation, LLM metering), Hamza (console shell and roles), Omar and Yassin (their courses, the contracts and the
integration). Confirm with each person before printing.

**AI assistance.** Claude Code (Anthropic) helped write code, tests and documents for the GRC part. Every pull request has
an "AI assistance" section. The rules we kept: synthetic data only; no real data in a hosted model (the project model is
local Ollama); each change is read, run and defended by the student who opens it; tests are mutation-checked by breaking
the rule on purpose and confirming a test fails. Anything in this report that came from a run is labelled with its
source; nothing was invented to fill a gap.
