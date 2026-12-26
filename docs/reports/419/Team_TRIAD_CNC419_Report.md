# TRIAD: the GRC platform

**CNC 419, Information Security Governance, Risk and Compliance.** Course part of project **TRIAD** (Red, Blue and GRC) for the fictional company HorusMart. Instructor: Dr. M. Hataba. December 2026.

| Name | ID | Main area |
|---|---|---|
| Ahmed Mohammed | 320230157 | GRC lead (CNC 419) |
| Yassin Bassam | 320230141 | Red agent, team lead |
| Omar Sameh | 320230044 | Blue pipeline |
| Hamza Ahmed | 320230173 | Blue infrastructure, console |
| Ganna Mokhtar | 320230197 | AI and LLM work |

## 1. Overview and architecture

TRIAD has three parts that talk only through REST contracts: a Red agent that attacks an isolated lab (CNC 418), a Blue pipeline that detects and contains attacks (CNC 411), and the GRC platform described here. GRC sits in the middle of the loop:

- GRC publishes what matters: the asset profiles, with each asset's criticality tier and business-impact numbers (`GET /api/v1/assets/profile`).
- Red sends verified findings (`POST /api/v1/findings`) and Blue sends incidents (`POST /api/v1/incidents`). Both use the same envelope with event IDs, so a repeated message changes nothing.
- GRC turns them into risk changes, compliance flags and decisions for the CISO, and shows the whole chain of one exercise run on one screen (`GET /api/v1/trace/{exercise_run_id}`).

![Figure 1. The GRC platform and its two neighbours.](architecture.svg){wide}

Contract routes live under `/api/v1/` and are frozen (D-025). Routes only the console uses live under `/internal/v1/` and are not part of the contract (D-029).

One principle runs through everything: **the AI proposes, deterministic code decides.** A language model may read a regulation, suggest a mapping or suggest threats. It never changes a number, a link or a decision on its own:

- model output must match a JSON schema, with fixed words for the fields that matter;
- a quote from a regulation is accepted only if it is found word for word in the source text (D-027);
- a refusal is kept with its reason, so a reviewer can see what was rejected and why;
- a treatment of a risk needs a CISO signature, and nobody can sign their own proposal.

## 2. Tools, models and frameworks

| Item | What we use | Why |
|---|---|---|
| Service | Python 3.12, FastAPI, Pydantic v2 | Typed input at every border; the contracts are JSON Schemas |
| Database | PostgreSQL 16, schema `grc` | One instance for all three parts (D-004). The knowledge-base vectors are kept in numpy files, not in pgvector |
| Console | Streamlit | One page per role, quick to build and test (D-014) |
| Language model | `qwen3.5:4b` through Ollama, role `grc` | No company data leaves the machine (D-005); used only to propose |
| Embeddings | `nomic-embed-text` (the default in `.env.example`), compared with a `qwen3` embedding model | See the retrieval results in section 4 |
| Optimizer | Exact dynamic programming, our own code | Small problem, the answer can be checked against brute force, no new dependency (D-033) |

**Frameworks and laws.** The control catalog holds 27 controls, each with clause IDs from ISO/IEC 27001, NIST SP 800-53, PCI DSS and GDPR (`data/horusmart/controls.yaml`). The Egyptian Personal Data Protection Law (Law 151 of 2020, PDPL) is used for the breach rules and the conflict screen; our copy is an **unofficial English translation** and the Executive Regulations were not read. ISO/IEC 42001 shapes the AI register and appears in the knowledge base only as our own summaries. No text of a licensed standard is in the repository (D-015).

**Model runs, tokens, latency and cost.** All real runs used `qwen3.5:4b` on one team laptop. Latency is wall-clock run time divided by calls. API cost is **0** for every run (local model); electricity was not measured.

| Run | Calls | Cut off | Prompt tokens | Output tokens | Run time | Average per call |
|---|---|---|---|---|---|---|
| GDPR obligation extraction | 179 | 39 | 117,319 | 35,150 | 171 min | 57 s |
| GDPR control mapping | 201 | 13 | 297,679 | 74,769 | 407 min | 121 s |
| PDPL obligation extraction | 61 | 6 | 20,479 | 7,452 | 31 min | 30 s |
| Saudi PDPL, extraction and mapping | 121 | 8 | 125,878 | 33,231 | 159 min | 79 s |
| STRIDE, 8 assets | 8 | 0 | 1,242 | 3,180 | 517 s | 65 s |

A cut-off answer is retried; a text part is skipped, and listed for a person, when its tries fail. Sources: `docs/evidence/grc/2026-12-25_real-model-runs_gdpr-pdpl.md`, `2026-12-25_stride_real-model-run.md`, `2026-12-25_unseen-law_saudi-pdpl.md`.

## 3. Engineering decisions (answers by handout label)

### Pillar I: governance, ingestion and mapping

**419-P1, ingestion.** A user uploads a PDF or DOCX of a regulation from the Regulations tab or through `POST /internal/v1/regulations`. The reader keeps the page numbers, a splitter cuts the text into clauses (articles, sections or, with no headings, paragraphs), and the model proposes obligations per clause. An obligation is kept **only if its quote is found word for word** in the clause (D-027). On GDPR (88 pages) the splitter found all 99 articles once each. On NIST SP 800-53 (not used to build it, 492 pages) the paragraph fallback gave 1,012 clauses; that run used a stand-in model, so it tests the reader, splitter and quote check, not how well a real model quotes.

With the real local model: GDPR gave 188 obligations kept, 22 refused and 14 text parts skipped; PDPL gave 55 kept, 1 refused and 3 skipped. **On a law that played no part in building the pipeline**, the Saudi Personal Data Protection Law (16 pages): 43 clauses, 71 obligations kept, 5 refused, no part skipped. One article heading was not in the PDF's text, so that article was read as part of the one before it (`docs/evidence/grc/2026-12-25_unseen-law_saudi-pdpl.md`).

**Policy hierarchy.** One policy, 13 standards (one per domain) and 27 SOPs, generated from the control catalog so every line traces back to clauses (`grc/governance/policies.py`). The GRC lead, acting as CISO of the synthetic company, approved version 0.1 on 2026-12-25.

**AI governance.** A register of 7 AI systems with oversight, limits and a drift check against `.env` (`data/grc/ai_register.yaml`, `grc/governance/ai_register.py`). AI model cards: docs/model_cards/

**Knowledge base.** Clauses of the pre-loaded standards are indexed for retrieval. Text of ISO 27001, ISO 42001 and PCI DSS is accepted only as our own summary, which the code enforces (`grc/kb/models.py`). The base holds 335 clauses (GDPR 121, Egyptian PDPL 116 with separate Arabic rows, NIST 800-53 30, NIST 800-30 27, ISO 27001 20, PCI DSS 12, ISO 42001 9). The team proposes a `qwen3` embedding model (D-006, not yet approved; the code default stays `nomic-embed-text`): on the 4 Arabic questions of the first set it found 4 in the top 5 and nomic none, while on the 10 English ones nomic did better (10 against 8).

**419-C1 to C3, mapping.** A link between an obligation and a control uses the four relation types of the handout (equivalent, overlapping, partially overlapping, framework-specific). One obligation may link to up to 5 controls, and a control to many obligations. Every link needs a rationale and two exact quotes of at least 3 words, one from the law and one from the control. A link that fails these checks is refused with a reason. Two fixed rules then limit the verdict "met": a duty of a public body (for example the European Commission) is *not applicable* to HorusMart, and a general policy alone gives *partly met* at most. The mapping does **not** use retrieval (RAG): each call sends one obligation with all 27 controls (`grc/mapping/propose.py`). The knowledge base is built and tested on its own. The CISO reads each link with both texts side by side and approves or rejects it; a rejection needs a written reason and the link stops counting; there is no "approve all". A link that still waits is counted, so verdicts stay a draft until the review is finished.

**419-C4, traceability.** From a SOP to its control, standard, policy and clauses, and from a control to its test and evidence. A direct link from a requirement to a risk is **not built**.

**419-C5, gaps.** The report lists controls that satisfy one framework but not another, and assets missing a framework (`grc/mapping/gaps.py`).

**419-C6, conflicts.** A person compares a pair of articles of two laws on one screen and records *conflict*, *no conflict* or *unsure*, with a reason. Only the CISO and the admin may decide. Five candidate pairs are listed by article number: GDPR Art. 33 and Art. 34 against PDPL Art. 7 (who must be told and when), GDPR Art. 45 against PDPL Art. 14 (moving data abroad), GDPR Art. 17 against PDPL Art. 3 (erasure), and GDPR Art. 45 against Saudi PDPL Art. 29. The code proposes no verdict: it shows the quotes and a human decides.

**The flagged conflict (419-V2):** moving data abroad, GDPR Art. 45 against the Egyptian PDPL Art. 14, was marked a real conflict: the same transfer without a licence is lawful under one law and not under the other. A company that gets the licence can obey both. The GDPR sentence that matters (Art. 45(1), a permission) is not among the quotes on screen, because extraction keeps duties only. The Saudi candidate was marked *not sure*, because its Regulations were not read. Three candidates are undecided (`docs/evidence/grc/2026-12-25_conflict-decision_store-abroad.md`).

### Pillar II: risk

**419-P2, methods.** Risk methods are plug-ins chosen in configuration: ISO 27005 with NIST 800-30 (a 0 to 5 likelihood and five impact areas, scale from Lecture 3, slides 15 to 17), OCTAVE Allegro, EBIOS RM, and adapted CRAMM and MEHARI. All read the same 8 HorusMart scenarios and each shows its working. CRAMM and MEHARI are **adapted**: we did not have their full text, so we kept only their published structure (to confirm with the instructor). Single points of failure (an asset others depend on with no recorded backup) and STRIDE are in `grc/risk/`.

For STRIDE the model proposes threats per asset and the CISO accepts or rejects each one; an accepted threat changes no score. One real run on the 8 assets gave 39 threats: 36 accepted, 3 rejected. Numbers 1 to 16 were reviewed by the GRC lead; for 17 to 39 the lead confirmed a recommendation made by Claude (an AI assistant).

**Live updates (D-026, Proposed).** Rules per risk on the asset:

| Event | Effect |
|---|---|
| Red finding `verified` | inherent and residual likelihood go to 5 (a chain does it for every verified step) |
| Blue `contained` | residual goes back to the estimate in `risks.yaml` (blocked, not fixed) |
| Blue `monitoring` | ends a containment: residual goes back to inherent (D-036, Proposed) |
| Blue `remediated` | residual goes to 1 |
| Other outcomes | no change; Blue never raises risk and never changes inherent |

Order is decided by when things happened (`verified_at` against `contained_at`), not by arrival, because Red's retries often make Blue's message arrive first. Stored events are the record and live values are rebuilt by replaying them (D-028). Every change is stored with its reason and source event. These rules are a team assumption, not a standard. Events less than 2 s apart on different hosts can be ordered wrongly, because host clocks may differ by that much.

### Pillar III: treatment and optimization

**419-P3, treatments.** Mitigate, transfer, avoid or accept. Each needs a CISO sign-off, and *accept* needs a longer rationale. The proposer and the approver must be different people; GRC refuses a self-approval with 403, and the console writes an audit entry **before** it sends an action, so an action that cannot be audited is not carried out.

**Optimizer.** Given a budget in EGP and a list of safeguards (cost and risk reduction), it chooses at most one safeguard per risk to reduce risk most: exact dynamic programming with a fixed tie-break, and a brute-force test on small random cases. `data/horusmart/safeguards.yaml` holds 14 safeguards for the 8 risks. It is **synthetic**: every cost and after-likelihood is a team assumption. Ganna reviewed the values on 25 December and found them reasonable as stated assumptions. The weakest is SG-10, a detective control (an alert), so its likelihood reduction is the least certain.

### Pillar IV: business impact and incidents

**419-P4, BIA, both rules.** Rule 1: RTO + WRT ≤ MTD. Rule 2: backup interval ≤ RPO. They are checked separately, so an asset can break one, both or none (`grc/bia/validator.py`). Bad input is rejected with a message. The real register of 8 assets breaks neither rule. To show both failing we use a **synthetic what-if copy** that changes three assets and never reaches Red or Blue (values in minutes):

| Asset | Change | Rule 1 | Rule 2 |
|---|---|---|---|
| AST-SHOP-WEB | WRT 60 to 150 | 120 + 150 = 270 > 240: fails by 30 | 10 ≤ 15: passes |
| AST-MOBILE-API | backup every 30 to 120 | 240 + 120 = 360 ≤ 480: passes | 120 > 60: fails by 60 |
| AST-DC01 | RTO 60 to 90, WRT 30 to 60, backup 60 to 240 | 90 + 60 = 150 > 120: fails by 30 | 240 > 60: fails by 180 |

**Resumption sites.** The cheapest site (cold, shared, warm, hot, mirrored) that meets the RTO; if it is over the budget level, the CISO decides. **SLA audit.** Flags vague third-party SLA clauses (no number, no remedy).

**419-A1.** BIA and the optimizer are built; the optimizer runs on synthetic data.

**CSIRT escalation.** Who must be told for an incident of a given type, by role, with a deadline (`data/horusmart/csirt.yaml`). The roles are synthetic job titles and the minutes are our own estimates.

**Breach notification.** A countdown per applicable law from the time of detection: GDPR Art. 33 (72 hours) and PDPL Art. 7 (72 hours, to the Personal Data Protection Center), a draft notice per law with gaps left for the data-protection officer, and a "who must be told" table. Nothing is sent.

**419-A2, human in the loop.** No treatment without a CISO signature; nobody signs their own proposal; the console and GRC write to the audit log.

**419-A3, after-action review.** For a finished incident: timeline, MTTD and MTTC against targets per tier, MTTR against the RTO and the SLA, and suggestions that come from rules, not from a model. Status stays *draft*. A false positive gets no timing checks; an open incident returns 409 (`grc/aar.py`).

### Integration and extras

**419-I1 to I3.** The three contract routes use the handout's field names; findings are accepted as JSON, envelope or SARIF with chains explicit. A repeated event returns `duplicate`.

**Bonus, traced run.** One screen shows asset, finding, detection, incident, containment, risk update and CISO decision; each step says who concluded it: verified, rule, AI (not checked) or human (`grc/trace.py`).

**Policy-to-Proof.** For control CTL-ACC-03 on AST-MOBILE-API a test is proposed and approved, Red's verified finding shows it failed, and Blue's replay of the same proof of concept shows it blocked, so the control is *proven*, with the evidence of each step. Blue's virtual patch stops the attack at the WAF; it does not mean the API's own check was fixed. **Compliance drift:** a verified finding flags the controls on the attacked asset and the clauses in doubt.

### Decision records

| ID | Decision | Status |
|---|---|---|
| D-026 | Live risk rules: fixed likelihood values, ordered by event time | Proposed |
| D-027 | A model quote is kept only if found word for word | Proposed |
| D-028 | Stored events are the record; live risk is rebuilt by replay | Proposed |
| D-029 | Console-only endpoints under `/internal/v1/` | Proposed |
| D-033 | Dynamic programming, not OR-Tools, for the optimizer | Proposed |

These are implemented as described but not yet formally approved by the team in `docs/DECISIONS.md`.

## 4. Results and evaluation

Only results that exist are listed.

| Result | Value |
|---|---|
| Mapping quality, synthetic gold set of 20 pairs (labels: first draft by Claude, then reviewed) | Expected link found: 10 of 15 (the other 5 were refused by the exact-quote check). Relation type correct: 2 of those 10. No link where none is expected: 3 of 4. Framework-specific: 0 of 1. Conflicts: not measured |
| Mapping of GDPR, real model | 188 obligations; 546 links passed the checks, 135 refused. Verdicts: 58 met, 44 partly met, 2 not reviewed, 84 not applicable. 2 links of a random sample of 20 were judged: too few for an accuracy figure. Not a held-out test |
| Mapping of an unseen law (Saudi PDPL), real model | 71 obligations; 193 links kept, 57 refused; 45 met, 26 partly met, 0 not met. No link reviewed. "Met" is probably too generous: one general security policy control took 46 of the 193 links |
| Knowledge-base retrieval, 14 questions | A counted clause in the top 5: qwen3 12 of 14, nomic 10 of 14 |
| Knowledge-base retrieval, 6 held-out questions | recall@5: qwen3 6 of 6, nomic 3 of 6. Very small set: a hint only |
| BIA what-if | 3 of 8 assets fail (rule 1 only, rule 2 only, both); the real register fails 0 of 8 |
| Live risk update, demo events | RSK-MOBILE-API-001: Red's verified finding moved inherent and residual likelihood 4 to 5 (score 16 to 20); Blue's contained incident moved residual 5 to 4. Run on 25 December in process with an in-memory store, **not a lab attack** |
| Optimizer budget sweep, synthetic costs | 100,000 EGP: 16 risk points; 200,000: 29; 400,000: 44. The chosen set changes at 19 of 28 budgets; matches brute force on the real file at 13 budgets |
| Automated tests, GRC and console | 1,426 passed, 15 skipped on 25 December (commit `9a7a555`); the console tests after the upload button was added: 207 passed. The `grc` Docker profile started healthy on the same day |

**Risk methods on the same 8 scenarios.** The scales differ, so compare ranks, not scores.

| Method | Highest risk | Different scores for 8 risks |
|---|---|---|
| ISO 27005 / NIST SP 800-30 | RSK-SHOP-WEB-001 | 6 |
| OCTAVE Allegro (ignores likelihood) | RSK-DC01-001 | 7 |
| EBIOS RM | RSK-SHOP-WEB-001 | 6 |
| CRAMM (adapted) | RSK-SHOP-WEB-001 | 6 |
| MEHARI (adapted) | SHOP-WEB, MOBILE-API and DC01 (equal) | 3 |

Sources for this section are in `docs/evidence/grc/`: `gold_score`, `real-model-runs`, `unseen-law`, `kb_retrieval_comparison`, `kb_retrieval_heldout`, `bia-what-if`, `optimizer-sweep` and `risk-methods_comparison`.

**Optimizer detail, 200,000 EGP.**

| Safeguard | Risk | Cost EGP | Score before and after |
|---|---|---|---|
| SG-01 Parameterised queries and code review | RSK-SHOP-WEB-001 | 80,000 | 20 to 10 |
| SG-09 Long random passwords for service accounts | RSK-DC01-001 | 70,000 | 15 to 5 |
| SG-11 SSH key login only | RSK-LNX-APP01-001 | 20,000 | 9 to 3 |
| SG-14 Edge firewall logs to the SIEM | RSK-FW-FORTIGATE-001 | 30,000 | 6 to 3 |

## 5. Screenshots and telemetry artifacts

The screenshots show **synthetic data on a local setup**. The finding and incident are contract example events with new dates, not a lab run, and the law in the upload and review pictures is a short fictional one written for the demo. Cross-course JSON examples are in `contracts/examples/valid/envelope_finding.json` and `envelope_incident.json`.

**Sample JSON artifacts** (shortened from `contracts/examples/valid/`, synthetic). Red's verified finding and Blue's incident share the envelope and are linked by the run and finding IDs:

```
POST /api/v1/findings
{"event_type": "finding.verified", "schema_version": "1.0.0", "exercise_run_id": "EXR-20261215-001",
 "source_system": "red", "provenance": "verified",
 "payload": {"finding_id": "FND-EXR-20261215-001-001", "target_asset": "AST-MOBILE-API",
   "title": "BOLA on vehicle location endpoint", "cwe_id": "CWE-639", "mitre_technique_id": "T1190",
   "exploit_status": "verified", "severity": "high",
   "verified_poc": {"oracle": "bola_two_account_marker", "observed": "Marker MK-7f3a found in response body for user_a"}}}

POST /api/v1/incidents
{"event_type": "incident.updated", "exercise_run_id": "EXR-20261215-001", "source_system": "blue",
 "provenance": "human_approved",
 "payload": {"incident_id": "INC-EXR-20261215-001-01", "target_asset": "AST-MOBILE-API",
   "mttd_sec": 47.2, "mttc_sec": 95.0, "containment_action": "virtual_patch", "status": "contained",
   "related_finding_ids": ["FND-EXR-20261215-001-001"]}}
```

![Figure 2. Standard upload and extracted obligations.](../../evidence/ui/2026-12-25_a03-upload-obligations_local.png)

![Figure 3. Human review of one link. The model calls "give each user a unique account" equivalent to the account life-cycle control, which does not say accounts are unique: a model mistake a reviewer must reject.](../../evidence/ui/2026-12-25_a04-link-review_local.png)

![Figure 4. The flagged framework conflict and its recorded decision (419-V2).](../../evidence/ui/2026-12-25_a04-conflict-decision_local.png)

![Figure 5. Risk-register updates after a finding and an incident.](../../evidence/ui/2026-12-25_a06-risk-register-updates_local.png)

![Figure 6. BIA what-if with both rules failing.](../../evidence/ui/2026-12-25_a07-bia-what-if_local.png)

![Figure 7. Optimizer with a budget of 200,000 EGP.](../../evidence/ui/2026-12-25_g07-optimizer-tab-200000_local.png)

![Figure 8. After-action review.](../../evidence/ui/2026-12-25_a08-after-action-review_local.png)

![Figure 9. Breach-notification clocks.](../../evidence/ui/2026-12-25_a08-breach-clocks_local.png)

![Figure 10. Sample automated breach-notification draft. Gaps are left for the data-protection officer; nothing is sent.](../../evidence/ui/2026-12-25_a08-breach-draft_local.png)

## 6. Deployment and user guide

```
docker compose --profile grc up -d
```

Settings in `.env` (see `.env.example`): `GRC_DATABASE_URL`, `GRC_API_KEY` (console), `RED_API_KEY`, `BLUE_API_KEY`, `LLM_MODEL_GRC`. The console is at `http://127.0.0.1:8501` and the GRC API at `http://127.0.0.1:8003`. Contract routes use the Red or Blue key; console routes use the console key and a user and role header. Roles: red operator, SOC analyst, CISO, admin. `python scripts/demo_events.py --send http://127.0.0.1:8003` sends fresh demo events.

| Contract route | Who | Purpose |
|---|---|---|
| `GET /api/v1/assets/profile` | open (no key yet) | asset criticality for Red and Blue |
| `POST /api/v1/findings` | Red key | verified findings |
| `POST /api/v1/incidents` | Blue key | incidents |
| `GET /api/v1/trace/{exercise_run_id}` | console key | the whole chain of one exercise |

```
curl "http://127.0.0.1:8003/api/v1/assets/profile?asset_id=AST-SHOP-WEB"

curl -X POST http://127.0.0.1:8003/api/v1/findings -H "X-TRIAD-Key: $RED_API_KEY" \
  -H "Content-Type: application/json" --data-binary @contracts/examples/valid/envelope_finding.json

curl -X POST http://127.0.0.1:8003/api/v1/incidents -H "X-TRIAD-Key: $BLUE_API_KEY" \
  -H "Content-Type: application/json" --data-binary @contracts/examples/valid/envelope_incident.json
```

Console routes, all under `/internal/v1/` (outside the contract): regulations, mapping and link decisions, conflicts, risks and treatments, STRIDE, optimizer, BIA, after-action review, breach, control proof and drift.

## 7. Limitations, failures and lessons

- **The small local model maps weakly.** On the gold set it found 10 of 15 expected links and gave the right relation type for only 2 of those 10. This is why a person must decide.
- **No real-model link has had a systematic review**, on GDPR or on the Saudi law. 14 GDPR and 3 PDPL text parts were skipped. The Egyptian PDPL was only extracted, not mapped.
- **The PDPL source is an unofficial translation.** The breach deadline and notice sections are our reading of it and need a lawyer or the instructor to confirm.
- **The optimizer runs on made-up costs.** Costs are one-time only, and one safeguard per risk means combined effects are not modelled.
- **Live risk changes likelihood only**, never impact, and the rules are a team assumption.
- **Drift is coarse:** a verified finding flags every implemented or partial control on the asset.
- **Anyone who holds `GRC_API_KEY` can claim any console role**: roles are checked, not authenticated. Acceptable in the lab, not in production.
- **Some data lives in memory:** conflict decisions and STRIDE proposals are lost when GRC restarts.
- **No end-to-end lab attack fed these results.** The events shown are demo events.
- **CI was unavailable** (account billing, D-035); checks were run locally.

**Lessons**

- **One bad answer must not lose a long run.** The first real GDPR extraction stopped after about 28 minutes because one answer was cut twice. Now that part is skipped and listed for a person.
- **A high "met" count was a warning.** The first mapping said 159 of 188 obligations were met; 143 of those linked to the general security policy, and some were duties of public bodies. Two fixed rules bring it to 58.
- **A field name is not its meaning.** Blue's automatic block has a timer, and GRC read its end as repair time. A teammate noticed it in review.
- **Passing tests did not mean it ran.** A file path that worked on a laptop made `grc-api` crash at start inside its container. Starting the real containers is now part of the check.

## 8. Division of work and AI-assistance disclosure

The figures cover the **whole team project**, from `pm/PROGRESS.md` on 26 December 2026. Only `Completed` P0 and P1 tasks count and effort hours are estimates; work in progress or in review counts as zero.

| Member | Code on `main` | Tasks completed / owned | Effort completed / planned |
|---|---|---|---|
| Yassin Bassam | Red agent, shared contracts | 14 / 21 | 74 h / 95 h |
| Omar Sameh | Attack runner, lab run data, detection rules, triage, incident manager, policy gate and virtual patch | 10 / 13 | 56 h / 74 h |
| Ganna Mokhtar | ML pipeline, LLM client, GRC knowledge base and optimizer, mocks | 11 / 15 | 54 h / 77 h |
| Hamza Ahmed | Log normalizers and SOAR, collectors, Docker Compose, console | 9 / 14 | 60 h / 78 h |
| Ahmed Mohammed | GRC platform and GRC console pages | 4 / 13 | 19 h / 78 h |

Several GRC tasks (A-03, A-05, A-06, A-08, A-09) were waiting for the leader's verification on that date, so the table does not count them.

**AI assistance.** AI assistants (Claude Code, with Claude models) wrote much of the GRC code, tests, evidence documents and this report, at the direction of the team. Review varied: some pull requests were reviewed by another member, while others had only their author's and AI-assisted checks. The product itself uses a local Ollama model that only proposes; no real or personal data was sent to a hosted model. Where a result in this report came from a run, the evidence file says how it was produced.
