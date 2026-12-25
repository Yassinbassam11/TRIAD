# CNC 419 report: working outline (A-11)

Draft by Ahmed (lead) with Ganna. Target: 8–10 page PDF, using the skeleton in [DELIVERABLES.md](../DELIVERABLES.md) §1.
This file says **what each section will contain and where its facts come from**. It is not the report.
The report text is drafted in [REPORT_419_DRAFT.md](REPORT_419_DRAFT.md) (2026-12-24); statuses below may be older than the draft's.

Rules for filling it in:

- Write only what the code or `docs/evidence/` shows. A number without a source file is left as `TODO(result)`.
- Status of each part, checked on 2026-12-15:
  ✅ merged on `main` · 🟡 built, in an open PR · ❌ missing (the reason is given).
- Cite lecture slides by number only, and standards by clause ID only (D-015).

## 1. Title page (0.5 p)

CNC 419, TRIAD, five names and IDs. `TODO(team)`: IDs.

## 2. Overview and architecture (1.5 p)

- The GRC hub in the Red–Blue–GRC loop: GRC publishes asset profiles; Red sends findings; Blue sends incidents;
  GRC updates risk and compliance and asks the CISO to decide. Diagram: reuse [ARCHITECTURE.md](../ARCHITECTURE.md).
- Inside GRC: FastAPI service (`services/grc`), Postgres schema `grc`, CISO workspace in the shared Streamlit console.
- Principle to state: the AI proposes, deterministic code decides (schema enums, word-for-word quote checks,
  refusals kept with reasons, human sign-off).

## 3. Tools, models and frameworks (1 p)

| Item | What we use | Source |
|---|---|---|
| Service | Python 3.12, FastAPI, Pydantic v2, Postgres 16 | `services/grc`, `docker-compose.yml` |
| Console | Streamlit (H-11 shell, A-10 CISO page) | `services/console` |
| GRC LLM | Local Ollama model for role `grc` (D-005) | `.env.example`, AI register `data/grc/ai_register.yaml` 🟡 #90 |
| Frameworks | ISO 27001, NIST SP 800-53, PCI DSS, GDPR: clause IDs in the control catalog | `data/horusmart/controls.yaml` 🟡 #88 |

Missing for this section: ISO 42001 and Egypt PDPL refs (no texts yet); the KB / RAG design (Ganna, G-06).

## 4. Engineering decisions: every handout item by its label (3 p)

| Label | Our answer (one line) | Code / data | Status |
|---|---|---|---|
| **419-P1** ingestion | Upload PDF/DOCX → clauses → LLM obligations kept only if their quote is found word for word | `grc/ingest/` | 🟡 #79, #82, #85 |
| 419-P1 policy hierarchy | Policy → 13 standards → 27 SOPs generated from the catalog, traceable to clauses | `grc/governance/policies.py`, `docs/grc/POLICY_HIERARCHY.md` | 🟡 #91 |
| 419-P1 AI governance | Register of 6 AI systems with oversight, limits and drift check vs `.env` | `grc/governance/ai_register.py` | 🟡 #90 |
| 419-P1 pre-loaded standards | ISO 27001, NIST, PCI, GDPR by clause ID | `controls.yaml` | 🟡 #88; ❌ ISO 42001, PDPL |
| **419-C1** relation types | equivalent / overlapping / partially_overlapping / framework-specific, as the handout names them; shown per link on the **Regulations** tab (mapping view) | `grc/mapping/links.py`, `grc/mapping/view.py` | 🟡 #88 |
| **419-C2** many-to-many | One obligation → up to 5 controls; one control → many obligations | `links.py`, `propose.py` | 🟡 #88, #89 |
| **419-C3** rationale | Each link needs a rationale and two exact quotes (law and control), ≥ 3 words | `links.py` | 🟡 #88 |
| **419-C4** traceability | SOP → control → standard → policy → clauses works; control → test → evidence for one control (A-12); requirement → risk link not built | `policies.py` `trace()`, `grc/proof.py` | 🟡 #91, #107; ❌ A-04 step 6 |
| **419-C5** gaps | Control meets one framework but not another; assets missing a framework | `grc/mapping/gaps.py` | 🟡 #89 |
| **419-C6** conflicts | Conflicts tab: four candidates (GDPR against the PDPL translation) with both quotes, page and article side by side and a human decision. A candidate list read by people, not a detector; recall is not measured | `grc/mapping/conflicts.py`, `data/horusmart/conflict_candidates.yaml` | 🟡 in review |
| **419-P2** ISRM plug-ins | ISO 27005 + NIST 800-30 matrix (Lec. 3 slides 15–17) and OCTAVE Allegro, chosen in config; EBIOS RM with the ANSSI scales G1–G4 × V1–V4; CRAMM and MEHARI as ADAPTED methods (their structure with GRC's own scales, labelled so, because no free published scales were found; see CHANGELOG 2026-12-23). All in review | `grc/risk/methods/` | 🟡 #75, #78 |
| 419-P2 SPOF, STRIDE | SPOF: an asset others need with no recorded backup, most critical first. STRIDE: the LLM proposes threats per asset, a human decides | `grc/risk/spof.py`, `grc/risk/stride.py` | 🟡 #77 |
| 419-P2 live updates | Verified finding → likelihood 5 (chain: every verified step); contained → estimate, remediated → 1, monitoring (containment ended) → back to inherent; ordered by when things happened (`verified_at` vs `contained_at`), not arrival. Rules proposed as D-026 and D-036 | `grc/risk/live.py`, `docs/DECISIONS.md` | 🟡 #100, #108 |
| **419-P3** treatments | Mitigate / Transfer / Avoid / Accept, each needs a CISO sign-off; Accept needs a longer rationale | `grc/risk/treatment.py` | 🟡 #86 |
| 419-P3 optimizer | Exact dynamic programming (D-033), ≤ 1 safeguard per risk, ROI = risk points per EGP (agreed on #75); runs on the synthetic safeguards file (14 safeguards, all costs team assumptions) | `grc/optimizer/`, `data/horusmart/safeguards.yaml` | 🟡 in review |
| **419-P4** BIA | Rule 1 RTO + WRT ≤ MTD and rule 2 backup interval ≤ RPO, checked separately | `grc/bia/validator.py` | ✅ |
| 419-P4 resumption sites | Cheapest site that meets the RTO; over budget → CISO decides | `grc/bia/sites.py` | ✅ |
| 419-P4 SLA audit | Flags vague SLA clauses (no number, no remedy) | `grc/bia/sla_audit.py` | ✅ |
| 419-P4 CSIRT escalation | Roles (L7) and minutes per severity, Tier 1 and personal-data rules; minutes are GRC estimates | `grc/csirt.py`, `data/horusmart/csirt.yaml` | 🟡 in review |
| 419-P4 breach notification | GDPR (Art. 33) and Egyptian PDPL (Art. 7) 72 h countdowns from detection, live on the **Breach notice** tab, with a draft notice for each. PDPL read in an **unofficial translation**; its Executive Regulations were not read (A-08.2) | `grc/breach.py`, `data/horusmart/breach_rules.yaml` | 🟡 in review |
| **419-A1** | BIA ✅; optimizer 🟡 (see P3) | | |
| **419-A2** HITL | No treatment without a CISO signature; nobody signs their own proposal; console and GRC both write the audit log | `treatment.py`, `console/views/ciso.py` | 🟡 #86, #92 |
| **419-A3** AAR | Timeline, MTTD/MTTC vs tier targets, MTTR vs RTO and SLA, rule-based suggestions, status draft; false positive → no timing checks, only "tune the rule"; still open → no AAR yet (409) | `grc/aar.py` | 🟡 #87 |
| **419-I1** | `GET /api/v1/assets/profile` with the handout fields | `grc/api/app.py` | ✅ |
| **419-I2** | `POST /api/v1/findings` (JSON, envelope, SARIF; chains explicit) + risk update | `app.py`, `live.py` | ✅ intake; 🟡 #100 update |
| **419-I3** | `POST /api/v1/incidents` + residual recalculation | `app.py`, `live.py` | ✅ intake; 🟡 #100 update |
| **419-G2** | Every AI output is a draft with its quotes; refusals kept with reasons; material decisions signed | `links.py`, `treatment.py` | 🟡 |
| **419-G3** | Synthetic HorusMart data only; local Ollama; no real records | `data/horusmart/`, `.env.example` | ✅ |

Beyond the handout labels (bonus and team aims):

| Item | Our answer (one line) | Code / data | Status |
|---|---|---|---|
| **BONUS-3D** traced run | `GET /api/v1/trace/{exercise_run_id}`: asset → finding → detection → incident → containment → risk update → CISO decision; each node keeps who concluded it (verified / rule / AI / human) | `grc/trace.py`, `contracts/schemas/trace.schema.json`, console Trace tab | 🟡 #104 (contract-change), #105, #92 |
| **PROPOSAL-A5** Policy-to-Proof (A-12) | CTL-ACC-03 on AST-MOBILE-API: proposed test → Red's BOLA verified (failed) → Blue's replay of the PoC blocked (proven), each step with evidence | `grc/proof.py`, `data/horusmart/control_tests.yaml` | 🟡 #107 steps 1–2; step 3 (CISO approval, console Control proof tab) in review, kept in Postgres (`grc.proof_requests`, run on a throwaway database 2026-12-23, not yet in the full compose stack) or in memory without one; ❌ Red cannot read the approval (frozen contract), a Red operator runs the test by hand |
| Compliance drift (M09-03) | A verified finding flags the implemented / partial controls on the attacked asset and the clauses in doubt | `grc/mapping/drift.py`; `GET /internal/v1/drift` and the CISO **Compliance drift** tab (in review) | 🟡 #101 |

Also needed here: 3–4 ADRs for GATE-3. Written in [DECISIONS.md](../DECISIONS.md), all **Proposed** in #108 (the team
must approve them before the report calls them decisions):

| ADR | Decision | Labels it supports |
|---|---|---|
| D-026 | Live risk rules: fixed likelihood values, ordered by when things happened | 419-P2, 419-I2, 419-I3 |
| D-027 | LLM quote kept only if found word for word; no similarity | 419-P1, 419-C3, 419-G2 |
| D-028 | Stored events are the record; live risk rebuilt by replay | 419-P2, 419-A3, BONUS-3D |
| D-029 | Console-only endpoints under `/internal/v1/`, outside the frozen contract | 419-A2, 419-I1–I3 |
| D-036 | `monitoring` ends a containment: residual goes back to inherent (one exception to D-026) | 419-P2 |

## 5. Results and evaluation (2 p)

| Result | Source | Status |
|---|---|---|
| Mapping on an unseen regulation: obligations kept / refused, links accepted / refused | real model run (419-V1); the page and API are built (`POST /internal/v1/regulations/{code}/mapping`), tested with a fake model only | ❌ needs Ganna's model + #82 merged |
| Mapping gold-set evaluation | Ganna writes (DELIVERABLES §2) | ❌ |
| BIA worked numbers for both rules | `docs/evidence/grc/2026-12-24_bia-what-if_bia_what_if.md` | 🟡 in review: from a synthetic what-if (3 of 8 assets fail, each rule on its own and both together); the real register still fails 0 of 8, see open question 1 |
| Risk method comparison on the same 8 scenarios | `scripts/risk_methods_evidence.py` | `docs/evidence/grc/2026-12-25_risk-methods_comparison.md` |
| Live update before / after | RSK-MOBILE-API-001: 16 → 20 after Red → 16 after Blue contained (test run, contract examples) | 🟡 #100; re-run live for the report |
| Policy-to-Proof for CTL-ACC-03: failed → proven, with Red's and Blue's evidence files | `proof_status` on the contract examples (test run) | 🟡 #107; re-run live for the report |
| Optimizer budget sweep | `docs/evidence/grc/2026-12-24_optimizer-sweep_safeguards.md`: 4 budgets and a 28-budget sweep; synthetic costs | 🟡 in review |

## 6. Screenshots (1 p): the handout's list

| Screenshot | Where in the product | Status |
|---|---|---|
| Standard upload | CISO page → Regulations tab | 🟡 #82, #92 |
| Risk-register updates | CISO page → Risk register + "What changed and why" | 🟡 #92, #100 |
| Optimizer | CISO page → Optimizer tab | 🟡 needs a screenshot (the data file now exists) |
| Cross-course JSON | Red finding / Blue incident envelopes (`contracts/examples/valid/`) | ✅ |
| AAR | CISO page → After-action review tab | 🟡 #87, #92 |
| Breach-notification draft + countdown | CISO page → Breach notice tab (GDPR and PDPL; PDPL from an unofficial translation) | 🟡 in review |
| **≥ 1 flagged framework conflict (419-V2)** | Needs a **reviewer to mark one candidate "a real conflict"** with a reason, after a real extraction of GDPR and the PDPL translation, and a screenshot | 🟡 candidates ready; **no human decision and no screenshot yet** |
| Traced run (bonus) | CISO page → Trace tab | 🟡 #92, #105 |

## 7. Deployment and user guide (0.5 p)

`docker compose --profile grc up -d`; settings `GRC_DATABASE_URL`, `GRC_API_KEY`, `RED_API_KEY`, `BLUE_API_KEY`,
`LLM_MODEL_GRC`; API list: the contract endpoints (`/api/v1/`) and the console-only ones (`/internal/v1/`).
`TODO(Ahmed)`: write after the PRs merge, so the list matches `main`.

## 8. Limitations, failures, lessons (0.5 p)

Write from facts already found, for example: whoever holds `GRC_API_KEY` can claim any console role (stated in
`grc/api/treatments.py`); live risk changes likelihood only; drift flags every control on the asset, not the one
that failed; the chatbot model in code differs from PLAN (asked in #90); events less than 2 s apart on different
hosts may be ordered wrongly (LAB_SETUP P7 allows 2 s skew, D-026); "proven" by Blue's virtual patch means the attack
is stopped at the WAF, not that the API's own check was fixed (A-12).

## 9. Division of work and AI disclosure (0.5 p)

Table from `pm/PROGRESS.md`. AI disclosure: every PR has an "AI assistance" section; summarise it.

## Open questions (for Ahmed and the team)

1. **BIA demo data (decided, please confirm):** the real register has no BIA violation, but the report and video
   (419-V4) must show both rules failing. Instead of changing `assets.yaml` (Red and Blue read it), a synthetic what-if
   copy (`data/horusmart/scenarios/bia_what_if.yaml`) changes three assets, each with a plain reason; the console shows
   it behind a "what-if" switch with a warning, and Red and Blue never see it. The report must say it is a what-if, not
   the register. If the team prefers wrong assets in the register, say so.
2. **Optimizer owner:** DELIVERABLES says Hamza writes the optimizer section, the task list says G-07 (Ganna). Who?
3. **Conflict (419-V2):** the PDPL text is an unofficial translation and its Executive Regulations were not read. Does the instructor accept a conflict decided on that translation, or must it be checked against the official text?
4. Do the 8–10 pages include references and appendices? (Already open in [REQUIREMENTS.md](../REQUIREMENTS.md).)
5. **D-026 (#108):** does the team approve the live risk rules as built (option B), and do we want option C
   ("remediated" lowers residual only once A-12 shows the control proven)? The report must describe whichever is chosen.
