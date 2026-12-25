# CNC 419 report: text for the open TODOs

Ready-to-paste text for TODOs in `REPORT_419_DRAFT.md`. It is a separate file so it does not conflict with the open
pull requests. **After they are merged, paste each block into the draft and delete this file.**
Numbers are from 24-25 December 2026. A `[PR #n]` mark means the source is not on `main` yet.

## Section 2: architecture diagram

Copy the GRC diagram from `docs/ARCHITECTURE.md` section 8 as updated in [PR #222]. Do not use the older one: it shows a
retrieval step before mapping, which the product does not have.

## Section 3: model versions and token use

All real runs used `qwen3.5:4b` through Ollama on one team laptop. No data left the machine.

| Run | Calls | Cut off at the length limit | Prompt tokens | Output tokens |
|---|---|---|---|---|
| GDPR obligation extraction | 179 | 39 | 117,319 | 35,150 |
| GDPR control mapping | 201 | 13 | 297,679 | 74,769 |
| PDPL obligation extraction | 61 | 6 | 20,479 | 7,452 |
| STRIDE, 8 assets | 8 | 0 | 1,242 | 3,180 |

A cut-off answer is retried; a text part is skipped when its tries fail. Sources:
`docs/evidence/grc/2026-12-25_real-model-runs_gdpr-pdpl.md` [PR #223] and
`docs/evidence/grc/2026-12-25_stride_real-model-run.md` [PR #224].

## Section 4: how many GDPR links were reviewed (419-C3)

No person has reviewed a link of the GDPR run yet. The run has 546 links that passed the automatic checks. Every verdict
from it is therefore a proposal. **Update this number after any review.**

## Section 5: risk methods on the same 8 scenarios

| Method | Highest risk | Different scores for 8 risks |
|---|---|---|
| ISO 27005 / NIST SP 800-30 | RSK-SHOP-WEB-001 | 6 |
| OCTAVE Allegro | RSK-DC01-001 | 7 |
| EBIOS RM | RSK-SHOP-WEB-001 | 6 |
| CRAMM (adapted) | RSK-SHOP-WEB-001 | 6 |
| MEHARI (adapted) | SHOP-WEB, MOBILE-API and DC01 (equal) | 3 |

The scales differ, so compare levels and ranks, not scores. The largest difference in rank is 3 places
(RSK-LNX-APP01-001). CRAMM and MEHARI are our adaptations, not the published methods. Inputs are synthetic estimates.
Source: `docs/evidence/grc/2026-12-25_risk-methods_comparison.md` [PR #221].

## Section 5: automated tests

On a copy of `main` with PRs #209, #212, #214-#224 merged: 2,100 unit and contract tests passed and 12 were skipped
(GRC, console, Blue, libs, ML and `tests/`; Red's tests were not run). The 17 GRC database tests passed on a temporary
Postgres 16. Run locally on 25 December 2026; GitHub Actions is blocked (D-035). One merge conflict was resolved by
keeping both sets of tests.

## Section 6: screenshots that exist

All in `docs/evidence/ui/`, names starting `2026-12-25_`. Taken on a local GRC and console (no Docker, in-memory
store) running a scratch merge of the open PRs. Put these two sentences under the table:

> The screenshots show synthetic data on a local setup. The finding and incident are the contract example events with new
> dates (`scripts/demo_events.py`), **not a lab run**, and the regulation is a short fictional one written for the demo.

| Handout item | File (after `2026-12-25_`) |
|---|---|
| Standard upload | `a03-upload-obligations_local.png` |
| Mapping and human review | `a04-link-review_local.png` |
| Risk-register updates | `a06-risk-register-updates_local.png` |
| Optimizer | `g07-optimizer-tab-100000_local.png`, `g07-optimizer-tab-200000_local.png` [PR #216] |
| After-action review | `a08-after-action-review_local.png` |
| Breach clocks and notification draft | `a08-breach-clocks_local.png`, `a08-breach-draft_local.png` |
| BIA with both rules failing | `a07-bia-what-if_local.png` |
| Traced run (bonus) | `bonus-trace_local.png` |

**The flagged framework conflict (419-V2):** `a04-conflict-list_local.png` and `a04-conflict-decision_local.png`. Storing
data abroad, GDPR Art. 45 against PDPL Art. 14, marked a real conflict. Reason, meaning and limits:
`docs/evidence/grc/2026-12-25_conflict-decision_store-abroad.md`. Say in the report that the GDPR sentence that matters
(Art. 45(1), a permission) is not among the quotes on screen, because extraction keeps duties only.

The link review picture also shows a model mistake worth saying out loud: it calls "give each user a unique account"
**equivalent** to the account life-cycle control, which does not say that accounts are unique. The five "met" verdicts
in that run are unreviewed proposals.

## Section 7: routes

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

## Section 8: two sentences to replace

- Replace "Only GDPR was run with a real model ..." with: **Only GDPR was mapped with a real model** (PDPL was only
  extracted). 14 GDPR and 3 PDPL text parts were skipped. No unseen law was run.
- Replace "Some data lives in memory ..." with: **Some data lives in memory:** conflict decisions and STRIDE proposals
  are lost when GRC restarts.

## Section 8: lessons (the team picks at least two)

- **One bad answer must not lose a long run.** The first real GDPR extraction stopped after about 28 minutes because one
  answer was cut at the length limit twice. Now the part is skipped and listed for a person.
- **A high "met" count was a warning.** The first mapping said 159 of 188 obligations were met. 143 of the 159 linked to the general
  security policy, and some were duties of public bodies. Two fixed rules bring it to 58 [PR #215].
- **A field name is not its meaning.** Blue's automatic block has a timer, and GRC read its end as repair time. A teammate
  noticed it in review [PR #209].

## Run on an unseen law (A-03, A-04)

The Saudi Personal Data Protection Law: 43 clauses, 71 duties kept, 5 refused; 193 proposed links, 57 refused; 55 "met",
16 "partly met", 0 "not met", none reviewed by a person. Details and limits:
`docs/evidence/grc/2026-12-25_unseen-law_saudi-pdpl.md`. Say in the report that "met" is probably too generous and that
one article heading was missed.

## Still open: needs the team, not more text

Names and IDs; the final language and embedding models; ISO/IEC 42001; a live-stack run of the risk update; approval of D-026, D-027, D-028, D-029 and D-033;
Ganna's check of the optimizer costs; the members table.
