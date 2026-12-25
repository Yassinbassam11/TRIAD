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
| STRIDE, 8 assets | 8 | not recorded here | 1,242 | 3,180 |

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

- Optimizer: `docs/evidence/ui/2026-12-25_g07-optimizer-tab-100000_local.png` and `..._g07-optimizer-tab-200000_local.png`
  [PR #216].

The other screenshots in the section 6 table still have to be taken.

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
- **A high "met" count was a warning.** The first mapping said 159 of 188 obligations were met. Most relied on the general
  security policy, and some were duties of public bodies. Two fixed rules bring it to 58 [PR #215].
- **A field name is not its meaning.** Blue's automatic block has a timer, and GRC read its end as repair time. A teammate
  noticed it in review [PR #209].

## Still open: needs the team, not more text

Names and IDs; the final language and embedding models; ISO/IEC 42001; a run on an unseen law; one reviewed conflict
(419-V2); a live-stack run of the risk update; the other screenshots; approval of D-026, D-027, D-028, D-029 and D-033;
Ganna's check of the optimizer costs; the members table.
