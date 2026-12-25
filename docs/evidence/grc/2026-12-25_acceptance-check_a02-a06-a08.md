# Acceptance check on `main`: A-02, A-06, A-08

Date: 2026-12-25, `main` at d9e42a0. GRC run locally with uvicorn on a temporary Postgres 16 with the project's roles
(not Docker Compose, not the lab). The finding and incident are the contract example events with new dates
(`scripts/demo_events.py`), so **Red and Blue were not running**.

## Tests

- GRC API, AAR, treatment, live risk, drift and trace contract tests: 239 passed, 5 skipped.
- Breach and AAR tests: 88 passed. CISO page tests for risks, history, sign-off, AAR and drift: 16 passed.
- Database tests: 12 passed, 1 failed: `test_regulation_store.py::test_postgres_store_life_cycle_and_restart` (A-03,
  compares the wrong regulation code). It is not part of A-02, A-06 or A-08, and it passed in the 25 December test merge
  of the open pull requests.

## Run

```
health (200, {'status': 'ok', 'assets': 8, 'store': 'PostgresStore'})
profile avg ms 20.2
unverified finding 422
bad payload 422
blue key on findings 403
finding 202
incident 202
history RSK-MOBILE-API-001 residual 5 -> 4 | Blue incident INC-EXR-20261225-001-01 reports contained
history RSK-MOBILE-API-001 residual 4 -> 5 | verified Red finding FND-EXR-20261225-001-001 on AST-MOBILE-API: the attack worked
history RSK-MOBILE-API-001 inherent 4 -> 5 | verified Red finding FND-EXR-20261225-001-001 on AST-MOBILE-API: the attack worked
drift 200 {'flags': [{'control_id': 'CTL-ACC-02', 'control_name': 'MFA for customer and staff access to card and personal data', 'asset_id': 'AST-MOBILE-API', 'status': '
propose accept 201 PENDING_CISO_APPROVAL treatment_proposed
sign by analyst 403
sign own proposal 403
sign by CISO 200 treatment_approved
aar 200 checks [('MTTD', 'met'), ('MTTC', 'met'), ('MTTR', 'not_yet'), ('MTTR', 'not_yet')] suggestions 0
```

The last two entries written to `common.audit_log` were the proposal by `r.owner` and the approval by `c.owner`.

## Verdict against the task cards

| Task | Acceptance | Result | Status set |
|---|---|---|---|
| A-02 | Red and Blue can call the API; bad payload = 422. Tests: SARIF accepted, unverified finding 422, profile < 500 ms | Met. Red's own export to GRC is in `docs/evidence/red/2026-12-11_y13-export-chain-to-grc.md`; Blue's side is shown with its key and the example incident only | Completed |
| A-06 | Dashboard shows a risk change after a Red finding and after Blue containment | Shown with example events. Not yet with Blue's service (O-06 not merged), and the rules (D-026) are still Proposed | In Review |
| A-08 | Accept without sign-off is refused; an AAR is generated after an incident | Met. PR #209 is still open and fixes a wrong repair time when Blue blocks automatically | In Review |

The other unfinished tasks were not marked: A-03 (no real run on an unseen regulation), A-04 (no flagged conflict),
A-05 (STRIDE is not reachable on `main` and no list is reviewed), A-09 and A-11 (report not finished), A-10 (the 5-7
minute rehearsal was not timed), A-12 (Red has not run a test for the control).
