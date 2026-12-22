# O-08 SOC Analyst page: live check on the services host (2026-12-22)

Branch `feature/ui-o08-blue-console`, separate Compose project with its own empty database and generated keys.

**Real:** the console, `blue-console-api`, Postgres, the audit log, the `blue.soar` runner and its log table.
**Not real:** the policy gate (O-05 part 2 is not built) was a stand-in that follows `gate/README.md` of #121; the alerts
and events were test rows; the device was a pretend adapter. No lab device was contacted.

| # | Check | Result |
|---|---|---|
| 1 | `blue-console-api` without a key, and with `BLUE_API_KEY` | 401, 401 |
| 2 | `CREATE TABLE` through its database connection | refused by Postgres: read-only transaction |
| 3 | Containment log before its table exists | empty list with a note |
| 4 | Queue with 3 proposals: rule, model with features and stale asset data, bare model score | all shown; the bare score has Approve disabled |
| 5 | Show the evidence of a rule alert | its 2 events in a table (the raw log column was off-screen; it was moved forward afterwards, not rechecked live) |
| 6 | Approve without a reason | "Write your reason first", nothing sent |
| 7 | Approve with a reason | action `ACT-321d95300e71`, status `contained` in the containment log |
| 8 | Approve a proposal another analyst had just answered | "not applied, 403 decision is not pending" |
| 9 | Reject | "rejected", no containment action |
| 10 | `common.audit_log` | approve, approve + approve_failed, reject, each with the reason; `audit_verify()`: 0 broken links |

Check 8 first found a bug: the page reloaded the queue before handling the click, so the click was lost without a message.
Fixed (the buttons use callbacks) and covered by `test_a_click_on_a_proposal_someone_else_answered_is_not_lost`.

Still open for acceptance: the same steps against the real gate, with real alerts from O-03.
