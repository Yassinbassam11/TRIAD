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

## Second run, with the real policy gate (22 Dec, evening)

This branch merged with #121 at `b77f40a` (O-05 part 2), again a separate Compose project with an empty database.

**Real:** `blue-gate` at `http://blue-gate:8000` (address from `docker-compose.yml`), `blue-soar` (checks 2 to 4),
`blue-console-api`, the console in the browser, Postgres, the audit log.
**Not real:** the proposals were posted by a script with `BLUE_API_KEY`, because O-03 does not exist yet. For checks 6 to 8
the real `blue.soar` API and runner had a pretend device. GRC was not running. No lab device was contacted.

| # | Check | Result |
|---|---|---|
| 1 | Queue with no key, with `BLUE_API_KEY`; answer with the wrong role, with another user's name | 401, 401; 403, 403 |
| 2 | Approve while `SOAR_ALLOW_EXECUTE=false` | yellow: "approved, but nothing was changed", `dry_run` |
| 3 | Reject | green: "rejected. Nothing was sent to a device." |
| 4 | Approve while `blue-soar` is stopped | red: "not applied", 503; the proposal is still in the queue |
| 5 | Approve a proposal a second analyst had just rejected | red: "not applied", 403 |
| 6 | Approve the proposal of check 4 again | green: "approved and confirmed on the device", `contained` |
| 7 | Device does not show the block | red: "The target is NOT contained", `failed_containment`, rolled back |
| 8 | Address that is a GRC protected asset | red: "blue-soar refused it", `denied` |
| 9 | Containment log tab | the 4 actions with these statuses |
| 10 | `common.audit_log` | the console's and the gate's entry for every answer, `gate.not_sent` for check 4; `audit_verify()`: 0 broken links |

Before this run the page showed every approval in green, also a dry run or a refused block. Fixed, and covered by
`test_approved_is_green_only_when_the_device_confirmed_it`. The `unknown` result was only tested in code, not live.

## Third run, with real alerts from the detection rules (22 Dec, evening)

This branch merged with #179 and #180 at `700ba12` (O-03, O-04), separate Compose project, empty database.

**Real:** `blue-api` (`/ingest/raw`), the normalizer, `blue-detector` with its 10 rules, `blue-console-api`, the console in
the browser, Postgres. **Not real:** 52 raw log lines written by a script for the three attack scenarios, with a run marker
`EXR-20261222-O08R`. No lab run. GRC was not running, so the alerts have no asset or tier and severity is not weighted.

| # | Check | Result |
|---|---|---|
| 1 | Alerts raised | 7: spraying, Kerberoasting, their chain, sudo root shell, ARP spoofing, DNS tunnelling, their chain |
| 2 | Alerts tab | all 7 with severity, ATT&CK technique and run ID; no change to the page was needed |
| 3 | Explain the spraying and Kerberoasting chain | summary, rule, both steps, and its 6 log events in the browser |
| 4 | Evidence of all 7 alerts through the API | every cited event found (46 of 46) |

Still open for acceptance: a real device and real attack logs in the lab.
