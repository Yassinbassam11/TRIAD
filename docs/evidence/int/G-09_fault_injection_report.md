# G-09 fault injection report

Task G-09 (SRS E08-01). Status: **In Progress**. This report records what the tests really did. Nothing here is copied from a plan.

## What was tested

Faults were injected into the standalone Purple run (G-12): real GRC code, fresh in-memory store, fake keys. Red and Blue are stand-ins.
For GRC stopped, Red's real sender talks to the real GRC code through a link the test can cut.
Each case is recorded as PASS, ACTUAL BEHAVIOUR differs from docs, or NOT TESTED YET.
A test that passes can still record behaviour that differs from the docs: the test then checks the real behaviour, not the doc text.

## How to reproduce

```bash
python -m pytest -m "unit or contract" -v -p no:cacheprovider \
  tests/integration/test_faults.py \
  tests/integration/test_faults_grc_down.py \
  tests/integration/test_purple_run.py

python scripts/purple_run.py --mode standalone --out <scratch folder>
```

| Item | Value |
|---|---|
| Commit tested | `71b59c5` (branch `docs/g09-fault-injection-report`, stacked on PR #133, which includes #132) |
| Date | 2026-12-17 |
| Python | 3.11.9 on Windows 11 (CI uses 3.12; not run here) |
| Test result | **13 passed, 0 failed** in 1.47 s |
| Split | 4 fault cases (part 1), 3 GRC-stopped cases (part 2a), 6 Purple runner tests |
| Standalone run | exit 0, 0 FAIL (details below) |

## Results per case

| Case | Injected fault | Expected safe behaviour | What actually happened | Test function(s) | Result |
|---|---|---|---|---|---|
| Duplicate (full run) | The finding and the incident are each sent a second time with the same event_id | Answered 202 `duplicate`; nothing stored twice; risk not changed twice | Both repeats answered 202 `duplicate`. Risk history equals the in-order run. 2 events stored. Run has 0 FAIL | `test_duplicate_finding_and_incident_are_answered_duplicate_and_change_nothing` | PASS |
| Malformed incident mid-run | An incident with a containment action that is not in the contract, sent just before the valid one | 422 `rejected`, dead-lettered, no state change, valid records still linked | Answered 422 `rejected`. One dead-letter entry for the incidents path that names the bad field. Risk history and stored events unchanged. The valid finding and incident share the run_id. Run has 0 FAIL | `test_bad_incident_mid_run_is_rejected_and_valid_records_stay_linked` | PASS |
| Late / out-of-order incident | The incident is sent before its finding | Accepted, no crash, same final risk. Docs (F3) say: pending correlation, then linked | Both events accepted (202). Final risk equals the in-order run (inherent 5, residual 4). Events keep their own times. But GRC has no pending state and does not link them. The incident changes no value when it arrives first, so the risk history never names it. The runner's "risk update" step reports FAIL for this order | `test_incident_before_its_finding_gives_the_same_final_risk_but_a_shorter_history`; baseline: `test_the_in_order_run_that_the_fault_cases_are_compared_with` | ACTUAL BEHAVIOUR differs from docs (F3) |
| GRC stopped, 3 tries then drop | Every request from Red to GRC is refused (connection refused) | No crash, bounded retries, failure logged. Docs (F4) say: outbox delivers later | Red tried 3 times with the same event_id and waited between tries (2 waits). It returned ok=False and logged `finding_send_failed`. GRC stored nothing and dead-lettered nothing. The finding is never sent again: there is no outbox (D-022) | `test_grc_stopped_red_tries_3_times_then_gives_up` | ACTUAL BEHAVIOUR differs from docs (F4) |
| GRC back before the last try | GRC refuses 2 requests, then answers | The finding arrives once | Third try answered 202 `accepted`. GRC stored exactly one event for the finding | `test_grc_back_before_the_last_try_gets_the_finding_once` | PASS |
| New run after GRC returns | A finding was dropped in an earlier run; GRC is back; a new run starts | Nothing arrives by itself; the new run is complete; the lost finding is absent | After the drop, GRC held no event and no risk change. The new run's finding and incident were stored under the new run_id. Risk update PASS, with both records named in the risk history. The lost finding does not appear | `test_next_run_after_grc_returns_is_complete_and_the_lost_finding_is_absent` | PASS |
| LLM timeout | The LLM does not answer in time | Fallback result, no crash | Not run. It waits for the fallback in #117 on main | none | NOT TESTED YET |
| Alert and containment linked by run_id | One run_id on the alert and on the containment action | Both records carry the same run_id | Not run. No alert record exists, and `soar_actions` has no run_id yet (O-06). The runner reports the alert step as MISSING. The finding, incident and risk history are linked by run_id and that is tested in the Purple runner tests, but that is not this case | none | NOT TESTED YET (MISSING: O-06) |
| Integrated mode | The same faults against the real Red and Blue services | Same safe behaviour | Not built. The runner stops with a message in this mode (checked by `test_integrated_mode_stops_with_a_message`); no fault was injected | none | NOT TESTED YET (NOT BUILT) |

## Differences from the docs

- **TESTING F3 (late events):** the doc says "pending correlation, then linked". The code has no pending state. A late incident is accepted, and the final risk is the same, but the history never names the incident.
- **TESTING F4 (GRC down):** the doc says Red and Blue use cached profiles and an outbox delivers later. There is no outbox (D-022), so a finding dropped after 3 tries is gone. Red has no code that fetches or caches asset profiles; only Blue does (its stale-cache behaviour is covered by earlier tests, not repeated here).
- **SRS E08-01:** its wording about retries after the outage and no lost records did not match this. It was corrected in PR #134. This report did not re-check the corrected text.

`docs/TESTING.md` was not changed by this report. Closing these differences needs a decision from the owners (propose a new decision; do not change D-022 silently).

## Purple runner standalone

One run of the standalone mode (run id `EXR-20261217-E14042`, output to a scratch folder, not copied into the repo):

| Status | Count | Steps |
|---|---|---|
| PASS | 2 | asset profile; risk update |
| STAND-IN | 3 | finding; incident contained; containment |
| MISSING | 1 | alert |
| FAIL | 0 | none |

The run printed: "0 FAIL. G-12 acceptance stays OPEN: 3 STAND-IN, 1 MISSING."
Acceptance stays open while any STAND-IN or MISSING remains. The same holds for G-09: it stays In Progress until the LLM timeout case, the run_id link and integrated mode have real tests.
