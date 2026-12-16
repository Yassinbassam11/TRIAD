# Y-13: export the Y-11 chain to a real GRC — evidence (2026-12-11)

## Why this exists

Reviewing how Red would send a live finding to the real GRC API (merged in PRs #64/#65) found
that nothing in `services/red/red/` builds a `sender.Reporter` from the environment: `Reporter`
takes `grc_url`/`blue_url`/`triad_key` as constructor arguments, and only `test_sender.py`
constructs one. There is no CLI, no `__main__`, no Dockerfile for a `red-api` service. Running
the Y-11 chain and exporting its finding was possible only by hand, inside a Python REPL.

New: `services/red/scripts/export_chain_to_grc.py`, a small entry point — not a new engine, not
a change to the chain or the reporter's contract-facing behaviour.

## What it does

1. Loads `RED_API_KEY` and `GRC_BASE_URL` from the environment, falling back to the repo's
   `.env` for whichever is not already set in the shell. Stops with a message on stderr, before
   the chain or any network call runs, if `RED_API_KEY` is empty.
2. Runs `chain_leaked_token_bola_admin.run_chain()` through `HttpTool`, against
   `red.lab.CRAPI` — the same call Y-11's own evidence file shows under "Using the planner and
   reporter directly" (`docs/evidence/red/2026-12-10_y11-attack-chain.md`).
3. Builds the finding with `finding_json.build_chain_finding()`, unchanged (Y-10/Y-11 code).
4. Uses `RunController.finding_id_for(chain.CHAIN_ID)` for a `finding_id` that is stable for a
   given `--run-id`, so re-running the script with the same run id is a duplicate in GRC (the
   real API's own rule, confirmed against Postgres during the PR #65 review), not a second
   finding.
5. Sends it with `sender.Reporter`. Prints `run_id`, `finding_id`, the step count and GRC's
   `accepted`/`duplicate` reply. Never prints `RED_API_KEY` or any other secret.

## Reporter: Blue is not running yet

`Reporter.send_finding()` always sent to both GRC and Blue, and `blue_url` had no default, so a
caller without Blue running had to either stand up a fake Blue or give it a URL that would just
fail. Two small, additive changes in `services/red/red/report/sender.py`:
- `blue_url: str | None = None` (`triad_key` gets a `= ""` default too, only so the dataclass
  field order stays valid — an existing caller still gives both positionally or by keyword).
- `send_finding(self, finding, *, send_to_blue: bool = True)`. The default (`True`) keeps every
  existing caller's behaviour exactly as it was: `test_sender.py`'s 9 tests pass unchanged, with
  no edit to any of them. `send_to_blue=False` sends to GRC only; `send_to_blue=True` with no
  `blue_url` raises `ValueError` instead of trying to POST to `None`.
- `SendResult` gained a `body: dict | None = None` field (the parsed JSON reply). Existing
  3-positional-argument construction in tests (`SendResult("grc", 422, False)`) is unaffected,
  since `error` and `body` both default. This is what lets the script, and any future caller,
  tell `accepted` apart from `duplicate` — the HTTP status code alone is 202 for both.

## Tests

- `services/red/tests/test_sender.py`: 3 new tests (`send_to_blue=False` skips Blue and needs no
  `blue_url`; `send_to_blue=True` with no `blue_url` is a caller error; `body` tells `accepted`
  apart from `duplicate`). All 6 existing tests pass with no edits.
- `services/red/tests/test_export_chain_to_grc.py`: 6 new tests for the script's `run()`, which
  takes `http`/`reporter` as optional parameters so a test can inject a fake chain result and a
  fake reporter — no network, no lab, no real key. Covers: the finding_id/step-count/outcome
  output on success; a re-run reporting `duplicate`; `--send-to-blue` being passed through;
  nothing being sent when the chain does not verify end to end; the script stopping before any
  call to `chain.run_chain` when `RED_API_KEY` is empty (patching `load_dotenv` in that one test,
  since this machine's own `.env` now has a real key from an earlier, unrelated session task);
  and that the printed output never contains the key even when one is set.

```
python -m pytest services/red/tests/test_sender.py services/red/tests/test_export_chain_to_grc.py -q
  -> 15 passed

python -m pytest -m "unit or contract" -q --ignore=services/console
  -> 723 passed, 2 skipped, 24 deselected

python -m ruff check .
  -> All checks passed!
```

## Live run (2026-12-11, ~17:00 UTC)

`postgres` and `grc-api` were up and healthy (`/healthz` -> `{"status":"ok","assets":8,
"store":"PostgresStore"}`), and the crAPI containers (`proxy`, `crapi-web`, `crapi-gateway`,
`crapi-identity`, `crapi-community`, `mongodb`) were all up and healthy.

**The 3-step chain did not verify end to end against this crAPI instance** — see the separate
gap note, `docs/evidence/red/2026-12-11_y11-vehicle-bola-add-vehicle-403.md`: step 2
(`vehicle_bola`) gets 403 on `add_vehicle` with the crAPI spec's own example VIN/pincode. Steps
1 and 3 verify live on their own. So the live round trip below proves the pipeline this PR adds
(authenticating with `RED_API_KEY`, building a finding, sending it through `sender.Reporter`,
GRC's duplicate rule) with **one verified, non-chain finding** (`check_weak_jwt`, Y-07, unchanged)
built with `finding_json.build_finding()`, using the same already-merged building blocks the
committed `export_chain_to_grc.py` also uses — not the chain path itself, since that cannot
produce a finding right now.

Running from this Windows host (not inside a container) needs `GRC_BASE_URL=http://127.0.0.1:8003`:
the repo's `.env` has `GRC_BASE_URL=http://grc-api:8000`, the hostname containers use to reach
each other, which does not resolve from the host — `red.scope.ScopeGuard` correctly blocked it
(`blocked http://grc-api:8000/...: name did not resolve`) rather than silently failing some other
way. That value is right for a containerized `red-api`; it is not a bug in the script or the key.

First send:
```
run_id=EXR-20261211-Y13B
finding_id=FND-EXR-20261211-Y13B-001
title=Weak JWT: an 'alg: none' token with no signature is accepted
grc_status=202 grc_outcome=accepted
```

`grc.events`, queried with `docker exec triad-postgres-1 psql -U triad -d triad -c "..."` (no
password printed; `psql` inside the container needs none for the `triad` role):

| event_id | event_type | object_id | source_system | exercise_run_id | finding_id | chain_step_count |
|---|---|---|---|---|---|---|
| 5293d2cb-... | finding.verified | finding:FND-EXR-20261211-Y13B-001 | red | EXR-20261211-Y13B | FND-EXR-20261211-Y13B-001 | 0 |

`chain_steps` for that row is empty (correct: a single-step finding, not the chain). Row counts
after the first send: `grc.events` = 1, `grc.dead_letter` = 0.

Second send, same `--run-id` (so the same `finding_id`, via `RunController.finding_id_for`):
```
run_id=EXR-20261211-Y13B
finding_id=FND-EXR-20261211-Y13B-001
title=Weak JWT: an 'alg: none' token with no signature is accepted
grc_status=202 grc_outcome=duplicate
```
`grc.events` after the second send: still 1 row total, still 1 row for this `finding_id`.
`grc.dead_letter`: still 0. GRC's `ON CONFLICT DO NOTHING` on the unique `object_id` did exactly
what it is meant to: the second send inserted nothing.

`postgres`, `grc-api` and the lab's target containers were left running (not stopped) after this
run.

## Not done here

- **The committed `export_chain_to_grc.py` has not itself produced a live export**, because the
  3-step chain it runs does not verify end to end on this crAPI instance (see "Live run" above
  and the vehicle_bola gap note). What was run live, successfully, both ways (new + duplicate),
  is the same pipeline (`finding_json`, `sender.Reporter`, `RunController`) with one verified,
  non-chain finding, via a one-off script that is not part of this PR. Once the vehicle_bola gap
  is fixed and reviewed separately, re-running the committed script itself against the live lab
  is the natural next step.
- This is a script, not a new standing `red-api` service or console integration. `RunController`
  still has no Dockerfile or FastAPI route of its own (see Y-10's evidence file); that larger
  decision is unchanged by this task.
- Blue is still not wired in: `--send-to-blue` exists and is tested against a fake, but sending
  to a real Blue has not been tried.

Update 2026-12-16: `sender.Reporter` now also retries a 503 (same `event_id`, `Retry-After` capped at 30 s, 3 tries in total); tested with a mock transport, not live.
