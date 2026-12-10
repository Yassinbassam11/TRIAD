# Y-11: Multi-step attack chain across 2+ domains — evidence (2026-12-10)

Built directly on the now-merged Y-09 planner and Y-10 reporter, per the task's own steps
("leaked token (API) -> BOLA -> admin action") and SRS M03-03 ("2+ interacting weaknesses end
to end against an unseen target").

New: `services/red/red/domains/web/vehicle_bola.py` (crAPI vehicle-location BOLA, the one
missing building block) and `services/red/red/domains/web/chain_leaked_token_bola_admin.py`
(the chain orchestrator), wired into `red.planner.actions.default_actions()` so the Y-09
planner runs it as one of its allowed actions, and exported through `red.report` (Y-10)
exactly as any other finding would be.

## Acceptance criteria

| Criterion | Met how |
|---|---|
| Chain verified end to end | `chain.run_chain()` gates each step on the *previous* step's own oracle verdict (`test_chain_leaked_token_bola_admin.py::test_step_one_failing_stops_the_chain_before_step_two_runs` and `::test_step_two_failing_stops_before_step_three_runs` prove the later steps never even run); only all-3-verified produces an overall `VerifiedFinding` (`test_all_three_steps_verify_and_the_chain_finding_is_produced`). |
| Shown in SARIF | `test_chain_sarif_export.py::test_a_fully_verified_chain_produces_a_sarif_log_with_a_code_flow` runs the chain's result straight through Y-10's `finding_json.build_chain_finding()` and `sarif.build_sarif()` (no reshaping), then `validate_sarif_shape()` on the output is `[]`; the result's `codeFlows` has one location per chain step, in order. `::test_a_chain_finding_validates_against_the_real_contract_schema` validates the same JSON document against the actual `contracts/schemas/finding.schema.json` with `jsonschema`. |
| Agent works on the modified target, no code change | `test_chain_via_planner.py::test_same_planner_code_runs_the_chain_against_a_changed_target_url` runs the *same* `Planner` code twice, once per asset-profile dict with a different `ip_or_url` (`http://127.0.0.1:8081` then `http://127.0.0.1:9999/v2`), and asserts the chain action received each one in turn — the planner already resolves `base_url` from the asset profile (`targeting.RankedTarget.ip_or_url`), so pointing it at a new port/route is a data change, not a code change. |

## The three steps

1. **mobile_api** — `token_checks.check_weak_jwt` (Y-07, unchanged): forge a bearer token with
   header `alg: none` and no signature, which crAPI accepts as proof of identity.
2. **business_logic** — `vehicle_bola.run` (new, Y-11): two lab accounts each add a vehicle
   (`POST /identity/api/v2/vehicle/add_vehicle`, real path from `crapi-openapi.json`; the
   `vin`/`pincode` are the spec's own documented example values, not independently confirmed
   against a live instance this session); the attacker reads the victim's vehicle location by
   `vehicleId` (`GET /identity/api/v2/vehicle/{vehicleId}/location`), and `BolaOracle` (shared
   with Y-07's `bola.py`) decides from the `carId` owner marker, not the status code.
3. **business_logic** — `token_checks.check_exposed_management_endpoint` (Y-07, unchanged): an
   ordinary account reads `GET /workshop/api/management/users/all`, which needs no admin role.

## Honest design note: the chain gates, it does not literally hand off a secret

`check_weak_jwt` does not expose the forged token it builds internally, so the three steps do
not pass one literal credential object from one HTTP call into the next. What makes this a
*chain* rather than three independent findings is the gating (SRS M03-03's own wording: "the
next step starts only when the previous oracle verified") and the shared narrative: step 1
proves authentication does not require a real, legitimately-issued credential at all; steps 2
and 3 then show what an attacker with only that much footing can still reach. This is stated
here rather than implied. A stricter reading of "chain" could expect a literal handoff, which
would need `check_weak_jwt`'s own signature to change to return its forged token — a decision
on existing, already-merged Y-07 code that this task should not make unilaterally.
**Flagged for Yassin:** confirm the gating-based reading is enough, or ask for the literal
handoff as a follow-up.

## Using the planner and reporter directly

- `planner/actions.py`'s scope note (Y-09) said wiring in more engines was "follow-up work,"
  conditional on them sharing the uniform `run(http, *, base_url)` signature. The chain's
  `run()` was written to that exact signature, so it is a real third entry in
  `default_actions()`, not a special case: `run_leaked_token_bola_admin_chain`.
- The planner's existing target-ordering, step-budget, rate-limiter, dedup and session-summary
  logic (Y-09) all apply to this action unmodified; nothing in `planner.py` was changed.
- `report/finding_json.py` and `report/sarif.py` (Y-10) are called with the chain's own
  `VerifiedFinding` and `ChainStep` list, unmodified, to build the exported document.

## Tests and lint (2026-12-10)

```
python -m pytest services/red/tests/test_vehicle_bola.py \
  services/red/tests/test_chain_leaked_token_bola_admin.py \
  services/red/tests/test_chain_sarif_export.py \
  services/red/tests/test_chain_via_planner.py \
  services/red/tests/test_planner_actions.py -q
  -> 14 passed

python -m pytest -m "unit or contract" -q --ignore=services/console
  -> 644 passed, 2 skipped, 23 deselected

python -m ruff check .
  -> All checks passed!

python scripts/validate_contracts.py
  -> 6 schemas checked. Problems: 0   (no contract file touched)
```

No live crAPI instance was hit in this environment; `test_vehicle_bola.py` uses a `FakeCrapi`
`httpx.MockTransport`, the same pattern `test_bola.py`/`test_token_checks.py` already use. The
`add_vehicle` VIN/pincode assumption (see step 2 above) is the one piece of this chain not
confirmed live.
