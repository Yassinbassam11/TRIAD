# Y-11 gap: vehicle_bola's seeded VIN/pincode is rejected by this crAPI instance (2026-12-11)

## What was found

While verifying Y-13's export script live against the lab (docs/evidence/red/2026-12-11_y13-export-chain-to-grc.md),
the 3-step chain (`chain_leaked_token_bola_admin.run_chain()`) did not verify end to end. Running
each step on its own against the live crAPI containers (`docker ps`: `crapi-web`, `crapi-gateway`,
`crapi-identity`, `crapi-community`, `mongodb`, `proxy`, all healthy):

```
step1 check_weak_jwt                       -> VERIFIED
step2 vehicle_bola                         -> None (INCONCLUSIVE)
step3 check_exposed_management_endpoint    -> VERIFIED
```

Step 1 and step 3 verify live, unchanged. Step 2 (`vehicle_bola.run()`) returns `INCONCLUSIVE`,
with the reason already built into its own code:

```
POST /identity/api/v2/vehicle/add_vehicle  -> HTTP 403
observed="attacker's add_vehicle failed (seeded VIN/pincode may not match this instance)"
```

## Why: this was already flagged, honestly, as unconfirmed

`services/red/red/domains/web/vehicle_bola.py`'s own docstring (lines 6-9) and the Y-11 evidence
file (`docs/evidence/red/2026-12-10_y11-attack-chain.md`, step 2 and its closing line) both say
`EXAMPLE_VIN`/`EXAMPLE_PINCODE` are the crAPI OpenAPI spec's own documented example values
(`"vin": "0IOJO38SMVL663989"`, `"pincode": "9896"`), "not independently confirmed against a live
crAPI instance this session." This is that confirmation, and the answer is: against this lab's
crAPI image, those values are rejected with 403.

`run_chain()` behaved exactly as designed: it gated on step 2's own oracle and stopped before
step 3 would have run as part of the chain (step 3 was only run separately above, on its own, to
show it still verifies in isolation).

## What this is not

- **Not a bug in the chain's gating logic, in Y-10's reporter, or in the new Y-13 export script.**
  All three behaved correctly: no finding was built or sent for an unverified chain.
- **Not fixed in this session.** `vehicle_bola.py` was not changed. Finding a VIN/pincode (or
  another way to seed a vehicle) that this crAPI instance actually accepts is a real, separate
  piece of work on already-merged Y-11 code, and needs its own small, reviewed PR — not a
  same-session fix bundled into Y-13's export script.

## Suggested next step (not started)

Inspect what `add_vehicle` actually requires on this instance — read the crAPI service's own
source/DB for a valid VIN format, or seed a vehicle directly and read its VIN back, then update
`EXAMPLE_VIN`/`EXAMPLE_PINCODE` (or the request shape) in `vehicle_bola.py`, with a new live test
added to the module's own test file. Flagged for Yassin to prioritise and review.
