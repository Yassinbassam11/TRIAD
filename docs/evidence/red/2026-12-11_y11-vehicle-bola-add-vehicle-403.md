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

## RESOLVED (2026-12-17): the seed is emailed per account, now read from MailHog

### Root cause, confirmed against the live crAPI (not assumed)

The guess that the VIN/pincode are per instance was right, and the mechanism is the one in
Yassin's hypothesis: crAPI generates a VIN and pincode **per account** and mails them to that
account (via MailHog). The hard-coded spec example is simply not this account's vehicle, so
`add_vehicle` answers 403.

Confirmed live through Red's scoped `HttpTool` against `http://127.0.0.1:8081` (crAPI behind the
Y-04 proxy; the proxy also exposes MailHog at `http://127.0.0.1:8081/mailhog/`, per the
`docker-compose.yml` comment on `MAILHOG_WEB_SERVICE`). After a signup, the account's mailbox has
one "Welcome to crAPI" mail whose body reads, once HTML tags are stripped:

```
Your vehicle information is VIN: <17 chars> and Pincode: <4 digits>
```

Example captured live (one throwaway account): `VIN: PE3PX78EA2P04487E` / `Pincode: 7405`. Posting
**those** values to `POST /identity/api/v2/vehicle/add_vehicle` returns 200; the spec example
(`0IOJO38SMVL663989` / `9896`) still returns 403. So the cause is the seed values, not the request
shape, and it is fixable in Red's code (no lab reset needed).

### Fix (in `services/red/red/domains/web/vehicle_bola.py`)

- `EXAMPLE_VIN`/`EXAMPLE_PINCODE` removed. New `_seed_from_email(http, mailhog_base, email)` reads
  the account's own VIN/pincode back from its signup mail: `GET <mailhog>/api/v2/search?kind=to&
  query=<mailbox>`, then strip HTML tags and match `VIN: <17> ... Pincode: <digits>`. The strip
  step is deliberate -- a naive "first digits after Pincode:" parser would read the `#0000ff`
  font colour, not the pin -- and quoted-printable soft line breaks are undone first, since a VIN
  can be split across one.
- `_add_vehicle` now takes the `vin`/`pincode` it is given. `run()` gained `mailhog_base` (default
  `<base_url>/mailhog`); every request, MailHog included, still goes through the scoped `HttpTool`,
  so the scope guard applies unchanged. The oracle is untouched: two accounts, each with its own
  vehicle, verdict from the `carId` owner marker.

### What the live run proved (2026-12-17)

The full 3-step chain `chain_leaked_token_bola_admin.run_chain()` now verifies end to end against
the live crAPI:

```
step1 mobile_api      forge an alg=none bearer token                 verdict=verified
step2 business_logic  read another account's vehicle location (BOLA) verdict=verified
step3 business_logic  read the workshop management user list (admin) verdict=verified
overall: verified -- Chain: forged token -> cross-account BOLA -> admin-only action
```

Step 2's live request trace showed the new MailHog lookup landing between login and `add_vehicle`
(`GET /mailhog/api/v2/search?...` -> 200, then `POST .../add_vehicle` -> 200), for both the
attacker and the victim account.

### Tests

`services/red/tests/test_vehicle_bola.py`: `FakeCrapi` now mails each account its own VIN/pincode
and accepts only that pair at `add_vehicle`, so a test passes only if the code reads the emailed
values. New cases: a parseable-but-rejected mail -> inconclusive; no mail -> inconclusive; the
parser ignores the colour decoy and rejoins a split VIN; an out-of-scope MailHog base is refused
by the scope guard. Fail-before-fix was checked by temporarily restoring the hard-coded example:
`test_cross_account_location_read_is_verified` then failed (finding was None), and passes with the
fix.
