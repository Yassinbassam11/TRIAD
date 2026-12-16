# H-07 blue-soar service: live check on the services host (2026-12-17)

Branch `feature/411-soar-service`, compose profiles `blue` and `grc`. Test-only keys came from a throwaway override
file (`SOAR_API_KEY`, `RED_/BLUE_/GRC_API_KEY`), not from `.env`. The OPNsense and Linux adapters had placeholder
settings, so they only planned; `SOAR_ALLOW_EXECUTE=false`. No lab device was contacted.

All calls were made from the `blue-api` container on the platform network, as the gate (O-05) will make them:

| # | Call | Result |
|---|---|---|
| 1 | `GET /healthz` | 200, adapters `linux`, `opnsense`, `execute_enabled: false` |
| 2 | `POST /soar/v1/actions` without `X-SOAR-Key` | 401 |
| 3 | `block_ip` 10.10.30.50, opnsense, plan | 200 `dry_run`, `protected_list: fresh` (GRC asset profiles loaded) |
| 4 | same with `execute: true` | 200 `dry_run`: "execution is switched off on this service (SOAR_ALLOW_EXECUTE)" |
| 5 | `block_ip` 10.10.20.10 (DC01), `execute: true` | 200 `denied`: "10.10.20.10 is on the never-block list" |
| 6 | `isolate_host` 10.10.20.30, linux, plan | 200 `dry_run`: "would isolate_host 10.10.20.30 with linux; nothing sent" |
| 7 | `GET /soar/v1/actions/{id}` of call 3 | 200, `contained: false`, steps `plan:dry_run` |
| 8 | rollback of call 3 | 409 (never contained) |
| 9 | unknown adapter `paloalto` | 422 |
| 10 | `curl 127.0.0.1:8091/healthz` from this laptop | no answer: no host port, as designed |

Rows in `blue.soar_actions` (reason "live test H-07"): `plan dry_run 10.10.30.50` (twice), `guard denied 10.10.20.10`,
`plan dry_run 10.10.20.30`, all with `requested_by = policy-gate`.

Unit tests: 18 in `services/blue/tests/test_soar_api.py`, with a fake OPNsense:
- the real contain-then-rollback path;
- a GRC protected asset;
- the GRC list never loaded, so no device change;
- a stale GRC list;
- the expiry loop.

Five safety rules were broken by hand (the second lock, fail closed without the GRC list, passing protected assets,
the key check, the 409 on a rollback of a non-contained action), and every change was caught by the tests.

**Not done here:** a real block on the lab devices. That is S1-S4 of the acceptance run after the cable meeting.
