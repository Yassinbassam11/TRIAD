# O-07 virtual patch: check on the services host (2026-12-22)

**Real:** the lab proxy image (nginx + ModSecurity + CRS, DetectionOnly) with `lab/proxy/nginx/triad.conf`, Red's blind
SQL injection engine and its finding `FND-EXR-20261222-O07A-001`, the patch tool, and Blue's `parse_modsec`.
**Not real:** the target. The Juice Shop image was not on this laptop, so a small login page with a real SQLite injection
stood in for it. The acceptance run against Juice Shop is still open.

## Before and after

| Request | Before | After |
|---|---|---|
| PoC, true condition `' OR 1=1--` | 200 {authentication} | 403 |
| PoC, false condition `' OR 1=2--` | 401 | 403 |
| Normal: unknown user / name with a dash / home page | 401 / 401 / 200 | 401 / 401 / 200 |
| Variant: upper-case path | 200 {authentication} | 403 |
| Variant: trailing slash | 200 {authentication} | 403 |
| Variant: encoded path | 200 (home page, the attack does not work this way) | 403 |
| Variant: content type `text/plain; application/json` | 200 {authentication} | 403 |

Both PoC blocks are `deny` events in Blue's normalizer with rule 9716607, "TRIAD virtual patch FND-EXR-20261222-O07A-001".

## What the patch does not block (checked by hand while it was active)

- SQL injection text on another page: 200, not blocked.
- SQL injection in the password field: not blocked. It is another field than the PoC's.
- `o'brien@example.com`: not blocked by the WAF (it reached the stand-in, whose own SQL error gave 500).

## Bad patches are removed by the tool

| Rule changed on purpose | Result |
|---|---|
| only logs, does not deny | exit 1, removed. The CRS had blocked the PoC instead |
| blocks every login | exit 1, removed: normal use changed |
| unknown action | exit 2, removed: `nginx -t` refused it, the proxy kept answering |

The first case was wrongly accepted at first. The tool now counts a block only when this patch's rule stopped the request
itself (test: `test_a_block_by_the_rule_set_does_not_count_for_the_patch`).
