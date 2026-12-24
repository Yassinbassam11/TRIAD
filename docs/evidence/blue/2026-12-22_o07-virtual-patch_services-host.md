# O-07 virtual patch: before and after on Juice Shop (services host, 2026-12-22)

**Real:** OWASP Juice Shop 20.5.0 (`bkimminich/juice-shop@sha256:c8288fd89be5...`), the lab proxy image (nginx +
ModSecurity + CRS, DetectionOnly) with `lab/proxy/nginx/triad.conf`, Red's blind SQL injection engine and its finding
`FND-EXR-20261222-O07B-001`, the patch tool, and Blue's `parse_modsec`.
**Not covered:** the approval. The approver name was typed on the command line; the policy gate does not handle
`virtual_patch` yet.

Full record: `VP-FND-EXR-20261222-O07B-001.json` in this folder (every answer, the rule, the WAF events and the contract
object `virtual_patch_validation`, `poc_blocked: true`).

## Before and after

| Request | Before | After |
|---|---|---|
| PoC, true condition `' OR 1=1--` | 200 {authentication} | 403 |
| PoC, false condition `' OR 1=2--` | 401 | 403 |
| Normal: unknown user / name with a dash / home page | 401 / 401 / 200 | 401 / 401 / 200 |
| Variant: upper-case path | 200 {authentication} | 403 |
| Variant: trailing slash | 200 {authentication} | 403 |
| Variant: encoded path | 500 (does not work on Juice Shop) | 403 |
| Variant: content type `text/plain; application/json` | 401 (does not work on Juice Shop) | 403 |

Both PoC blocks are `deny` events in Blue's normalizer with rule 9562399, "TRIAD virtual patch
FND-EXR-20261222-O07B-001".

## Extra checks, with the patch and after removing it

| Check | Patched | Removed |
|---|---|---|
| Red's engine, run again | no finding | attack verified |
| Registered customer logs in / wrong password | 200 / 401 | 200 / 401 |
| Email with an apostrophe, `o'brien@example.com` | 500 from Juice Shop itself, not blocked | 500 |
| SQL text in the password field | 401, not blocked | 401 |
| SQL injection text on the product search | 200, not blocked: another page, another finding | 200 |

## Bad patches are removed by the tool

Run on the same proxy image, with a small stand-in login page (a real SQLite injection) as the target.

| Rule changed on purpose | Result |
|---|---|
| only logs, does not deny | exit 1, removed. The CRS had blocked the PoC instead |
| blocks every login | exit 1, removed: normal use changed |
| unknown action | exit 2, removed: `nginx -t` refused it, the proxy kept answering |

The first case was wrongly accepted at first. The tool now counts a block only when this patch's rule stopped the request
itself (test: `test_a_block_by_the_rule_set_does_not_count_for_the_patch`).
