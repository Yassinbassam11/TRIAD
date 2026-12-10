# Y-12: WAF / rate-limit adaptation (stretch) — evidence (2026-12-10)

SRS E01-01 / requirement 418-R3S: "Recognize WAF/rate-limit blocking and adapt timing,
encoding or path." Deliverable: "Log shows the strategy change after a block."

## What this is, and why it's independent of Y-11 despite the `deps` entry

`pm/tasks/10_yassin_red.yaml` lists Y-11 as a dependency, but the actual requirement
(E01-01/418-R3S) is about the HTTP request layer reacting to a 403/429 — it does not need
the attack chain's business logic. Branched off `main` directly (Y-11's own PR #56 is still
open, unmerged, and this task does not need anything from it).

## Implementation

`services/red/red/net/adaptive.py`: `AdaptiveRequester` wraps `HttpTool` (Y-05). On a 403 or
429 it switches to the next strategy in a fixed, ordered list and retries once, logging the
switch:

1. `direct` — unchanged request.
2. `timing_backoff` — waits before retrying (in case the block was a rate limit).
3. `path_case_variant` — alternates the path's letter case (in case the WAF rule is
   case-sensitive but the app's router is not).
4. `percent_encoding` — percent-encodes the path's `/` characters (in case the WAF decodes
   the path once but the app decodes it again, a known class of WAF-normalization gap).

The switch is **sticky across calls** on one `AdaptiveRequester`: a later call starts from
whichever strategy the last block left it on, not back at `direct` — a real WAF rule that
blocked one request shape would block a repeat of the same shape again. Once the last
strategy is also blocked, it stays there (no further switching, no infinite strategy list).

Every switch is logged: `logger.info("adaptive_strategy_switch status=%d from=%s to=%s
url=%s", ...)`, which is the task's own deliverable.

Does not touch `red.scope` or `red.net.http`: every retry still goes through `HttpTool`'s
same scoped, pinned-IP transport. Only the request's own shape (timing/encoding/path)
changes, never the target or the allowlist check.

## Scope note: not wired into the planner or existing engines

`AdaptiveRequester` is a standalone wrapper, not yet substituted in place of the direct
`HttpTool` calls inside `planner.py` or any attack engine (`cors.py`, `token_checks.py`,
etc.). Those engines' own tests assert exact, single-attempt request sequences; rewiring them
through a retrying wrapper is a larger, separate change than this 4-hour stretch task's own
acceptance criterion asks for, and risks breaking tests that are not this task's to touch.
**Flagged for Yassin:** if "the agent" in the task description means a specific engine or the
planner itself should use this wrapper for real runs, that wiring is a reasonable follow-up,
but is not required by the stated deliverable ("log shows the strategy change after a
block"), which the unit tests below already satisfy directly.

## Tests and lint (2026-12-10)

```
python -m pytest services/red/tests/test_adaptive.py -q
  -> 8 passed

python -m pytest -m "unit or contract" -q --ignore=services/console
  -> 652 passed, 2 skipped, 23 deselected

python -m ruff check .
  -> All checks passed!

python scripts/validate_contracts.py
  -> 6 schemas checked. Problems: 0   (no contract file touched)
```

Covered by `test_adaptive.py`: a 200 never switches strategy; a 403 and a 429 both switch
strategy and log it (`caplog` asserts the `adaptive_strategy_switch` log line); the switch is
sticky across separate calls; `path_case_variant` and `percent_encoding` genuinely change the
URL sent (not just the strategy name); the last strategy, once reached, is never switched past;
`timing_backoff` genuinely sleeps (mocked, not a real delay in the test).
