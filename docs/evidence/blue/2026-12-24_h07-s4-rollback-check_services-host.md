# H-07: acceptance step S4 (Linux isolate_host), lab session 24 Dec 2026 (services host)

**Result: S4 FAIL on 24 Dec.** The rollback's own check was wrong. It stays FAIL until S4 is repeated in the lab with the
fix below.

## What happened (times UTC)

| Action | Isolated and verified | Rollback | Logged result |
|---|---|---|---|
| `ACT-edaf4f95bf9b` | 20:53:20 | 20:54:03 | `rollback_failed`: `shell failed (2)` |
| `ACT-b0ab392c8f29` (final acceptance run) | 22:13:55 | 22:14:19 | `rollback_failed`: `shell failed (2)` |

## Cause

- `rollback()` always ends with exit code 0, so the 2 came from `verify()`, which runs after it.
- `rollback()` deletes the chain `TRIAD_ISOLATE`. `iptables -C INPUT -j TRIAD_ISOLATE` then answers 2 (chain does not
  exist), not 1 (rule does not exist). `verify()` accepted only 0 and 1.
- The unit tests missed it: the fake server answered 1 after a rollback.

## What the logs say about the server

- The sudo log of LNX-APP01 shows the full rollback both times: the jumps removed from INPUT and OUTPUT, then `-F` and `-X`.
- At 22:13:55 `iptables -N TRIAD_ISOLATE` worked without the `-F` fallback, so the chain of 20:53 was really gone.
- The operator answered "back to normal: yes" in the final run.
- Not checked: `iptables -S` on the server after 22:14:19 (the lab was already disconnected).

## Fix (`services/blue/blue/soar/hosts.py`)

`verify()` reads 2 as "not isolated". Any other code is still an error, so a real problem still ends as `rollback_failed`.

- The fake server now answers 2 after a rollback. With the old code 3 tests fail, with the fix all pass.
- Blue tests: 401 passed, 16 skipped. Ruff clean.
- Exit code 2 was not reproduced with a real iptables outside the lab (none on this laptop).
- `blue-soar` image used for the session, from 20:03 local time:
  `sha256:9235a4501b4510b397ccd8d815a480cdec3840cd079166ef54b798427a576a81` (kept as `triad-blue-soar:lab-24dec`)
- `blue-soar` image with this fix, built after the session, not used in any run yet:
  `sha256:abed4fbc9d2075b8552cfa9c9f9b7636a3fd98540b5c042f28681fda56af60ec`
