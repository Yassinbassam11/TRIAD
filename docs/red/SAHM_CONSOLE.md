# sahm — Red-only interactive console

`services/red/scripts/sahm.py` (سهم, "arrow") is a REPL for the live Q&A and manual exercises.
Like `demo_menu.py`, **it is not a new engineering component**: it has no attack logic of its
own. It is a thin shell that imports and reuses:

- `scripts/demo_menu.py`'s `build_checks()` and `run_check()`, unchanged, for menu entries 1-11;
- the same `red.domains.web.*` `run()` functions that `scripts/_verify_sqli_error_based.py`,
  `_verify_sqli_union_based.py`, `_verify_sqli_time_blind.py`, `_verify_xss_reflected.py` and
  `_verify_xss_dom.py` already call, wrapped the same way `demo_menu.py` wraps its own entries
  (menu entries 12-16), so they get a verdict and a reason too instead of three bare prints;
- ten more `red.domains.web.*` modules (entries 17-26) that had **no menu entry anywhere**
  before this file: DVWA's generic/auto-discovered, error-based, union-based and time-blind
  SQLi and reflected/DOM/stored XSS, crAPI's vehicle-location BOLA, and the chatbot's insecure
  output handling (direct and indirect). Most are explicitly marked, in their own module
  docstrings, "standalone addition[s]; not wired into the planner's registry" — real,
  oracle-backed, unit-tested attacks that simply had no menu to show up on;
- `scripts/export_chain_to_grc.py`'s own `run()`, unchanged, for `mode integrated`'s one GRC send.

That is every attack in `services/red/red/domains/web/` with a `run()`/`run_*()` of its own —
26 menu entries (31 individual checks; a few entries bundle more than one, e.g. session
fixation + hijack, exactly as `demo_menu.py` already does). The only files in that directory
left out are `dvwa_auth.py` and `juice_auth.py`, which are login helpers other checks call,
not attacks of their own.

Every request any of this makes still goes through the hard-coded Red scope guard
(`red.scope.ScopeGuard`) exactly as it already did. `sahm.py` never touches `scope.py`,
`planner/actions.py` or any oracle, and cannot widen the allowlist.

## Families

`list` and `help` group all 26 entries into 9 families (`FAMILIES` in `sahm.py`; display only —
the numbering itself never changes, so `run <n>` always means the same attack):

| Family | Entries |
|---|---|
| SQL Injection (SQLi) | 1, 17, 18, 12, 19, 13, 20, 14 |
| Cross-Site Scripting (XSS) | 2, 15, 21, 16, 22, 23 |
| Server-Side Request Forgery (SSRF) | 3 |
| Session Management | 4 |
| Broken Object-Level Authorization (BOLA) | 5, 24 |
| Business Logic Abuse | 6, 7 |
| Authentication & Tokens | 8 |
| Security Misconfiguration | 9, 10 |
| LLM / AI (chatbot) | 11, 25, 26 |

Browse it from inside the console: `list` shows just the 9 families, `list 1` (or `list sqli`,
or any other family name/number) drills into that family's own attacks with their `run <n>`
numbers, and `list all` prints the whole table above at once. `run <n>` always takes the global
number shown, in any of those views.

## Running it

Windows (`cmd.exe` or PowerShell) and Linux both work, from the repo root:

```bash
python scripts/lab/targets.py up        # lab first, for anything past banner/help/status/allow/check
python services/red/scripts/sahm.py
```

`os.system("")` turns on ANSI colours on Windows the same way `demo_menu.py` does; everything
else uses `pathlib` and plain `input()`, so there is nothing Unix-only in this file.

## Commands

| Command | What it does |
|---|---|
| `banner` | ASCII header, the "lab-only  allowlist-enforced  verify-before-report" line, and the path to `scope.py` |
| `help` | lists the commands |
| `clear` | clears the screen |
| `exit` / `quit` | leaves |
| `status` | probes `LLM_BASE_URL` (a plain `GET /models`, not a full planner call) for an UP/DOWN read, and shows the current model, mode and evasion setting. Never prints a key. |
| `targets` | the in-scope lab target URLs, read from `red/lab.py`, each checked against the live scope guard |
| `allow` | the active allowlist (networks, pinned hosts, schemes), read from `red/scope.py` |
| `check <url>` | runs `ScopeGuard().check_url()` on one URL: `ALLOWED` or `BLOCKED` + the guard's own reason |
| `list` | the 9 attack families only, with a count each |
| `list <n>\|<name>` | drills into one family, e.g. `list 1` or `list sqli` -- shows that family's attacks with their `run <n>` numbers |
| `list all` | every entry in every family at once (26 entries) |
| `run <n>` | runs one menu entry via `demo_menu.run_check`, printing the oracle's own verdict and reason |
| `run all` | runs every entry, then `demo_menu.table()`'s summary |
| `model [name]` | shows, or sets, `LLM_MODEL_PLANNER` for this process only |
| `mode [standalone\|integrated]` | shows or switches the session mode (see below) |
| `brain [rule\|llm]` | **not implemented as a real toggle.** `red/planner/planner.py` always asks the LLM and checks the answer against code-built lists; there is no rule-based planner mode anywhere in this codebase to switch to. The command says exactly this instead of faking one. |
| `evade [on\|off]` | **not implemented as a real toggle.** `red/net/adaptive.py`'s `AdaptiveRequester` (Y-12/E01-01) is real, tested code, but no attack module imports it — it is not wired into any check this console can run. The command records the flag for display only and says plainly that it has no effect. |

## `mode`

- `standalone` (default): Red only. Nothing is sent anywhere.
- `integrated`: still Red only, **except** that running menu entry `8` ("Weak JWT + chain")
  additionally calls `scripts/export_chain_to_grc.py`'s own `run()` unchanged. That script
  re-runs the 3-step chain itself and POSTs the resulting finding to GRC — this console does not
  build or send a finding of its own. It needs `RED_API_KEY` set (and GRC up); if either is
  missing, `export_chain_to_grc.run()` reports that itself, exactly as it already does when run
  directly. No other menu entry has an existing GRC-export path, so `mode integrated` has no
  effect on them.

## What was left out, and why

The task asked for `brain` and `evade` toggles only if the underlying code really supports them.
It does not: see the table above. Implementing either as a working toggle would mean writing new
planner or evasion logic, which the task explicitly ruled out ("write NO new attack logic"), or
silently faking output, which CLAUDE.md rules out ("Never invent results ... If unknown, say so").
Both commands are present, but only to report this truthfully.

## Tests

`services/red/tests/test_sahm.py` covers the command parser and every command that needs no lab
(menu composition, `model`, `mode`, `brain`, `evade`, `check` on a malformed URL, unknown
commands/numbers) the same way `tests/test_demo_menu.py` tests `demo_menu.py`: by loading the
script as a module, no lab and no network.
