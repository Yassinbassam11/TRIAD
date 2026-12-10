# Y-15: Red SRS gap check (M02-02, M02-05, M04-02) — evidence (2026-12-10)

Task deliverable: a table of every sub-item in M02-02, M02-05 and M04-02 → an existing
oracle/test, or marked as a known gap, plus closing what was tractable to close today
(instead of leaving every gap open, per the task's own steps).

## M02-02 — Web & session

| Sub-item | Status before today | Closed today | Test |
|---|---|---|---|
| XSS: HTML body context | Covered (Y-06), verified live on Juice Shop | — | `test_xss_callback.py` |
| XSS: HTML attribute context | Missing | **Yes** — `build_search_attribute` | `test_xss_contexts.py` |
| XSS: inline JS string context | Missing | **Yes** — `build_search_js_string` | `test_xss_contexts.py` |
| SQLi: boolean form | Covered (Y-06) | — | `test_sqli_blind.py` |
| SQLi: error-based form | Missing | **Yes** — `judge_login_error_based` / `run_error_based` | `test_sqli_error_based.py` |
| SQLi: time-based form | Partially (oracle existed, unused) | **Wired in** — `run(timing_sampler=...)` | `test_sqli_error_based.py` |
| SSRF | Covered (Y-06) | — | `test_ssrf_oob.py` |
| Session fixation / hijacking | Covered (Y-06, fixation INCONCLUSIVE on this target) | — | `test_session*.py` |
| SOP/CORS | Covered (Y-06) | — | `test_cors.py` |
| Clickjacking | Covered (Y-06) | — | `test_clickjacking.py` |

**Known gap, not closed:** the attribute and JS-string XSS builders are real and unit-tested
but are not proven against a confirmed live sink on a lab target today — only the body
context has a confirmed sink on Juice Shop's search page (see `xss_callback.py`'s module
docstring). Closing this needs either a target with a known attribute/script-string
reflection point, or a live sink discovered through Y-09's context classifier.

## M02-05 — Mobile backend & API

| Sub-item | Status before today | Closed today | Test |
|---|---|---|---|
| Ingest OpenAPI | Covered (Y-05) | — | `test_openapi.py` |
| Ingest captured REST/GraphQL traffic (mitmproxy flow or HAR) | Missing | **Partially** — HAR only, see gap below | `test_traffic_import.py` |
| BOLA | Covered (Y-07), verified only on Juice Shop's basket | — | `test_bola.py` |
| Weak JWT / bearer validation | Covered (Y-07) | — | `test_token_checks.py` |
| Exposed debug endpoints | Covered for one known path (Y-07) | **Widened** to a short list of other literal GET paths from the real spec | `test_debug_endpoints.py` |

**Known gap, not closed:** mitmproxy's own native `.flow` file is not read.
`adapters/traffic_import.py`'s docstring explains why: that format is mitmproxy's internal
pickle serialization, deserializing an untrusted pickle file is a real code-execution risk,
and reading it correctly needs the `mitmproxy` package itself, which is not a dependency of
this service. HAR (plain JSON, exportable from mitmproxy's own `hardump` option or any
browser devtools) is read instead — a real, working import, not a stub, just for the safer
and more common of the two formats the task names. GraphQL traffic specifically is not
distinguished from REST in this importer; a GraphQL call over HTTP looks like a single `POST`
endpoint to this importer today (another limitation worth a follow-up, not attempted here).

## M04-02 — Headless browser and OOB verifier

| Sub-item | Status before today | Closed today | Test |
|---|---|---|---|
| XSS via DOM execution (headless browser + OOB) | Covered (Y-06) | — | `test_xss_callback.py` |
| Blind SSRF via local OOB HTTP listener | Covered (Y-06) | — | `test_ssrf_oob.py` |
| Blind SSRF via local OOB **DNS** listener | Missing | **No — known gap** | — |
| Blind SQLi via statistical timing diffs | Oracle existed (`TimingOracle`), never called by the engine | **Wired in** — `sqli_blind.run(timing_sampler=...)` | `test_sqli_error_based.py` |

**Known gap, not closed, dependency genuinely unavailable:** a DNS callback listener. Checked
`lab/oob-listener/` first — it is a single `app.py`, HTTP-only, no DNS component. Adding one
is new lab infrastructure (a DNS server bound to a lab address, a new Docker service, a new
allowlist/port decision), not something to add inside a code-only task without that
infrastructure decision made first. **Flagged for Yassin.**

**Known gap, not fully closed for the timing form specifically:** `sqli_blind.run()` now
accepts an injectable `timing_sampler` and the `TimingOracle` wiring is real and tested (a
fake sampler proves the plumbing), but no default *live* sampler is shipped, because a
time-based SQLi payload needs a DB-specific sleep function (`pg_sleep()`, MySQL `SLEEP()`),
and Juice Shop's backend is SQLite via Sequelize, which has no built-in sleep function. There
is no genuine sleep payload to sample against this particular lab target. The wiring is ready
for a target that does support one.

## What was implemented (real code, not stubs)

- `services/red/red/domains/web/xss_callback.py` — `build_search_attribute`,
  `build_search_js_string` (HTML-attribute and inline-JS-string XSS payload builders);
  `run()` takes a `context` argument to pick one. `build_search` kept as an alias to
  `build_search_body` so Y-06's existing test is untouched.
- `services/red/red/domains/web/sqli_blind.py` — `judge_login_error_based` / `run_error_based`
  (error-based form, reusing `BooleanDiffOracle` with a DB-error-text signal instead of a
  true/false condition); `run()` gained an injectable `timing_sampler` parameter that is only
  called once the boolean oracle already verified.
- `services/red/red/domains/web/token_checks.py` — `check_debug_endpoints` and
  `DEBUG_ENDPOINT_CANDIDATES` (every path copied verbatim from
  `services/red/specs/crapi-openapi.json`, no guessed path, per CLAUDE.md's "never invent"
  rule); `run()` now includes its results.
- `services/red/red/adapters/traffic_import.py` — `load_har`, `distinct_endpoints` (new HAR
  importer producing the same `Endpoint` shape `adapters/openapi.py` uses).

## Tests and lint (2026-12-10)

```
python -m pytest services/red/tests/test_xss_contexts.py services/red/tests/test_sqli_error_based.py \
  services/red/tests/test_debug_endpoints.py services/red/tests/test_traffic_import.py -q
  -> 30 passed

python -m pytest services/red/tests/test_xss_callback.py services/red/tests/test_sqli_blind.py \
  services/red/tests/test_token_checks.py -q
  -> 23 passed   (confirms no regression in the Y-06/Y-07 tests these files already had)

python -m pytest -m "unit or contract" -q --ignore=services/console
  -> 595 passed, 2 skipped, 23 deselected

python -m ruff check .
  -> All checks passed!

python scripts/validate_contracts.py
  -> 6 schemas checked. Problems: 0   (no contract file touched)
```
