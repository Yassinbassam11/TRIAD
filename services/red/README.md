# services/red — CNC 418 Red Agent

Owner: Yassin. Tasks: Y-01…Y-16, T-03…T-05.

Omar did not write any Red module. Omar's work is in CNC 411 (the Blue pipeline); see section 9 of
`docs/red/REPORT_418.md`.

## What this is

An AI-assisted Red Team agent that attacks the lab's own targets (Juice Shop, crAPI, a small
RAG chatbot) and reports only what it can prove. The project rule — "the AI proposes,
deterministic code decides" — is literal here:

- An attack **engine** sends real requests and builds a `Candidate` (what it's claiming).
- An **oracle** (`red.verify`) inspects evidence *it gathered itself* — a response, a timing
  sample, an out-of-band callback hit — and returns a `Verdict`. It never trusts a flag the
  engine or an LLM set.
- `export_gate.keep()` turns a `Candidate` into a `VerifiedFinding` only on a `VERIFIED`
  verdict. Nothing downstream (the reporter, SARIF export, GRC/Blue) ever sees an unverified
  claim.
- An **LLM planner** (`red.planner`) only *picks* the next action and target from lists built
  in code; it never invents a target, an action name, or a verdict.

Every attack is confined to the lab by a hard-coded allowlist (`red.scope`), checked before
every socket connects, including every redirect hop — never read from config, `.env`, or LLM
output.

## Architecture

```
services/red/
├── red/
│   ├── scope.py              Y-03   hard-coded ALLOWED_NETWORKS + check_url() -- never configurable
│   ├── run_id.py              Y-03   exercise run ID header name + validation
│   ├── lab.py                 Y-05   lab target base URLs (proxy ports)
│   ├── net/                   Y-03   the only code that opens a connection to a target
│   │   ├── http.py                   ScopedTransport / AsyncScopedTransport, make_client()
│   │   ├── browser.py                scoped Playwright browser context
│   │   ├── record.py                 FlowLog: records request/response pairs
│   │   └── adaptive.py        Y-12   AdaptiveRequester: switches strategy on a 403/429 (stretch)
│   ├── adapters/               Y-05   adapters.http.HttpTool, adapters.browser.BrowserTool,
│   │   │                              adapters.openapi (load a spec), adapters.chat (chat client),
│   │   │                              adapters.proxy_log (read the lab proxy's access log),
│   │   │                              adapters.traffic_import (HAR -> Endpoint, Y-15)
│   ├── verify/                 Y-06   oracle.py (Candidate/Verdict/Proof ABC), export_gate.py,
│   │   └── oracles/                   one module per attack class (bola, cors, framing, oob,
│   │                                   timing, token_checks, workflow_bypass, param_tampering,
│   │                                   prompt_injection, insecure_output, session_*, canary_leak)
│   ├── domains/web/            Y-06…  one module per attack engine: xss_callback, sqli_blind,
│   │   │                      Y-11    ssrf_oob, cors, clickjacking, session, bola, vehicle_bola
│   │   │                              (Y-11), token_checks, param_tampering, workflow_bypass,
│   │   │                              juice_auth, prompt_injection, llm_extraction,
│   │   │                              insecure_output, chain_leaked_token_bola_admin (Y-11),
│   │   │                              sqli_generic (Y-09); against DVWA, standalone and NOT in
│   │   │                              the planner's registry: dvwa_auth, sqli_error_based,
│   │   │                              sqli_union_based, sqli_time_blind, xss_reflected,
│   │   │                              xss_stored, xss_dom (Y-09)
│   ├── planner/                 Y-09   session.py, targeting.py, context.py, budget.py,
│   │                                   actions.py (the allowed-action registry), planner.py
│   │                                   (LLM proposes, code decides, see below)
│   └── report/                  Y-10   finding_json.py, sarif.py, sender.py, run_control.py,
│                                       usage.py -- shapes a VerifiedFinding into the finding
│                                       contract, SARIF 2.1.0, and sends it to GRC and Blue
├── specs/crapi-openapi.json            vendored OWASP crAPI OpenAPI spec (Apache-2.0)
├── targets/assist/                     HorusMart Assistant chatbot target (lab only, Y-08)
├── tests/                               407 unit/contract tests (2026-12-10), mirroring the layout above
└── requirements.txt
```

**Dockerfile (Y-13):** `services/red/Dockerfile` builds the image (same layout as `services/grc/Dockerfile`, plus
Chromium for the browser tools). Red still has **no FastAPI `api.py`**, so `red-api` in `docker-compose.yml` is a
one-shot job (`restart: "no"`, no port): it runs `scripts/export_chain_to_grc.py` (the Y-11 chain against crAPI,
sent to GRC). The image has not been built or run yet (CI only checks `compose config`); build it with `docker compose --profile red build red-api`. `report/run_control.py`'s `RunController` is the plain-Python surface a future API
route (or the console, directly) would call; adding the FastAPI layer itself was out of scope
for the tasks completed so far (see `docs/evidence/red/2026-12-10_y10-reporter.md`).

## How to run

Install:
```bash
pip install -r services/red/requirements.txt
playwright install chromium   # only needed for browser-based (integration-marked) tests
```

Unit and contract tests (no network, no lab, instant):
```bash
pytest services/red -m "unit or contract" -q
```

Browser tests (needs Chromium, no lab target required — they test the scope guard itself):
```bash
playwright install chromium
pytest services/red -m integration -q
```

Live tests against the running lab (never in CI — `lab`-marked tests are explicitly excluded there):
```bash
docker compose --profile targets up -d      # Juice Shop, crAPI, the chatbot, the OOB listener, the proxy
TRIAD_LAB=1 pytest services/red -m lab -q
# TRIAD_COMPOSE_DIR=<path> if another checkout started the lab
```

Running one engine directly (no planner, no LLM) — the pattern every engine's own tests use:
```python
from red.adapters.http import HttpTool
from red.domains.web import bola
from red.lab import JUICE_SHOP

with HttpTool(run_id="EXR-20261215-001") as http:
    finding = bola.run(http, base_url=JUICE_SHOP)   # None unless the oracle VERIFIED it
```

Running the AI planner (Y-09) — the LLM only picks from a code-built list; every choice is
checked again before anything runs:
```python
from red.planner.actions import default_actions
from red.planner.budget import PayloadDedup, RateLimiter, StepBudget
from red.planner.planner import Planner
from triad_common.llm import LLMClient   # any LLMLike: complete_json(...) -> result.data

planner = Planner(
    run_id="EXR-20261215-001",
    llm=LLMClient.from_env(),            # local Ollama by default; role is passed per call
    asset_profiles=[{"asset_id": "AST-CRAPI", "hostname": "crapi",
                      "ip_or_url": "http://127.0.0.1:8081", "criticality_tier": 1}],
    actions=default_actions(),           # check_cors, check_clickjacking,
                                          # run_leaked_token_bola_admin_chain (Y-11),
                                          # run_sqli_login_bypass (Juice Shop shape only),
                                          # run_sqli_generic_probe (discovers its own field)
    step_budget=StepBudget(5), rate_limiter=RateLimiter(max_per_second=2), dedup=PayloadDedup(),
)
results = planner.run()   # list[StepResult]; .finding is None unless an oracle verified it
```

A teammate pointing the same planner code at a different target needs only a different
`ip_or_url` in `asset_profiles` — no code change (`test_chain_via_planner.py` proves this for
the Y-11 chain action specifically).

Everything above only ever reaches `localhost`, `127.0.0.1`, `10.10.10.0/24`, `10.10.20.0/24`
and `172.30.0.0/24` — `red.scope.ScopeGuard` blocks and logs anything else before a socket
opens, even if the planner, an engine, or an LLM asked for it.

Repeating every attack N times for the report's results table (Y-13; needs the lab up, writes `docs/evidence/red/<date>_repeat-runs.md`):
```bash
PYTHONPATH=libs:services/red python services/red/scripts/repeat_attacks.py --runs 5
```

Exporting the Y-11 chain to a real GRC (Y-13) — the one script that currently builds a
`sender.Reporter` from the environment:
```bash
# needs: crAPI's containers up (docker compose --profile targets up -d) and grc-api up
# (docker compose up -d postgres grc-api); RED_API_KEY set in the repo's .env or the shell
PYTHONPATH=libs:services/red python services/red/scripts/export_chain_to_grc.py
```
Prints `run_id`, `finding_id`, the step count and GRC's `accepted`/`duplicate` reply; never a
key. `--run-id` reuses an earlier run, so a second export of the same chain is a duplicate in
GRC, not a second finding. `--send-to-blue` also POSTs to Blue (off by default: Blue is not
running yet). See `docs/evidence/red/2026-12-11_y13-export-chain-to-grc.md`.

## Verified vs known gaps

"Verified" below means an oracle actually ran against a live lab target and returned
`VERIFIED` (not just "the code exists and is unit-tested" — unit tests use fakes). See the
matching evidence file for the live run.

| Area | Verified live | Known gap (stated, not hidden) |
|---|---|---|
| Web & session (Y-06, Y-15) | XSS (HTML-body context, Juice Shop search), boolean-diff SQLi (Juice Shop login), SSRF (OOB callback), session hijacking, clickjacking (crAPI) | XSS attribute/inline-JS payload builders exist and are unit-tested but not proven against a confirmed live sink yet; error-based SQLi built, unit-tested, not confirmed live; time-based SQLi wiring is real but ships no default live sampler (Juice Shop's SQLite backend has no sleep function to sample); session fixation returns INCONCLUSIVE on Juice Shop (no pre-login cookie); CORS/framing verified nothing on Juice Shop (crAPI framing did verify) |
| Business logic & API (Y-07, Y-11) | Two-account BOLA (Juice Shop basket), negative-quantity tampering, checkout workflow bypass, weak JWT (`alg=none`, crAPI), exposed management endpoint (crAPI) | Price/role tampering not built (quantity only); "vertical" IDOR/privilege-escalation rests on the one BFLA check; the new `vehicle_bola.py` (crAPI vehicle location, Y-11) is unit-tested with a mocked crAPI only — not run against a live crAPI instance this session, and its `add_vehicle` VIN/pincode are the spec's own example values, not independently confirmed |
| LLM attacks (Y-08) | Direct + indirect prompt injection, system-prompt leakage (exact canary), insecure output handling — all against the lab chatbot, `docs/evidence/red/2026-12-06_y08-llm-attacks-live.txt` | Insecure-output handling proves only the precondition (the chat API echoes markup unescaped); that the page then renders it with `innerHTML` is read from the target's code, not observed in a browser (the browser tool can visit a URL but not drive the chat form) |
| Multi-step chain (Y-11) | Not yet run live end to end in this environment (no live crAPI reachable here); `test_chain_sarif_export.py` proves the full pipeline — chain gating, SARIF export, real-schema validation — against a mocked crAPI | The three steps are chained by gating on each oracle's own verdict and a shared attack narrative, not by threading one literal forged credential between HTTP calls (`check_weak_jwt` doesn't expose the token it forges) — see `docs/evidence/red/2026-12-10_y11-attack-chain.md` for the full reasoning, flagged for Yassin to confirm that reading is enough |
| Reporter / SARIF (Y-10) | `build_finding()`/`build_chain_finding()` output validated against the real `contracts/schemas/finding.schema.json`; envelope validated the same way; GRC and Blue both receive the same `finding_id` (`MockTransport`, no live GRC/Blue in this environment) | SARIF output is checked against our own structural rules (`sarif.py::validate_sarif_shape`), not the official OASIS SARIF 2.1.0 schema — not embedded in the repo without checking its licence first (D-015); flagged for Yassin to swap in later if full conformance is wanted |
| WAF / rate-limit adaptation (Y-12, stretch) | `AdaptiveRequester` unit-tested (8 tests: strategy switch + log line on 403/429, sticky across calls, each strategy genuinely changes the request sent); never run against a real WAF in this environment | Not wired into the planner or any existing attack engine yet — those engines' own tests assert exact single-attempt request sequences; flagged as a follow-up, not required by the task's stated deliverable |
| Allowlist / scope guard (Y-03) | Out-of-scope targets blocked and logged before any socket opens, including redirect hops and numeric-IP tricks — `docs/evidence/red/2026-12-10_y03-scope-blocked_EXR-20261210-CCD806.txt` | None known; this is the one piece every other claim above depends on |

Full requirement-by-requirement detail (what SRS item each engine covers, and the "differs
from the draft" notes) is in `docs/srs/SRS.md`, sections M02–M04 and E01-01.

## Evidence

`docs/evidence/red/` — curated, dated evidence per task (see `docs/evidence/README.md` for the
naming convention). Current `.md` write-ups:

| File | Task | Covers |
|---|---|---|
| `2026-12-10_y09-ai-planner.md` | Y-09 | Planner, session store, target ranking, context inspector, step budget/dedup/rate-limit |
| `2026-12-10_y10-reporter.md` | Y-10 | JSON finding + SARIF export, GRC/Blue sender, the SARIF-conformance limitation |
| `2026-12-10_y11-attack-chain.md` | Y-11 | The multi-step chain, the vehicle BOLA engine, the gating-vs-literal-handoff design note |
| `2026-12-10_y12-waf-adaptation.md` | Y-12 | Adaptive strategy switching on 403/429, the not-yet-wired-into-the-planner scope note |
| `2026-12-10_y15-srs-gap-check.md` | Y-15 | SRS gap table for M02-M04 and what was closed vs genuinely left open |
| `2026-12-10_autonomous-session-log.md` | — | Running log of the session that built Y-09/Y-10/Y-11/Y-15/Y-12, including the one point work was stopped and a design question flagged rather than guessed |

Older, task-specific raw logs (`.txt`) from Y-03, Y-05, Y-06, Y-07, Y-08 live under the same
directory. Raw run artifacts (flow logs with real cookies/tokens as sent) stay in the
git-ignored `evidence/` folder; only curated write-ups are committed here.

## Task and review status

All of Y-09, Y-10, Y-11, Y-15 and Y-12 are merged into `main` (code, tests, docs). Their task
rows in `pm/tasks/10_yassin_red.yaml` and `docs/srs/SRS.md` are at **In Review**, not
*Completed* — each one's evidence file ends with at least one explicit flag for Yassin (a
design choice, a scope limitation, or a question) that only he can close out. See
`pm/TASKS.md` for the live status table across all owners.

## README sections still to complete for submission (Y-13)

Architecture diagram (image) · install walkthrough with `.env` · once `api.py` exists: its
OpenAPI docs route · prerequisites beyond pip/Playwright (Docker, Ollama model names).
