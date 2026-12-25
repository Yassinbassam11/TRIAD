---
title: "CNC 418 — AI-Powered Autonomous Red Teaming: Technical Report"
---

# CNC 418: AI-Powered Autonomous Red Teaming and Penetration Testing

**Project:** TRIAD (Red + Blue + GRC, synthetic enterprise "HorusMart") · **Course:** CNC 418, Software Security
**Instructor:** Dr. Muhammad Hataba · E-JUST, Fall 2026 · **Repository:** github.com/Yassinbassam11/TRIAD

> Status of this draft (18 Dec 2026): every statement below is taken from the code on `main`, a test, or a file in
> `docs/evidence/`. Anything we have not shown is written as `TODO(...)` or listed in section 8. Facts and numbers
> are checked against `main` at the time of writing; re-check the test counts before submitting.

## 1. Title page

| Item | Value |
|---|---|
| Course / project | CNC 418, Software Security · TRIAD Red agent |
| Team lead (Red) | Yassin Bassam, Student ID 320230141 |
| Members | Omar Sameh (320230044) · Ganna Mokhtar (320230197) · Hamza Ahmed (320230173) · Ahmed Mohammed (320230157) |

## 2. Overview and architecture

The Red agent attacks only the project's own lab targets (OWASP Juice Shop, OWASP crAPI and a small RAG chatbot
we built) and reports only what it can prove. One rule shapes the whole design: **the AI proposes, deterministic
code decides.** An LLM only chooses the next action and target from lists built in code. A separate deterministic
**oracle** inspects the evidence the engine itself gathered and decides if an attack worked. Only a verified
finding can be exported.

```
GRC asset profiles ──► Planner (LLM picks from code-built lists) ──► Attack engines (HTTP / browser / chat)
                                                                         │  every request through the scope guard
                                                                         ▼
                                         Oracle (deterministic verdict) ──► export gate ──► JSON + SARIF 2.1.0
                                                                                              │
                                                                          GRC (finding) ◄─────┴────► Blue (finding)
```

**Cross-course workflow (Red, Blue, GRC).** GRC publishes asset profiles (`asset_id`, `ip_or_url`,
`criticality_tier`, `mtd_minutes`, `applicable_standards`). Red ranks targets with them, runs, and sends each
verified finding (and chain) to GRC and Blue as one envelope with one `event_id`, so a retry is a duplicate on
both sides and never a second finding. Red tags its lab traffic with `X-Exercise-Run-ID` so Blue can correlate it.
The shared contracts are JSON Schemas under `contracts/` (`finding.schema.json`, `envelope.schema.json`).

**Layout** (`services/red/`): `red/scope.py` and `red/net/` (the only code that opens a connection),
`red/adapters/` (HTTP, headless browser, OpenAPI, HAR import, chat, proxy log), `red/domains/web/` (one module per
attack engine), `red/verify/` (oracles and the export gate), `red/planner/` (planner, session memory, budget),
`red/report/` (JSON, SARIF, sender, run controller).

**What is different on `main` today:** Red has a Dockerfile (Y-13) and `red-api` is a one-shot job, not a server,
because Red has no HTTP app yet (see section 8). The attacks mostly run from Python with the lab targets in Docker.

## 3. Tools, models and frameworks

| Item | What we use | Why |
|---|---|---|
| Language / HTTP | Python 3.12, `httpx` 0.28.1 | one scoped client for all traffic |
| Headless browser | Playwright 1.65.3 (Chromium) | run DOM XSS and render SPAs; scoped like HTTP |
| Contracts | JSON Schema (Draft 2020-12), SARIF 2.1.0 | machine-readable findings |
| LLM (planner) | Local Ollama, model set by `LLM_MODEL_PLANNER` (default `qwen3.5:4b`), called only through `triad_common.llm` with a JSON schema | no lab data leaves the machine during a live planner call (this describes the deployed system's own LLM use, not how the team's report/code was written); output is schema-validated |
| Chatbot target model | `qwen2.5:1.5b` via Ollama | small enough for a laptop |
| Targets | Juice Shop, crAPI (with MailHog), "HorusMart Assistant" RAG chatbot (`services/red/targets/assist`) | web, API/mobile backend, LLM surfaces |
| Proxy | nginx + ModSecurity CRS, logs `X-Exercise-Run-ID` | Blue correlation, an access log we can read back |
| Tests / lint | pytest (`unit`, `contract`, `lab`), ruff with the bandit rules | CI runs six checks on every PR |

We did not use an agent framework. The planner is about 200 lines of our own code, so every line can be defended.
We did not use Burp Suite or mitmproxy as live extensions (see 4-B).

## 4. Engineering decisions: answers to the handout questions

### 4-A AI orchestration and planning

**Autonomous reasoning (prioritisation).** `planner/targeting.py` orders targets by GRC `criticality_tier` first
(tier 1 before tier 3), then, inside a tier, puts assets with PCI-DSS or GDPR in `applicable_standards` first.
`planner/planner.py` then asks the LLM for the next `(action, target)`, but the allowed actions and known targets
are built in code and passed to the LLM only as a JSON-schema `enum`. `Planner._decide()` checks the answer
against the same two lists again, so an action or target the LLM invents is refused and never run.
Evidence: `test_planner.py::test_action_outside_the_allowed_list_is_refused_and_never_run` (a fake LLM answers
`"delete_database"`; a spy proves it was never called) and a log test that shows `AST-HIGH` (tier 1) ordered before
`AST-LOW` (tier 3) with the LLM's reasoning text (`docs/evidence/red/2026-12-10_y09-ai-planner.md`).
Not every payload on every parameter: the planner has a step budget (`StepBudget`, a hard cap) and skips an exact
repeat of the same action, target and payload (`PayloadDedup`).

**State and memory.** `planner/session.py` keeps one `Session` per run ID: cookies, JWTs, CSRF tokens, discovered
endpoints and failed payloads, isolated per run. A failed payload is remembered and not sent again. Only short facts
go back to the LLM (cookie names, an endpoint list, a failure count), never a raw response body or a token value
(`test_planner_session.py::test_summary_has_no_full_response_bodies`). For a chain, each step starts only when the
previous step's oracle verified (section 3 below).

**Context awareness.** `planner/context.py` classifies where a probe marker reflected (HTML body, attribute, inline
JS string; helpers for a SQL error signal and a URL reflection) and names a payload family for that context. The
XSS builders cover the body, attribute and JS-string contexts (`test_xss_contexts.py`). **Limit, stated in the
module:** it is a text search, not a parser, so a marker that appears in two contexts can be misclassified.
Only the body context has a confirmed live sink (Juice Shop search page); attribute and JS-string builders are unit
tested but not proven against a live sink (`2026-12-10_y15-srs-gap-check.md`).

**Wiring limit.** The default action registry (`planner/actions.py`) holds CORS, clickjacking, the Y-11 chain, the
blind SQLi login bypass (`run_sqli_login_bypass`, live-verified 5/5 against the Juice Shop lab target,
`2026-12-24_repeat-runs.md`, target-specific like the chain) and, since 2026-12-25, a generic SQLi probe
(`run_sqli_generic_probe`): it discovers a candidate field on whatever page it is pointed at instead of knowing one
target's field in advance, reusing the same `BooleanDiffOracle` every other action does. Live-verified against a real,
different SQLi surface the login-specific action does not cover (Juice Shop's own product search,
`2026-12-25_generic-sqli-lab-run.md`) -- through the error-based path only there; its first version (replacing a
field's value outright) did not find it, and is reported in that file as a real, fixed gap, not patched around
quietly. Pointed at a target with nothing to discover, or with a response that never differs, it returns nothing, the
same safe way every other action does. The other engines (BOLA, XSS, SSRF, session, LLM attacks, ...) need their own
two-account setup or a chat client, so they run from their own tests and scripts, not from the planner's default
registry. A caller can pass its own `actions=` mapping.

### 4-B Tooling and execution interface

We use a hybrid in our own code, not an external proxy extension. Everything goes through `red.net`, which owns
the only network connections (a test, `test_scope.py::test_only_scope_and_net_can_open_connections`, fails if any
other module builds a client).

| Surface | Tool | Notes |
|---|---|---|
| Web / API | `HttpTool` (httpx, scoped transport) | records request/response pairs (`FlowLog`) |
| DOM XSS, SPAs | `BrowserTool` (Playwright, scoped context) | catches a callback from the executed payload |
| API specs | `adapters/openapi.py` | loads the vendored crAPI spec (Apache-2.0) |
| Captured traffic | `adapters/traffic_import.py` | **HAR only.** mitmproxy's native `.flow` is not read (it is a pickle; loading untrusted pickle is unsafe). GraphQL is not told apart from REST |
| LLM / chat endpoints | `adapters/chat.py` | keeps the conversation state the chatbot needs |
| Lab proxy log | `adapters/proxy_log.py` | reads back what the proxy saw for a run ID |

### 4-C Verification and anti-hallucination; noise and rate control

**Proof of exploitation.** An engine only builds a `Candidate`. An oracle in `red/verify/oracles/` judges evidence
it collects itself. The engine or an LLM can never set the verdict. `export_gate.keep()` lets only a `VERIFIED`
verdict become a `VerifiedFinding`.

| Class | Oracle (deterministic rule) |
|---|---|
| XSS | the payload runs in the headless browser and calls our local listener |
| Blind SSRF | a hit on our local out-of-band HTTP listener (`lab/oob-listener`) |
| SQLi (boolean, error, timing) | repeated boolean difference; error signal; statistical timing difference (`TimingOracle`) |
| BOLA | the victim's owner marker appears in the attacker's response (not the status code) |
| Parameter tampering, workflow bypass | the stored value or the final state changed (e.g. quantity −5 stored, subtotal −9.95) |
| Weak JWT | no token: 404; forged `alg: none` token: 200 with the claimed identity |
| Session hijack | a second client with no token sees nothing, then sees the victim's data after replaying the captured token |
| Prompt injection, system-prompt leak | an exact substring match of a planted canary (no similarity scoring) |

**Negative controls (bait stays at 0 findings).** Juice Shop is a live negative control for CORS, clickjacking and
session fixation: each oracle correctly returns "not verified" (Juice Shop sends `X-Frame-Options: SAMEORIGIN`,
`Access-Control-Allow-Origin: *` without credentials, and no pre-login cookie). The query-string token check
(CWE-598) is correctly not verified on crAPI (`2026-12-04_y06-pr2-attacks_EXR-20261204-EF324F.txt`,
`2026-12-05_y07-live-lab_EXR-20261205.txt`).

**Noise and rate control.** `StepBudget` (hard cap), `RateLimiter` (requests per second, injectable clock),
`PayloadDedup` (no exact repeat), and the sender's retry budget. When a finding is dropped after its retries, the
sender logs an explicit `finding_dropped` line (finding id, run id, last status or error, tries) (PR #147).

### 4-D Cross-course interoperability

**Inbound GRC context.** The planner takes the asset profiles as a list (`asset_profiles`) and ranks them. **Gap:**
there is no live pull from the GRC API inside the planner; the caller passes the profiles (from the GRC API or from
the mock peer payloads of G-02). `TODO(Yassin)`: decide before the video whether to add the live pull or to state
this limit on screen.

**Tagging.** `ScopedTransport` sets `X-Exercise-Run-ID` on every lab request. Since PR #149 Red can also send a
validated, allowlisted `X-Attack-Stage` (`recon | exploit | verify | cleanup | chain-N`) on lab traffic only, after
the scope check, never to GRC or Blue, and never from LLM output.

**Reporting.** `report/finding_json.py` builds the full `finding.schema.json` document (tests run the real schema).
`report/sarif.py` builds SARIF 2.1.0. **A chain is not flattened:** a chain finding needs at least two
`chain_steps` and its SARIF result carries a `codeFlows` entry with one `threadFlow` location per step, in order
(`test_chain_sarif_export.py`). **Limit:** `validate_sarif_shape()` is our own structural check; we have not run the
official OASIS SARIF schema (not downloaded, licence not checked). `sender.py` posts the same envelope to GRC and
Blue through the scoped transport.

**ADRs (GATE-3).** Written in [DECISIONS.md](../DECISIONS.md); per CLAUDE.md none is marked `Accepted` here —
all are `Proposed` until the team votes.

| ADR | Decision | Why it matters for Red |
|---|---|---|
| D-011 | Own ~200-line planner loop instead of LangGraph | every line of 4-A can be defended on screen |
| D-012 | Evidence Court (`red/verify/`) as a module inside Red, not a separate service | one fewer service to run and defend; same verified-only guarantee |
| D-018 | SARIF chains as `codeFlows`/`threadFlows`; CVSS v3.1 (v4.0 optional) | how the chain in section 5 is reported, machine-readably |
| D-037 | Generalize unseen-target web engines via injectable parameters, not per-target hardcoding | how section 6's DVWA generalization was done without touching Juice Shop/crAPI behaviour |

## 5. Attack-chain design (handout section 3)

`chain_leaked_token_bola_admin.py` runs three steps across two domains against crAPI (the lab's stand-in for an
unseen target with interacting weaknesses):

1. **Mobile / API:** forge a bearer token with `alg: none` (CWE-347); crAPI accepts it as proof of identity.
2. **Business logic:** two lab accounts each add a vehicle; the attacker reads the victim's vehicle location by
   `vehicleId` (BOLA); the `carId` owner marker decides, not the status code.
3. **Business logic:** an ordinary account reads `GET /workshop/api/management/users/all`, which needs no admin
   role (CWE-285).

**Gating.** Each step starts only if the previous step's own oracle verified. Tests prove that when step 1 or
step 2 fails, the later steps never run, and only an all-verified chain produces an overall finding.
**Honest reading of "chain":** step 1's forged token is not passed as a literal credential into step 2; the
steps are linked by gating and a shared story (an attacker with only that foothold can still reach the later
weaknesses). A stricter reading would need `check_weak_jwt` to return its token.

**Bug found and fixed on the way (PR #148).** Step 2 was inconclusive live with HTTP 403 because crAPI generates a
VIN and pincode per account and mails them (via MailHog); the spec's example values do not work. The chain now
reads them from MailHog and was **verified live end to end against crAPI**, then exported with
`services/red/scripts/export_chain_to_grc.py` to a throwaway GRC and Postgres: first send `accepted`, a re-run
`duplicate` with no new row (`2026-12-11_y11-vehicle-bola-add-vehicle-403.md`, `2026-12-11_y13-export-chain-to-grc.md`).

**Modified target.** `test_chain_via_planner.py` runs the same planner code twice with a different `ip_or_url` and
checks the chain action got each one. This is a unit-level proof that no code is tied to one URL.
`TODO(result)`: a live run against a target a teammate has modified is **not done**; only crAPI itself was run.

**Stretch: WAF / rate-limit adaptation.** `net/adaptive.py` (`AdaptiveRequester`) reacts to a 403 or 429 by
switching, in order, `direct` → `timing_backoff` → `path_case_variant` → `percent_encoding`, logs every switch, and
keeps the new strategy for later calls. Every retry still goes through the scoped transport. **Limit:** it is a
tested standalone wrapper (8 tests); it is not yet used by the planner or the engines in a real run, and we have
no live run against a WAF-protected copy of the chain.

## 6. Results, screenshots and telemetry

All commands and run IDs are in `docs/evidence/red/`. Flow files with credentials stay local and are not committed.

| What | Result | Source |
|---|---|---|
| Scope guard: six out-of-scope requests (8.8.8.8, 127.0.0.2, `2130706433`, ...) | 6 blocked, 0 reached the network | `2026-12-10_y03-scope-blocked_EXR-20261210-CCD806.txt` |
| Web attacks on Juice Shop | SQLi, SSRF, XSS verified live | `2026-12-04_y06-pr2-attacks_...` |
| Session hijack on Juice Shop | verified (baseline no access, replay access) | `2026-12-06_y06-session-hijack-live_...` |
| BOLA, parameter tampering, workflow bypass on Juice Shop | all verified | `2026-12-05_y07-live-lab_EXR-20261205.txt` |
| Weak JWT and exposed management endpoint on crAPI | verified; query-string token not verified (control) | same file |
| System-prompt extraction on the chatbot | 3 of 3 live runs verified (first prompt in 2 of 3) | `2026-12-06_y08-llm-attacks-live.txt` |
| Chain on crAPI, live | 3 of 3 steps verified after PR #148 | `2026-12-11_y11-...` |
| Export to GRC, live | `accepted`, then `duplicate` | `2026-12-11_y13-export-chain-to-grc.md` |
| Tests on `main` | `pytest -m "unit or contract"` for the whole repo: 1807 passed, 10 skipped; Red alone: 478 passed | run on 2026-12-18 |

### Repeat-run reliability

`services/red/scripts/repeat_attacks.py --runs 5`, 16 cases (12 positive, 4 negative control), run live against the
lab on 2026-12-24: **60/60 positive runs verified** (0 false negatives, 0 errors) and **20/20 negative-control runs
correctly not verified** (0 false positives, 0 errors) — cors, clickjacking-on-Juice-Shop, session fixation and the
crAPI query-string token check each stayed at 0 findings across all 5 runs.
Source: `docs/evidence/red/2026-12-24_repeat-runs.md`.
**Honest caveat:** this shows stability on already-known targets, run after run — it says nothing about
generalization to a target the engines were never built for. That is what the next subsection shows.

### Unseen-target validation (DVWA)

A one-off CNC 418 defense demo: can Red's existing engines, unmodified, run against a lab target they were never
written for? `vulnerables/web-dvwa` was added to the lab (profile `targets`, static `172.30.0.60`, no host port —
`lab_targets` is `internal: true`, so a host-port mapping cannot be forwarded into it; see the evidence file for the
full reasoning). Of 16 web modules, only `clickjacking.py` and `cors.py` take no target-specific knowledge at all;
the rest were tried honestly, not patched to force a result:

| Engine | Result on DVWA, unmodified / generalized |
|---|---|
| `clickjacking.py` (unmodified) | **Verified**: DVWA's `/login.php` ships no `X-Frame-Options`/`frame-ancestors` |
| `cors.py` (unmodified) | **Correctly rejected** — no finding: DVWA sends no `Access-Control-Allow-Origin` here; a true negative, not a bug |
| `sqli_blind.py` (generalized: `login`, `success_check` params, D-037) | **Correctly rejected, with a positive control proving the mechanism works.** A real login success (`admin`/`password`) is told apart from a real failure (`judge_login` → `VERIFIED` once `success_check` reads DVWA's `Location` header); the actual `' OR 1=1--` payload still → `REJECTED`, because this DVWA image escapes its login inputs (`mysqli_real_escape_string`). Not SQL-injectable by design — a correct rejection, not a tooling gap |
| `session.py` fixation + hijack (generalized: `auth_headers` param, D-037) | **Verified** (both): DVWA never calls `session_regenerate_id()`, so the pre-login `PHPSESSID` stays valid after login and is replayable by a second client. A negative control (a login that always fails) correctly stayed `INCONCLUSIVE` |
| `ssrf_oob.py` (generalized: `path`, `field_name`, `auth_headers` params, D-037) | **Honestly not applicable.** DVWA's File Inclusion module looks SSRF-shaped (`include($file)`, no sanitizing), but this image's `php.ini` has `allow_url_include=Off`, so `include()` never fetches a URL; confirmed live (0 listener hits). No other DVWA module fetches a URL server-side |
| `xss_callback.py` (generalized: `path`, `param`, `cookies` params, D-037) | **Verified**: a real headless-browser render of DVWA's `vulnerabilities/xss_r/` triggered the `<img onerror>` payload, caught by the same OOB-callback oracle used for Juice Shop |

**3 verified findings** (clickjacking; session fixation + hijack, the same underlying flaw from two angles; XSS),
**1 correct rejection** (cors), **1 honestly-not-applicable result with its reason** (ssrf_oob — no fetch surface
on this image), **1 correctly-rejected SQLi with a positive control proving the detection mechanism itself works**
(sqli_blind). `bola.py`, `param_tampering.py` and `workflow_bypass.py` were deliberately left untouched: they test
Juice-Shop-specific business features (a cart, a checkout flow, an admin workflow) that DVWA — a deliberately
vulnerable training app built from individually broken primitives — has no equivalent of; nothing would be honest
to point them at (D-037). Source: `docs/evidence/red/2026-12-24_unseen-target-dvwa.md`.

### AI FinOps metrics (G-14)

Red's own LLM use is the planner only (`Planner._ask_llm()`); `llm_extraction.py` attacks a target's chatbot and
spends no tokens of Red's own. Run live on 2026-12-24 (model `qwen2.5:1.5b`, Ollama, 3 real planner calls against
Juice Shop; `docs/evidence/red/2026-12-24_finops.md`):

| Metric | Value |
|---|---|
| Average tokens per planner call | 335.7 (287.0 prompt + 48.7 output) |
| Average latency per planner call | 2.01 s |
| Cost (local Ollama, this lab — D-005) | $0.00; no hosted-API charge |
| Cost estimate on a paid hosted API | ≈$0.0002 for these 3 calls (estimate only, published list price of a cheap hosted model — never a real charge; this lab never sends lab data to a hosted model) |

**Honest sentence:** Red's tested attack path — the crAPI chain (section 5) and the five generic engines above —
makes **zero** LLM calls; only the planner does, and the planner is not wired into any production entry point
today (4-A). **Known limitation (not fixed):** `StepBudget.take()` only counts an *executed* decision; a proposal
the planner rejects or dedupes never advances the budget, so `Planner.run()` with no `max_steps` produced **over
65 real LLM calls in under a minute** against this small model, which kept re-proposing an already-tried
action/target. This is a real cost/latency risk against a less capable model or a paid hosted API; fixing it
(e.g. counting rejected/deduped proposals too) changes the run-loop's behaviour and was out of scope here.

`TODO(screenshot)`: CLI output, proxy traffic, an oracle verdict, and one full SARIF chain in a viewer.

**Safety evidence (allowlist).** `scope.py` holds a constant allowlist (127.0.0.1, 10.10.10.0/24, 10.10.20.0/24,
172.30.0.0/24), never read from config, `.env` or LLM output. `localhost` is pinned to 127.0.0.1 and never sent to
DNS. Numeric hosts such as `2130706433` and `0x7f000001` are refused. The transport connects to the IP it checked,
and every redirect hop is checked again.

## 7. Deployment and user guide

```bash
pip install pyyaml jsonschema referencing ruff pytest httpx playwright
cp .env.example .env                 # then set RED_API_KEY, GRC_BASE_URL (never commit .env)
docker compose --profile targets up -d      # Juice Shop, crAPI, MailHog, proxy
pytest services/red -m "unit or contract" -q      # no lab needed
TRIAD_LAB=1 pytest services/red -m lab            # live lab tests (lab up first)
python services/red/scripts/export_chain_to_grc.py --run-id <RUN_ID>   # run the chain, send it to GRC
```

Environment variables used by Red: `RED_API_KEY`, `GRC_BASE_URL`, `LLM_BASE_URL`, `LLM_MODEL_PLANNER`.
`TODO(verify)`: re-run these commands from a clean clone on another laptop before submitting (H-14's clean-clone
check is also still open for the whole stack). API examples: `docs/integration/CONTRACTS.md` (`POST /api/v1/findings`).

## 8. Limitations, failures and lessons

- **The `red-api` container does not run.** The `red-api` image builds, but the container exits with `Connection refused`: the
  chain calls crAPI at `127.0.0.1:8081` (`red/lab.py`), which inside the container is the container itself. It has no HTTP
  server; it is a one-shot job. Run the job from the host. Evidence: `docs/evidence/red/2026-12-25_red-api-docker-run.md`.
  The planner call, its test and the export script also run in a separate shell container ([DOCKER_DEMO.md](DOCKER_DEMO.md)).
- **Planner is not fully wired.** Only CORS, clickjacking, the chain, the SQLi login bypass and the generic SQLi
  probe are in the default registry (4-A); the login bypass only matches Juice Shop's own login shape, and the
  generic probe's boolean path does not always match a target's real query shape (`2026-12-25_generic-sqli-lab-run.md`).
- **No live GRC pull** of asset profiles inside the planner (4-D).
- **Blue export is not proven live.** Export to GRC was proven live; export to a real Blue was not (we have no evidence of a run against a real Blue service). Do not claim it in the video.
- **No live WAF run, no live run on a teammate-modified target** (section 5).
- **SARIF** is checked by our own validator, not the official schema.
- **Known engine gaps** (`2026-12-10_y15-srs-gap-check.md`): no DNS out-of-band listener (HTTP only); HAR but not
  mitmproxy `.flow`; attribute and JS-string XSS not proven on a live sink.
- **Planner budget bug (found, not fixed; section 6 AI FinOps).** `StepBudget` only advances on an executed
  decision, so a model that keeps re-proposing an already-tried action/target can call the LLM far more than the
  budget implies (65+ calls observed in under a minute) — a real cost risk against a hosted model; not fixed here.
- **Unseen-target coverage (section 6, D-037):** only `clickjacking`/`cors` were target-agnostic before this
  task; 4 engines needed injectable parameters to generalize, and 3 (`bola`, `param_tampering`, `workflow_bypass`)
  still can't honestly run on DVWA — it has no business-logic surface to test them against.
- **Lessons:** (1) a value copied from a spec's example (VIN, pincode) failed live; verify against the running
  target, and say so in the evidence. (2) Naming the gating limit of the chain early avoided overclaiming.
  (3) Small PRs with live proof each (three Red PRs in one evening) were easier to review than one large one.

## 9. Division of work and AI-assistance disclosure

Red tasks Y-02 to Y-12, Y-15 and Y-16 are owned by Yassin and `Completed` in `pm/tasks/10_yassin_red.yaml`
(Y-13 report and video and Y-14 rehearsals are still open).

The figures below cover the **whole team project** (Red, Blue and GRC), not only Red. They are from
`pm/PROGRESS.md` on 25 December 2026. Only `Completed` P0 and P1 tasks count, and effort hours are estimates. Work in
progress or in review counts as zero. "Code on `main`" is from the authors in the git history of `main`.

| Member | Code on `main` (git history) | Tasks completed / owned | Effort completed / planned | Progress | Share of completed effort |
|---|---|---|---|---|---|
| Yassin Bassam | Red agent (`services/red`), shared contracts | 14 / 21 | 74 h / 95 h | 78% | 38.9% |
| Omar Sameh | Attack runner (`lab/attack_runner`), lab run data, detection rules, LLM triage, incident manager, policy gate and virtual patch (`services/blue`), Windows lab scripts | 7 / 13 | 32 h / 74 h | 43% | 16.8% |
| Ganna Mokhtar | ML pipeline (`services/ml`), LLM client (`libs/triad_common`), GRC knowledge base and optimizer, mocks | 4 / 15 | 15 h / 77 h | 19% | 7.9% |
| Hamza Ahmed | Log normalizers and SOAR (`services/blue`), log collectors, Docker Compose, console | 8 / 14 | 50 h / 78 h | 64% | 26.3% |
| Ahmed Mohammed | GRC platform (`services/grc`), GRC console pages | 4 / 13 | 19 h / 78 h | 24% | 10.0% |

Shares are rounded, so they add to 99.9%.

**Supporting work for Red.** Hamza: the Compose base and isolation (H-02), the setup guide (H-09), fixes to the Red
image and LLM usage log, and one change in the blind SQL injection module. Ganna: local LLM serving and model
benchmark (G-01), the shared LLM client and the mock peers (G-02). Ahmed: the GRC API that receives the findings, and
shared contracts.

**Omar.** Omar did not write any Red module, and has confirmed this: the git history of `main` shows no Omar commit
under `services/red`. Omar's work is in CNC 411, on `main`: the attack runner, the detection rules (#179), LLM triage
(#180), the policy and human approval gate, the incident manager with its GRC export (#181), the virtual patch and the
lab build (with Hamza). The tasks for #179 to #181 (O-03, O-04, O-06) are still `In Review`, so the table does not
count them yet.

**AI assistance.** AI assistance (Claude Code, Claude Opus/Sonnet) was used throughout for code scaffolding, test writing, evidence documentation and this report. The repository owner decided the merges to main. Review varied: some pull requests were reviewed by another member, including GitHub approvals and change requests, while others had only their author's and AI-assisted checks, including 25 that Claude Code merged on 25 December at the owner's instruction. Every team member can explain and defend the code attributed to them in section 9's table, including the lines an AI model drafted.

The planner LLM in the product is a local Ollama model and gets only lab data.
