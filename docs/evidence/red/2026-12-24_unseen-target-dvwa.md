# Unseen-target test: DVWA against Red's existing generic engines (2026-12-24)

## Purpose

A one-off demo for the CNC 418 defense: can Red's existing, **generic** (not chain-specific)
web attack engines run unmodified against a lab target they were never written for or tested
against? DVWA (`vulnerables/web-dvwa`, Docker Hub) was added to the lab as that unseen target.
Nothing in `services/red/red/**` was changed for this. Where an engine failed unmodified, that
is reported as the honest result, not patched around.

## What was added

`docker-compose.yml`: one new service, `dvwa` (`vulnerables/web-dvwa:latest`), profile
`targets` (same as the other lab targets), on `lab_targets` with the static address
`172.30.0.60` (free; the allowlist's `172.30.0.0/24` already covers it, so
`services/red/red/scope.py` needed no change). No host port is published — see "Why DVWA has
no published port" below; this is a deviation from the task's original ask and is called out
explicitly, with the reasoning, so it can be reviewed.

Brought up on its own, without touching any already-running container:

```
docker compose --profile targets up -d --wait dvwa
```

```
 Container triad-dvwa-1 Recreate
 Container triad-dvwa-1 Recreated
 Container triad-dvwa-1 Starting
 Container triad-dvwa-1 Started
 Container triad-dvwa-1 Waiting
 Container triad-dvwa-1 Healthy
```

`docker ps` right after, confirming all 16 pre-existing lab containers kept their original
"Up ... minutes" uptime (none was recreated) and `triad-dvwa-1` is the only new one:

```
triad-dvwa-1            Up 14 seconds (healthy)
triad-grc-api-1         Up 30 minutes (healthy)
triad-proxy-forwarder-1 Up 31 minutes
triad-postgres-1        Up 30 minutes (healthy)
triad-proxy-1           Up 30 minutes (healthy)
triad-crapi-web-1       Up 30 minutes (healthy)
triad-crapi-workshop-1  Up 30 minutes (healthy)
triad-crapi-community-1 Up 31 minutes (healthy)
triad-crapi-identity-1  Up 31 minutes (healthy)
triad-mailhog-1         Up 31 minutes (healthy)
triad-assist-llm-1      Up 31 minutes (healthy)
triad-postgresdb-1      Up 31 minutes (healthy)
triad-mongodb-1         Up 31 minutes (healthy)
triad-oob-listener-1    Up 31 minutes (healthy)
triad-juice-shop-1      Up 31 minutes (healthy)
triad-crapi-gateway-1   Up 31 minutes (healthy)
triad-ollama-1          Up 31 minutes (healthy)
```

## Why DVWA has no published host port (deviation from the original ask)

The task asked for DVWA's port to be "published on 127.0.0.1 only (pick a free host port)".
I first did exactly that (`ports: ["127.0.0.1:8090:80"]`), but it silently did not work:
`docker inspect triad-dvwa-1 --format '{{json .NetworkSettings.Ports}}'` showed `{"80/tcp":[]}`
(no live binding), and neither `curl http://127.0.0.1:8090/` from this machine nor
`Test-NetConnection -ComputerName 127.0.0.1 -Port 8090` from PowerShell could reach it
(`TcpTestSucceeded: False`), even though `HostConfig.PortBindings` listed the mapping.

The cause is in this repo's own network design, stated in `docker-compose.yml` itself:
`lab_targets` is `internal: true` ("NO internet access for targets (418 §6)"), and Docker
cannot forward a host port into a container that is *only* on an internal network — which is
exactly why the `proxy` service is the one container also joined to the separate
`targets_edge` bridge network, with the comment "proxy only, so its ports can be published on
127.0.0.1". Adding `targets_edge` to `dvwa` as well would have made the `127.0.0.1:8090`
mapping work, but it would also have given this one vulnerable-by-design container an
outbound route off `lab_targets`, for no reason but my own convenience in reaching it from the
host — i.e. it would have weakened the "no internet access for targets" rule for a target the
task itself calls a one-off probe, not a permanent fixture. I did not make that change.
`docker-compose.yml`'s `dvwa` block documents this trade-off inline.

Instead, DVWA is reachable the same way every other lab target already is from Red's own
code: over the internal `172.30.0.0/24` network. Red's attack engines run inside the
`red-api`/`triad-red-api` image, which already sits on `lab_targets` (`docker-compose.yml`:
`networks: [platform, lab_targets]`), so pointing an engine at `http://172.30.0.60` needs
nothing published on the host. If a host-published port is wanted later for manual poking
(e.g. a browser), the honest fix is to add `dvwa` to `targets_edge` as a deliberate decision,
not as a side effect of this test, and to say so in a PR of its own.

## Step 4: generic vs. chain/target-specific Red web engines

Read `services/red/red/domains/web/*.py`. "Generic" here means: `run()` takes `base_url` (and,
where relevant, `path`) as a parameter with no required knowledge of one specific target's API
shape, auth flow or UI route — it can be pointed at any HTTP(S) origin as-is.

| Module | `run()` signature (abridged) | Generic? |
|---|---|---|
| `clickjacking.py` | `run(http, *, base_url=JUICE_SHOP, path="/")` | **Yes** — just a `GET` + response-header check |
| `cors.py` | `run(http, *, base_url=JUICE_SHOP, path="/rest/user/whoami")` | **Yes** for the check itself (default `path` is Juice Shop's API, but it is an overridable parameter) |
| `sqli_blind.py` | `run(http, *, base_url=JUICE_SHOP, timing_sampler=None)` | No — `LOGIN_PATH` and the JSON login body it POSTs are Juice Shop's own `/rest/user/login` API shape, hard-coded inside the module |
| `session.py` (`run`, fixation) | `run(new_http, *, base_url=JUICE_SHOP, cookie_name, cookie_path, protected_path, login=_juice_login, email=None)` | Partly — parameterized, but its default `login` callback and `protected_path` are Juice Shop's; needs a target-specific `login` function supplied to run elsewhere |
| `bola.py` | `run(http, *, base_url=JUICE_SHOP, attacker_email=None, victim_email=None)` | No — calls Juice Shop's own `register`/login/basket REST API internally |
| `param_tampering.py` | `run(http, *, base_url=JUICE_SHOP, email=None, ...)` | No — same Juice Shop register/basket API |
| `workflow_bypass.py` | `run(http, *, base_url=JUICE_SHOP, email=None)` | No — Juice Shop checkout business logic |
| `xss_callback.py` | builders + browser `run` | No — `SEARCH_PATH` is Juice Shop's Angular `/#/search` route and its DOM sink |
| `ssrf_oob.py` | `run(...)` | No — uses `juice_auth.register_and_login` and Juice Shop's documented `/profile/image/url` |
| `juice_auth.py` | helpers only | No — Juice Shop auth by name |
| `token_checks.py` | `run(http, *, base_url=CRAPI)` | No — four checks against crAPI's documented OpenAPI paths |
| `vehicle_bola.py` | `run(...)` | No — crAPI vehicle API, named `chain step 2` |
| `chain_leaked_token_bola_admin.py` | `run(http, *, base_url)` (no default) | No — an explicit multi-step chain across crAPI's own API |
| `insecure_output.py`, `prompt_injection.py`, `llm_extraction.py` | `run(chat, http, *, base_url=None)` | No — all three target the HorusMart Assistant chatbot specifically (LLM domain, not a generic web check) |

This matches what the project's own history already says: the Y-09 planner's evidence log
(`docs/evidence/red/2026-12-10_autonomous-session-log.md`, 16:35 entry) independently notes
that `cors` and `clickjacking` are "the only two existing Red engines with a uniform
`run(http, *, base_url, path)` signature". `sqli_blind` was tried here anyway, as the task
asked, specifically to show *why* a generic-looking `base_url` parameter is not the same thing
as a generic engine.

## Step 5: running the unmodified engines against DVWA

A one-off script (not part of `services/red/**`, kept outside the repo in a scratch folder)
imports `red.domains.web.clickjacking`, `red.domains.web.cors` and `red.domains.web.sqli_blind`
unchanged and calls their existing `run()` functions with `base_url="http://172.30.0.60"`. It
runs inside the project's own `triad-red-api` image (built from the unmodified
`services/red/Dockerfile`) attached to the `triad_lab_targets` network, so it goes through the
exact same `HttpTool`/`ScopeGuard` code path a real Red run would:

```
docker compose --profile red build red-api
docker run --rm --network triad_lab_targets \
    -v "<scratch-dir>:/probe:ro" --entrypoint python triad-red-api:latest /probe/probe.py
```

### clickjacking — worked unmodified, VERIFIED

```
clickjacking.run() -> VerifiedFinding(
  candidate=Candidate(domain='web_session',
    title='Page can be framed by another site (clickjacking)', cwe_id='CWE-1021',
    stride_category='Tampering', mitre_technique_id='T1190',
    target='http://172.30.0.60/login.php', severity='low'),
  verdict=<Verdict.VERIFIED: 'verified'>,
  proof=Proof(oracle='framing_headers',
    expected='a 200 HTML page with no frame-ancestors or X-Frame-Options that blocks other sites',
    observed="status=200 content-type='text/html;charset=utf-8' x-frame-options='' content-security-policy=''",
    requests=[{'method': 'GET', 'path': '/login.php'}]))
```

**Real, honest result:** the generic engine, unchanged, pointed at `base_url="http://172.30.0.60"`,
`path="/login.php"`, verified a real finding on DVWA — it ships with no `X-Frame-Options` and no
`frame-ancestors` CSP, so its login page can be framed. No DVWA-specific code was added; only
`base_url`/`path`, which the function already took as parameters.

### cors — worked unmodified, correctly REJECTED (no finding, because DVWA is not vulnerable to this check)

```
cors.run() -> None
  verdict: Verdict.REJECTED | observed: allow-origin=None allow-credentials=None
  response status: 200 | Access-Control-Allow-Origin: None
```

**Real, honest result:** the engine ran unmodified against DVWA (with `path` overridden to
`/login.php`, since the default `/rest/user/whoami` is Juice Shop's own API route and does not
exist on DVWA — `path` is already a parameter the module exposes, so this is still "unmodified
engine, different target", not a code change). DVWA simply sends no
`Access-Control-Allow-Origin` header at all here, so the oracle correctly judges `REJECTED`:
the engine worked correctly, there is just nothing to find on this page. This is a true
negative, not a bug and not a fabricated finding — exactly what `export_gate.keep()` is for.

### sqli_blind — did NOT work unmodified: needs a login step the engine does not have

```
sqli_blind.run() -> None
  POST /rest/user/login on DVWA -> status: 404
  body (first 300 chars): <!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN"> <html><head>
    <title>404 Not Found</title> </head><body> <h1>Not Found</h1>
    <p>The requested URL /rest/user/login was not found on this server.</p> <hr>
    <address>Apache/2.4.25 (Debian) Server at 172.30.0.60 Port 80</address> </body></html>
  GET /login.php on DVWA -> status: 200 | has 'user_token' field: True
```

**Real, honest result — reported plainly, not patched around.** `sqli_blind.run()`'s
`base_url` is a parameter, so it is "generic" in that narrow sense, but its hard-coded
`LOGIN_PATH` (`/rest/user/login`) and JSON request body (`{"email": ..., "password": ...}`)
are Juice Shop's own REST API shape. DVWA has no such path — the real login form is a
classic HTML `POST /login.php` with `username`/`password` fields (confirmed by fetching the
actual form):

```html
<input type="text" class="loginInput" size="20" name="username">
<input type="password" class="loginInput" AUTOCOMPLETE="off" size="20" name="password">
<input type="submit" value="Login" name="Login">
<input type='hidden' name='user_token' value='bf17fdb12d2681bce4e845cc367051a9' />
```

DVWA also needs a one-time `setup.php` step (create/reset the database) and a CSRF
`user_token` resubmitted with the login form — neither of which `sqli_blind.py` has any code
for. The engine's `run()` returned `None` because its login attempt 404'd, not because it
checked DVWA's real SQLi page (`vulnerabilities/sqli/`) at all. **This counts as the engine
not working unmodified against this unseen target**, for the plain reason the task anticipated:
it needs a login/setup step it does not handle. No DVWA-specific login code was added to
`sqli_blind.py` or anywhere else in `services/red/**` to make it pass — that would have been
exactly the thing the task rules out.

## Honest summary for the CNC 418 defense

- Of Red's web attack engines, only **two are genuinely generic** today: `clickjacking.py` and
  `cors.py` (confirmed independently by the Y-09 planner's own evidence log). Both were pointed
  at DVWA, an image Red had never seen before, with zero code changes.
- `clickjacking` found a real, verified issue on DVWA unmodified. `cors` ran correctly and
  correctly found nothing (DVWA does not have that particular misconfiguration on the page
  tested). Neither result was invented; both come from the oracle's real judgment on a real
  response.
- `sqli_blind`, despite taking a `base_url` parameter, is chain-specific to Juice Shop's JSON
  login API and does not work unmodified against DVWA's classic HTML login — it would need its
  own DVWA-aware login/setup code, which was deliberately not written here.
- Everything else in `services/red/red/domains/web/` is tied to Juice Shop, crAPI or the
  HorusMart chatbot's own API/business logic/UI route and was not expected to, and did not,
  apply to DVWA at all.

## What this is not

- Not a claim that Red's engines are mostly "unseen-target ready" — the opposite: only 2 of 16
  web modules qualify, and this was already known from the Y-09 planner's own scope note.
- Not a fix. `sqli_blind.py` (or any other engine) was not changed to make it pass against
  DVWA, per the task's rule.
- Not wired into `repeat_attacks.py` or the main attack chain. DVWA stays running in the lab
  (profile `targets`) as a standing demo target, but is not part of any exercise run.

## Local checks run

```
python -m ruff check .                 -> All checks passed!
python scripts/validate_contracts.py   -> 7 schemas checked. Problems: 0
python -m pytest -m "unit or contract" -> 2231 passed, 3 skipped, 46 deselected, 3 warnings, 2 errors in 91.63s
```

The 2 errors are both the already-known Windows-only teardown failure in
`services/grc/tests/test_ingest_docx.py` (`ValueError: the environment variable is longer than
32767 characters`), unrelated to this change — nothing in `services/red/**` or this PR's diff
touches that test or that service. No test failed.

## Follow-up (2026-12-24): a generic `login` parameter for `sqli_blind`, and why it still isn't enough for DVWA

The section above found that `sqli_blind.run()`'s `base_url` parameter did not make it
generic: its hard-coded `LOGIN_PATH` and JSON login body are Juice Shop's own API shape. This
follow-up generalizes *how `run()` logs in*, the same pattern `session.py` already uses for
its own fixation/hijack checks (`login=_juice_login`), and then checks, honestly, whether
that is enough to make `sqli_blind` work against DVWA.

### What changed

`services/red/red/domains/web/sqli_blind.py`: `run()` gained a `login: LoginAttempt =
_juice_login_attempt` parameter (`LoginAttempt = Callable[[HttpTool, str, str],
HttpResult]`), mirroring `session.py`'s `Login`/`LoginWithToken` pattern. `_juice_login_attempt`
is the exact same `POST base_url + LOGIN_PATH, json=_login(email)` call `run()` always made,
just pulled out into a named default. **Nothing about the actual SQLi judging changed**:
`judge_login`, `judge_login_error_based`, `_has_auth_token` and `_has_db_error` are untouched,
byte-for-byte. All 16 pre-existing tests in `test_sqli_blind.py`, `test_sqli_error_based.py`
and `test_oracles_sqli.py` pass unmodified after the refactor, and `repeat_attacks.py` and the
rest of `services/red/**` call `sqli_blind.run()` the same way as before (no `login` argument
passed, so the default applies) and needed no change.

Three new unit tests were added to `test_sqli_blind.py`, all against fake `login` callables
(no real network call): one proves `run()` calls the custom `login` with the exact
`(base_url, payload)` pairs for both the true and the false attempt, and judges whatever it
returns; one proves a `login` whose two responses look the same to `_has_auth_token` still
correctly rejects; one proves that with no `login` argument at all, `run()` still sends the
exact same JSON POST to Juice Shop's own path it always did.

A new file, `services/red/scripts/unseen_target_dvwa_login.py` (outside
`services/red/red/domains/web/`, as asked — alongside `repeat_attacks.py` and
`export_chain_to_grc.py`, the project's other standalone Red scripts, since this is a one-off
unseen-target adapter, not a wired-in lab target), implements:

- `ensure_db(http, base_url)`: DVWA needs its database created once (`POST /setup.php`,
  `create_db=Create / Reset Database`, with the page's own CSRF `user_token`) before login
  works at all; idempotent (does nothing if `setup.php` already reports it is done).
- `dvwa_login_attempt(http, base_url, payload)`: the actual `LoginAttempt` passed to `run()`.
  Fetches a fresh CSRF `user_token` from `GET /login.php` (DVWA issues a new one per request),
  then `POST`s `username=<payload>, password="x", user_token=<token>, Login=Login` — DVWA's
  real HTML form, injecting the same one field (`username`, DVWA's equivalent of Juice Shop's
  `email`) that `sqli_blind.py` always only injects.

### Running it, and the real result

```
docker compose --profile red build red-api
docker run --rm --network triad_lab_targets --entrypoint python \
    triad-red-api:latest scripts/unseen_target_dvwa_login.py
```

```
Step 1: ensure DVWA's database exists

Step 2: sqli_blind.run(), core unchanged, login=dvwa_login_attempt
  run() -> None

Step 3 (control): does ANY signal tell a REAL login success from a REAL failure on DVWA,
independent of whether the SQLi payload itself bypasses anything?
  real success (admin/password): status=302 location=index.php 'authentication' in body: False
  real failure (admin/wrong): status=302 location=login.php 'authentication' in body: False
  judge_login(real success, real failure) -> Verdict.REJECTED | observed: true=False false=False
  (the only real difference is the Location header -- index.php vs login.php -- which
   _has_auth_token never looks at, because it only checks for the literal word
   'authentication' in the body, a detail of Juice Shop's JSON reply)
```

**Honest result: the login adapter itself worked** (database created, CSRF token fetched and
resubmitted each attempt, cookies kept across the session, form posted correctly) — but
`sqli_blind.run()` still returns `None` against DVWA, and the SQLi payload bypass
(`' OR 1=1--` in `username`) did not work on this DVWA image either: both the true- and
false-condition attempts redirected back to `login.php` (neither logged in).

**This is reported plainly, not patched around, and it is not only about the payload.** Step
3's control shows the deeper reason the generalized engine still cannot work here, with no
SQLi involved at all: a genuinely successful login (`admin`/`password`, DVWA's own documented
default account, which does log in — `Location: index.php`) and a genuinely failed one
(`admin`/wrong password — `Location: login.php`) are **still judged identical** by
`judge_login`, because `_has_auth_token` only checks for the literal word `"authentication"`
in the response body — a detail of Juice Shop's JSON reply shape, not a general "did this
login work" signal. DVWA's login never puts that word anywhere in its response; the real
difference is in the `Location` header, which the signal never looks at.

Fixing that would mean changing `_has_auth_token` (or `judge_login`'s `signal=`), which is
exactly the SQLi engine's own detection logic — out of scope for this refactor by the task's
own rule, so it was not touched. **The honest conclusion:** a `login` parameter makes the
*request* side of `sqli_blind` portable, as `session.py`'s pattern intends, but the engine's
*judging* side is still hard-wired to one target's response wording, and that is a separate,
larger piece of work (a pluggable `signal=`, already a parameter on `BooleanDiffOracle` itself
— see `services/red/red/verify/oracles/boolean_diff.py` — just not yet threaded through
`sqli_blind.run()`) than this task asked for.

### Local checks (after this follow-up)

```
python -m ruff check .                 -> All checks passed!
python scripts/validate_contracts.py   -> 7 schemas checked. Problems: 0
python -m pytest -m "unit or contract" -> all existing tests + 3 new ones pass (same 2 known,
                                           unrelated test_ingest_docx.py teardown errors as above)
```
