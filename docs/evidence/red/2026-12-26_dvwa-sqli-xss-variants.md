# SQLi and XSS variant modules against DVWA, live (2026-12-26)

## What this is

Six new, standalone attack modules in `services/red/red/domains/web/`: three SQL injection
variants (error-based, union-based, time-based blind) and three XSS variants (reflected,
stored, DOM-based). All six target DVWA (`vulnerables/web-dvwa`), which was already in the lab
from the 2026-12-24 unseen-target work. **None of these are wired into
`red/planner/actions.py`'s registry** — that file is untouched by this work, per the task's own
instruction. They are reachable only by importing the module directly, same as a test does.

A seventh file, `red/domains/web/dvwa_auth.py`, is shared plumbing: DVWA needs a login and a
security-level change before any vulnerable page is reachable, and all six modules need that
same dance, so it lives in one place rather than six copies (mirrors `juice_auth.py`'s role).

## Why DVWA, not Juice Shop or crAPI

Checked first, before writing any module:

- Juice Shop's SQLite backend has no `SLEEP()` function at all (already documented in
  `sqli_blind.py`'s own docstring) — no genuine time-based blind SQLi target exists there.
- crAPI is a modern JSON API with no classic HTML form/page surface for error-based or
  union-based SQLi, or for reflected/stored/DOM XSS in the traditional sense this task asked
  for (`crAPI` was not probed further once DVWA's own documented vulnerability pages — `sqli`,
  `xss_r`, `xss_s`, `xss_d` — already covered all six variants with pages built for exactly
  this purpose).
- DVWA ships a MariaDB backend (`SLEEP()` works) and a dedicated page per variant, so all six
  were checked by hand with `curl`/`docker run curlimages/curl` against the real container
  before any module was written — see each module's own docstring for the exact confirmation.

## Running these live (DVWA has no published host port)

Per `docs/evidence/red/2026-12-24_unseen-target-dvwa.md`'s own finding, DVWA is reachable only
from inside a container on `lab_targets` — not from the host, and not via
`host.docker.internal` either (confirmed: that address resolves outside the allowlist, so the
scope guard correctly refuses it; this is by design, not a bug, and the allowlist was not
touched). The method used here, repeatable for a future run:

```
docker compose --profile targets up -d --wait          # juice-shop, dvwa, crapi, oob-listener, ...
docker compose --profile red build red-api             # only if requirements.txt changed; it did not here

docker run -d --name red-lab-runner --user root \
    -v <repo>/services/red/red:/app/red -v <repo>/services/red/tests:/app/tests \
    -e TRIAD_LAB=1 --entrypoint sleep triad-red-api:latest infinity
docker exec red-lab-runner pip install -q pytest        # the published image has no test deps
docker network connect triad_lab_targets red-lab-runner  # pip install needs internet first,
                                                           # lab_targets is "internal: true"
docker exec -e TRIAD_LAB=1 red-lab-runner python -m pytest tests/test_<name>_lab.py -m lab -v -s
```

The browser-based checks (stored, DOM) also need the lab-internal OOB listener address
(`http://172.30.0.50:8080`), not the host-published one (`red.lab.OOB_LISTENER`) — the scoped
browser's requests are re-sent by this same container process, not by Chromium's own network
stack (see `xss_callback.py`'s own docstring), so they go wherever this process can reach.

## Real, honest results — all six verified live

```
test_sqli_error_based_lab.py::test_error_based_probe_finds_the_real_sqli_on_dvwa        PASSED
  verdict=verified title='Error-based SQL injection in the id parameter'

test_sqli_union_based_lab.py::test_union_based_probe_finds_the_real_sqli_on_dvwa         PASSED
  verdict=verified observed: true=6 false=1   (six real rows dumped vs one)

test_sqli_time_blind_lab.py::test_time_blind_probe_finds_the_real_sqli_on_dvwa           PASSED
  verdict=verified observed: true=(200,92) false=(200,89);
    timing[verified]: baseline_median=3ms injected_median=2006ms

test_xss_reflected_lab.py::test_reflected_probe_finds_the_real_xss_on_dvwa               PASSED
  verdict=verified title='Reflected XSS: input echoed back unescaped in the page'

test_xss_stored_lab.py::test_stored_probe_finds_the_real_persistent_xss_on_dvwa          PASSED
  verdict=verified title='Stored XSS in the guestbook message persists and runs on later
    page loads'   (passed on the first try)

test_xss_dom_lab.py::test_dom_probe_finds_the_real_dom_xss_on_dvwa                       PASSED
  verdict=verified title='DOM-based XSS: a client-side script writes location.href
    unescaped'   (passed only after the fix below — reported plainly, not hidden)
```

## The one real bug found live, and how it was fixed (not hidden)

The first version of `xss_dom.py`'s payload failed live, and the failure itself is reported
here rather than quietly patched around. DVWA's DOM-XSS page's own client-side code is:

```js
var lang = document.location.href.substring(document.location.href.indexOf("default=")+8);
document.write("<option value='" + lang + "'>" + decodeURI(lang) + "</option>");
```

`lang` is used twice: raw inside the attribute (never decoded, so percent-encoded junk there is
harmless and un-exploitable), and through `decodeURI(lang)` as the visible text — the only
place an injection can land. The first payload version closed the option tag with `'>` and
then `<script>new Image().src='...'</script>`, percent-encoded with Python's `quote()`. It
failed with a real, observed browser `pageerror`: `Failed to execute 'write' on 'Document':
Invalid or unexpected token`.

Debugged by hand (not guessed) with a throwaway script that attached `page.on("pageerror", ...)`
and dumped the live `<select>`'s `innerHTML` after the browser actually ran the page. The
dumped DOM showed the real cause: JavaScript's `decodeURI` (unlike `decodeURIComponent`)
deliberately leaves `: / ? & = + $ , ; @ #` percent-encoded even when asked to decode, exactly
so a decoded URI string stays syntactically a URI. Every `=` in the payload (`src='...'`,
`onerror="..."`) survived as a literal `%3D` in the text DVWA wrote into the DOM — the injected
markup landed as garbled attribute names like `src%3dx`, never as real HTML/JS.

**The fix:** use the classic, well-known DVWA low-security DOM-XSS payload shape
(`English</option></select><script>...</script>`), sent **unescaped** in the URL (not through
`quote()`), and a beacon with no `=` sign at all (`fetch(...)`, a plain call, not an assignment,
since `decodeURI` would otherwise mangle one). `<` and `>` are *not* in `decodeURI`'s reserved
set, so Chromium's own `%3C`/`%3E` URL-bar encoding (confirmed separately: Chromium auto-encodes
only `<`/`>` on `page.goto`, nothing else in this payload) round-trips back to real tags once
`decodeURI` runs. Re-run after the fix: `VERIFIED`, listener hit confirmed (see the module's own
docstring and `test_xss_dom.py`'s updated unit tests for the full detail).

## Local checks (after this work)

```
python -m ruff check .                 -> All checks passed!
python scripts/validate_contracts.py   -> 7 schemas checked. Problems: 0
python -m pytest -m "unit or contract" -> see CHANGELOG.md / the PR body for the exact count
```
