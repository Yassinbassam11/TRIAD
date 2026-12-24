# H-13: approval through n8n, tested live (24 December 2026)

Services host, Compose project `triadn8n` with empty volumes, profiles `grc`, `blue` and `n8n`; n8n 3.7.5. Synthetic
proposals (`block_ip`, asset AST-DC01, tier 1) posted to `blue-gate`. **Dry-run:** `SOAR_ALLOW_EXECUTE=false` and
placeholder OPNsense keys, so no device was touched. The timeout was set to 1.5 minutes for the test (default 10).

| Test | Result |
|---|---|
| Four tier 1 proposals | all `approval`; a form link for each on `http://127.0.0.1:8095` |
| Form without password / wrong password | 401 / 401 |
| Approve | gate: `approved` by `s.analyst`; blue-soar: `dry_run` |
| Reject | gate: `rejected` by `s.analyst` |
| No answer, n8n restarted while waiting | `rejected` by `approval-timeout` after 90 s |
| Answered on the SOC page's API first, then approved in the form | gate keeps `rejected`; the form's answer gets an error |
| HTML in the alert text (`<script>`) | shown as text |
| Approve in a real browser | "Form Submitted"; gate: `approved`, `dry_run` |
| Relay without the right key / n8n webhook from the host | 401 / 404 |
| From inside n8n: internet, blue-gate, grc-api, host | all blocked; only the relay answers |
| `common.audit_verify()` | 0 broken links |
| `preflight.py` | 20 passed, 0 failed, 3 skipped |

Unit tests: `services/blue/tests/test_approval_flow.py` (11 passed). Memory: n8n 0.4 to 0.7 GB, relay 40 MB.

**Found and fixed during the test**

- Switching off masquerading did not keep n8n off the internet on Docker Desktop. n8n is now on an internal network and
  the forms open through the relay.
- n8n's own page rules made the browser refuse to send the form. The relay sends stricter rules that allow only itself.

**Not tested:** an approval that changes a real device (that path is the gate's and blue-soar's, H-07 in the lab), and
n8n running next to the AI models.

## Again on `main` after the merge (24 December, afternoon)

`main` at `3e6a077`, built new, empty volumes, all services of the profiles `grc`, `blue` and `n8n` running together.
Dry-run again. One change was needed first: `grc-api` did not start in Docker (`IndexError` in `grc/bia/scenarios.py`),
so the test used `main` plus the one-line fix of branch `fix/419-grc-start-in-docker`.

| Test | Result |
|---|---|
| Approve / reject | gate: `approved` with `dry_run` / `rejected`, both by `s.analyst` |
| No answer, n8n restarted while waiting | `rejected` by `approval-timeout` after about 90 s |
| SOC page's API answered first, form later | gate keeps `rejected`; the form shows an error |
| No password, wrong password, wrong relay key / n8n webhook from the host | 401, 401, 401 / 404 |
| From inside n8n: internet, blue-gate, grc-api, host | all blocked; only the relay answers |
| `common.audit_verify()` | 0 broken links; one audit row for each of the 4 answers |

The answers were sent by a script to the real forms. The browser test above was not repeated: the flow and the relay did
not change.
