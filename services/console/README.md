# services/console - TRIAD console (Streamlit)

One app, four role workspaces, one shared audit log (H-11, SRS M01-06). Owner of the shell: Hamza.
Pages by owners: Red Operator and Admin (Hamza, H-11), SOC Analyst (Omar, O-08), CISO / Risk Owner (Ahmed, A-10),
trace view (Ganna, G-10).

```
services/console/
├── console/
│   ├── app.py            entry point: user picker, navigation with only the role's pages
│   ├── roles.py          synthetic users, roles, PAGES (which role may open which page)
│   ├── context.py        require(page) guard, record(action, ...) audit helper
│   ├── data.py           Red findings loader (schema-checked), GRC asset table, LLM routing
│   └── views/            home, red_operator, soc_analyst (O-08), ciso (A-10), admin
├── tests/test_console.py
├── Dockerfile            built by compose with extra contexts libs, red, contracts
└── requirements.txt
```

## Run

```bash
docker compose --profile blue up -d console     # also in the grc, red and all profiles
# open http://127.0.0.1:${CONSOLE_PORT:-8501}
```

Windows may reserve port 8501 (Hyper-V; `netsh int ipv4 show excludedportrange protocol=tcp`). Then set
`CONSOLE_PORT` in `.env` to a free port, for example 8650.

Settings (`.env`): `CONSOLE_DATABASE_URL` (role `console_svc`), `GRC_BASE_URL`, `LLM_*`, `CONSOLE_PORT`.
Red reports: Y-10 writes JSON findings and SARIF to `data/red-reports/`, mounted read-only as `/reports/red`.

## Roles

There is no real login in the lab. The sidebar picks a synthetic user; the role follows from the user
(`console/roles.py`). Each role sees Home and its own workspace only. The rule is enforced twice: the navigation lists
only allowed pages, and every page starts with `require("<page key>")`.

In the lab users pick their own identity, so this only demonstrates separation of duties.
Nobody may sign their own proposal, but one person can pick one CISO user to propose and the other to sign.

## Audit log

`common.audit_log` (created by `lab/postgres-init/03_audit_log.sh`) is shared by the console and the services:

- Append-only: every platform role may `INSERT` and `SELECT` only; a trigger refuses `UPDATE`, `DELETE` and
  `TRUNCATE` even for the admin role.
- The database sets the time and the hashes: `row_hash = sha256(prev_hash, time, actor, role, action, target,
  reason, details, source)`. `SELECT * FROM common.audit_verify()` returns one row per broken link (empty = intact);
  the Admin page has a button for it.
- Record before acting. A page writes the entry first and acts only if it was written:

```python
from console.context import record
if record("containment.approve", target=incident_id, reason=note, details={"ip": ip}, source="console/soc"):
    ...  # call Blue
```

Services use `triad_common.audit_log.AuditLog(url).record(...)` with their own database role.
Action names in use: `console.sign_in`, `red.report.download`, `audit.verify`, `containment.approve` /
`containment.reject` (O-08, also with `_failed` or `_unconfirmed`); planned: `red.run.start` (Y-10),
`risk.treatment_propose` and `risk.signoff` (A-10),
`containment.<action>` (Blue SOAR).

An existing database (created before H-11) needs the script once:
`docker compose exec -T postgres sh /docker-entrypoint-initdb.d/03_audit_log.sh` (safe to run again).

## Token use (Admin page, G-14)

Every service that calls an LLM writes its own usage file into the shared `llm-usage` volume
(`/var/log/triad/<service>.jsonl`, `docker-compose.yml`). The console reads every `*.jsonl` in the folder of its own
`LLM_USAGE_LOG` and shows one row per service and role: calls, errors, tokens, p50/p95 latency, budget stops and the
estimated equivalent API cost (prices from `triad_common/llm_prices.json`; real cost is 0 with local models). A
second table shows each role's budget per run (`LLM_BUDGET_*`, empty = unlimited) and the largest run so far. Only
counts and ID labels are shown, never prompt or answer text; any other text in a log line is shown as `?`. For per
run and unit numbers in the report: `python -m triad_common.llm_report --log <files> --count RUN_ID:unit=N`.

## Add a page (O-08, A-10)

1. Put the file in `console/views/` (not `pages/`, which Streamlit treats specially), starting with `require("<key>")`.
2. Add one `Page(...)` line to `PAGES` in `console/roles.py` with the roles that may open it.
3. Write every decision through `record(...)` before acting.

## SOC Analyst workspace (O-08)

`console/views/soc_analyst.py`, three tabs. Client and table rows: `console/blue_client.py`.

| Tab | Reads | Setting |
|---|---|---|
| Approval queue | policy gate (O-05): `GET /api/v1/approvals`, `POST /api/v1/approvals/{decision_id}` | `BLUE_BASE_URL` (default `http://blue-gate:8000`) |
| Alerts, and the evidence events | `blue-console-api`: `/internal/v1/alerts`, `/internal/v1/events` | `BLUE_CONSOLE_URL` (default `http://blue-console-api:8092`) |
| Triage brief of an alert (O-04) | `blue-console-api`: `/internal/v1/triage` | same |
| Containment log | `blue-console-api`: `/internal/v1/containment` | same |

- Both services get `BLUE_CONSOLE_KEY` in `X-TRIAD-Key`, plus `X-TRIAD-User` / `X-TRIAD-Role`.
- The analyst must write a reason. The audit entry (`containment.approve` / `containment.reject`) is written first; if
  that fails, nothing is sent to the gate.
- If the gate refuses, a second entry `..._failed` is written. If no answer arrives within 60 s, the entry is
  `..._unconfirmed` and the page says the action may still have been applied.
- Approved is not the same as blocked. The page is green only when the gate answers `contained`. `dry_run` is a warning;
  `denied`, `failed_containment` and an unknown result are errors with the gate's detail.
- A proposal whose explanation does not meet the contract (for example only a model score) can be rejected, not approved.
- The triage brief is advice. The table shows its verdict and who wrote it (`AI` or `rule text`); under a picked alert
  each sentence names the events it cites, or says that it cites none. The AI reads log text, which an attacker can
  write, so the page says it can be wrong. Without briefs the alerts are still shown.
- Alerts need the table `blue.detections` (O-03), the queue needs the gate's API (O-05 part 2). Until then each tab says
  what it is waiting for.

## CISO / Risk Owner workspace (A-10)

`console/views/ciso.py`, one tab per executive step: Assets and BIA, Risk register, Sign-off queue,
After-action review, Regulations, Optimizer. All data comes from GRC over HTTP (`console/grc_client.py`) with
`GRC_API_KEY` plus `X-TRIAD-User` / `X-TRIAD-Role`; GRC applies the rules (CISO only, not your own proposal). To sign, use two CISO users: `r.owner` proposes, `c.owner` signs (or the other way round).
A tab whose GRC endpoint is not deployed yet says which task it waits for. Sign-off and proposals write the console
audit entry first, then call GRC, which writes its own entry when it applies the change.
