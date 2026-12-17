# blue-soar API (H-07): how the approval gate (O-05) asks for containment

`blue-soar` is the compose service that carries out containment (D-031). It runs the same guard, runner and log as
the CLI `python -m blue.soar`. The gate decides **whether** to act (tier, confidence, analyst approval); blue-soar
decides only whether the action is **safe**, then does it and proves it.

- **Address:** `http://blue-soar:8091`. It is reachable only from the compose platform network; no host port.
- **Key:** every `/soar/v1/...` call sends `X-SOAR-Key: <SOAR_API_KEY from .env>`. Wrong or missing gives 401; a
  service started without a key answers 503.
- **Two locks:** a device changes only when the request says `"execute": true` **and** the service runs with
  `SOAR_ALLOW_EXECUTE=true`. Otherwise the answer is a dry run (`"dry_run": true`) and nothing is sent.
- **A denial is an answer, not an error:** 200 with `"status": "denied"` and the reason, to show to the analyst.

## 1. Run an action

`POST /soar/v1/actions`

```json
{
  "kind": "block_ip",
  "target": "10.10.30.50",
  "adapter": "opnsense",
  "requested_by": "analyst.sara",
  "reason": "R-BRUTE-01 approved in APR-20261217-004",
  "incident_id": "INC-20261217-001",
  "execute": true
}
```

| Field | Rule |
|---|---|
| `kind` | `block_ip`, `isolate_host` or `disable_account` (the contract's containment actions) |
| `target` | an IP address, or an account name for `disable_account` |
| `adapter` | `opnsense`, `fortigate` (block_ip), `ad` (disable_account), `linux` (isolate_host); must be configured in `.env` |
| `requested_by` | `policy-gate` for an automatic decision, otherwise the approving analyst |
| `reason` | the rule, the approval ID or the analyst's note; stored with every step |
| `incident_id` | optional |
| `ttl_minutes` | optional; `block_ip` defaults to 30, then the expiry undoes it; others stay until rolled back; `0` = never |
| `execute` | default `false` = plan only |

Answer (200):

```json
{
  "action_id": "ACT-3f9a1c2b7d10",
  "status": "contained",
  "detail": "effect confirmed on the device",
  "dry_run": false,
  "protected_list": "fresh"
}
```

| `status` | Meaning | What the gate does |
|---|---|---|
| `dry_run` | planned, nothing sent | show the plan; ask again with `execute` after approval |
| `denied` | the guard refused: lab networks, never-block list, never-disable accounts, a GRC protected asset, or the GRC list was never loaded | show the reason; never retry the same action |
| `contained` | done and verified on the device | record it on the incident (O-06) |
| `failed_containment` | the device did not show the change, so blue-soar rolled it back | alert the analyst; residual risk does not go down (A-06) |

`protected_list` is `fresh`, `stale since <time>` (GRC down, last list used) or `none` (never loaded; no device is
changed then).

Errors: 401 or 503 (key), 422 (unknown kind or adapter, missing reason, bad `ttl_minutes`).

## 2. Roll back

`POST /soar/v1/actions/{action_id}/rollback` with `{"requested_by": "analyst.sara", "reason": "false positive"}`.

The answer has the same shape, with `"status": "rolled_back"` (or `"rollback_failed"`: check the device by hand). It
returns 409 if the action is not contained (it never was, it expired, or it was already rolled back).

## 3. Status

`GET /soar/v1/actions/{action_id}` gives `{"action_id": "...", "contained": true, "steps": [...]}`. The steps are the
`blue.soar_actions` rows (guard, plan, execute, verify, rollback), oldest first. 404 if unknown.

## 4. Health

`GET /healthz` (no key) gives `{"status": "ok", "adapters": ["ad", "linux", "opnsense"], "execute_enabled": false}`.

## What the gate must not expect from blue-soar

- **No decisions on tier or confidence:** that is O-05. blue-soar would contain a Tier 1 asset if the guard allows
  it, so the gate must ask for approval first.
- **No retries:** a `failed_containment` was already rolled back; asking again is a new decision.
