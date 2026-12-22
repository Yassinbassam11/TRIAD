# blue/gate — policy gate and explanation object (O-05)

Owner: Omar. Requirements: SRS M06-03 (explanation), M07-02 (tiered autonomy), M07-03 (never-block list).

## What is built (part 1)

- `policy.py`: `decide(proposal, config, extra_protected)` returns `auto`, `approval` or `deny` with a reason.
  The order of the checks is in the module docstring. Short version:
  - the SOAR guard (`blue/soar/base.py`: never-block list, GRC protected assets, lab networks) runs first: refused = `deny`;
  - no valid explanation = `deny`;
  - only `block_ip` on a Tier 3/4 asset, for an IP in `GATE_AUTO_BLOCK_SOURCES`, with confidence >=
    `GATE_MIN_CONFIDENCE_BLOCK_IP` (0.80) and the context not stale, is `auto`; the block expires after 30 minutes;
  - everything else is `approval`: Tier 1/2, unknown tier, stale context, low confidence, `isolate_host`,
    `disable_account`.
- Confidence = the higher of the rule's fixed confidence (O-03) and the ML score (G-04). LLM triage (O-04) is never an
  input, so the model cannot make an action automatic.
- `explanation.py`: builds the incident `explanation` object and checks it against `contracts/schemas/incident.schema.json`.
- A `deny` cannot be approved by a human. Disabling one account on DC01 is not a deny (the guard allows it), it waits
  for approval.

## The service `blue-gate` (part 2)

`blue/gate/api.py`, compose service `blue-gate`, `http://blue-gate:8000`, no host port. Decisions are stored in
`blue.decisions` (`store.py`); actions go to `blue-soar` (`soar_client.py`, [SOAR_API.md](../../../../docs/blue/SOAR_API.md)).

| Endpoint | Caller | Key in `X-TRIAD-Key` |
|---|---|---|
| `POST /internal/v1/proposals` | Blue's own services (O-03, O-06) | `BLUE_API_KEY` |
| `GET /api/v1/approvals?status=pending` | console (O-08) | `BLUE_CONSOLE_KEY` |
| `POST /api/v1/approvals/{decision_id}` | console (O-08) | `BLUE_CONSOLE_KEY` |

Two keys on purpose: the code that raises an alert can never approve its own action. The service does not start if the
keys are equal.

**Order for every action:** store the decision, write `common.audit_log` (`gate.auto`, `gate.approved`,
`gate.rejected`), then call blue-soar. Without the audit entry nothing is sent. If the action was then not sent, a
`gate.not_sent` entry follows.

**When blue-soar fails:**

| Case | What the gate does |
|---|---|
| Not reachable, or it refused the request (401, 422, 503) | No device was touched. The decision is pending (again), also if it was automatic; an analyst who clicked gets `503` |
| Sent, but no usable answer | `containment_status: "unknown"`. Never sent again by itself: check `blue.soar_actions` |

No fresh asset list from GRC means nothing is automatic. One action on one incident is one card in the queue.

### `POST /internal/v1/proposals`

```json
{"kind": "block_ip", "target": "10.10.30.50", "asset_id": "AST-DC01", "asset_tier": 1, "stale_context": false,
 "rule_confidence": 0.85, "ml_score": null, "incident_id": "INC-EXR-20261220-NET01-01",
 "explanation": {"summary": "...", "evidence_event_ids": ["EVT-0001"], "rule_id": "WIN-SPRAY-001",
                 "provenance": "deterministic"}}
```

The answer has `decision_id`, `decision` (`auto`, `approval`, `deny`), `reason`, `confidence`, the incident's `gate`
and `approval` objects, and `action_id`, `containment_status`, `containment_detail`. If `stale_context` is left out it
counts as true, so nothing is automatic.

## Approval API for the console (O-08)

### `GET /api/v1/approvals?status=pending`

Blue internal (console -> Blue), not a cross-subsystem contract.

```json
[
  {
    "decision_id": "DEC-3f2a9c1b7e44",
    "incident_id": "INC-EXR-20261220-NET01-01",
    "proposed_action": "block_ip",
    "target": "10.10.30.50",
    "asset_id": "AST-DC01",
    "asset_tier": 1,
    "confidence": 0.85,
    "reason": "asset tier 1 needs a human (only Tier 3/4 can be automatic)",
    "stale_context": false,
    "explanation": {
      "summary": "Password spraying against 12 accounts from 10.10.30.50 in 2 minutes",
      "evidence_event_ids": ["EVT-0001", "EVT-0002"],
      "rule_id": "WIN-SPRAY-001",
      "provenance": "deterministic"
    },
    "created_at": "2026-12-20T10:03:12.120Z"
  }
]
```

Each item also has `decided_by`, `decided_at`, `action_id`, `containment_status` and `containment_detail`. `status` can
be `pending`, `approved`, `rejected`, `auto` or `denied`. Oldest first.

### `POST /api/v1/approvals/{decision_id}` (CONTRACTS.md, API row "approvals")

Request:

```json
{"approver": "soc.analyst1", "decision": "approved", "comment": "Attacker confirmed in the run log"}
```

Headers besides the key: `X-TRIAD-Role: soc_analyst` and `X-TRIAD-User`, the same name as `approver`.
`decision` is `approved` or `rejected`. Answers:

- `200`: `{"decision_id": "...", "decision": "approved", "approved_by": "soc.analyst1",
  "approved_at": "2026-12-20T10:05:40.000Z", "action_id": "ACT-...", "containment_status": "contained",
  "containment_detail": "..."}`. **`approved` does not mean blocked:** read `containment_status` (`contained`,
  `dry_run`, `denied`, `failed_containment`, `unknown`; `null` when rejected).
- `401`: wrong key. `403`: wrong role, another user's name, or the decision is not pending. `404`: unknown ID.
- `503`: nothing was done and the decision is still pending.

## Open question

CONTRACTS.md names the field `approver`, `contracts/openapi.json` names it `approved_by`. The gate accepts both. Fixing
the difference needs a `contract-change` PR.
