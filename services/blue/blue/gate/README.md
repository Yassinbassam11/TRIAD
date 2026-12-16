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

## Approval API for the console (O-08)

Part 2 adds these endpoints to the Blue gate service. Until then, build the console page against the examples below.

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

### `POST /api/v1/approvals/{decision_id}` (CONTRACTS.md, API row "approvals")

Request:

```json
{"approver": "soc.analyst1", "decision": "approved", "comment": "Attacker confirmed in the run log"}
```

`decision` is `approved` or `rejected`. Answers:

- `200`: `{"decision_id": "...", "decision": "approved", "approved_by": "soc.analyst1",
  "approved_at": "2026-12-20T10:05:40.000Z", "action_id": "ACT-..."}`. `action_id` is `null` when rejected.
- `403`: the approver may not approve, or the decision is not pending (already answered, or it was a `deny`).

Open questions for part 2:

1. A wrong `decision_id` gives `404`, which CONTRACTS.md does not list (only `200 · 403`). Keep `404` as plain HTTP
   or add it with a `contract-change` PR?
2. Which key the console sends (`X-TRIAD-Key`) and how the approver name reaches Blue (H-11 roles).
