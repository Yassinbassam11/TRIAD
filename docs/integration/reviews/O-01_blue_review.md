# O-01 contract review: Blue side (Omar), input to the Y-02 freeze

> Reviewer: Omar (Blue). Date: 2026-11-30, updated 2026-12-05 for the 5-week plan (D-022). Task: O-01, input to Y-02. Scope: `incident.schema.json` (Blue is the producer), `envelope.schema.json`, `finding.schema.json` (Blue is a consumer), `CONTRACTS.md`, `CONVENTIONS.md`.
> Branch: `feature/int-o01-blue-contract-review`. `python scripts/validate_contracts.py` passes (0 problems).

## A. Fixed in this branch (incident schema 0.1.0-draft → 0.2.0-draft)

All seven cases below were **accepted** by the 0.1.0 schema. Each one now has an invalid example that must fail.

| # | Problem in 0.1.0 | Why it matters | Fix | Invalid example |
|---|---|---|---|---|
| 1 | `indicators: []` or `features: []` satisfies the "rule_id / features / indicators" rule | An explanation with no reasoning passes, which is the exact thing 411 §3 forbids | `minItems: 1` on both arrays | `incident_empty_indicators.json` |
| 2 | `evidence_event_ids: [""]` accepted | Fake evidence passes the schema; the O-04 evidence-ID check would be the only guard | `minLength: 1` on items | `incident_blank_evidence_id.json` |
| 3 | `2026-12-15T12:02:50+02:00` accepted | CONVENTIONS says UTC + milliseconds + `Z`; mixed offsets break MTTD/MTTC maths | `pattern` on incident timestamps and `approval.approved_at`: UTC `Z` required, fraction optional (a peer's `…:50Z` still passes, D-010); our producers always emit milliseconds | `incident_non_utc_time.json` |
| 4 | `decision: "approved"` with no `approved_by` / `approved_at` | Bonus requires a clear record of human approvals; an anonymous approval is not auditable | `if decision ∈ {approved, rejected} then require approved_by, approved_at` | `incident_approval_no_approver.json` |
| 5 | `approval: {required: true}` with no decision | Cannot tell pending from forgotten | `if required = true then require decision` | `incident_approval_no_decision.json` |
| 6 | No `decision_id` in `approval`, but the API is `POST /api/v1/approvals/{decision_id}` | The approval in GRC's audit log cannot be linked to the incident | Optional `approval.decision_id` + `approval.proposed_action` | (valid example updated) |
| 7 | Policy-gate outcome and stale context are not representable | ARCHITECTURE §7.2 has three outcomes (auto / approval / deny) and H-08 needs a `stale` flag (cached profile when GRC is down); only "approval required yes/no" existed | Optional `gate {decision, reason, asset_tier, stale_context, profile_version}` | (valid example updated) |

Also: `status` enum now includes `false_positive` to match CONVENTIONS §5 ("any state can go to false_positive"), and optional `related_technique_ids[]` covers incidents that span techniques (e.g. spraying, then Kerberoasting).

All additions are **optional**, so peer pipelines that send only handout fields still validate (D-010). This is a minor version bump.

## B. Needs a decision at the contract review (not changed)

1. **Explanation is optional in the schema.** That is correct for peers (D-010), but our own Blue producer must never omit it. Proposal: `triad_common` producer check `require_explanation=True` for `source_system = "blue"`, plus a test in O-05.
2. **Uncorrelated incidents.** `exercise_run_id` is required (handout), but Blue can detect activity that no run caused (baseline noise, a real false positive). Proposal: reserved ID `EXR-<YYYYMMDD>-UNCORR`, with `mttd_sec: null`. GRC must not raise risk for UNCORR incidents tagged `false_positive`.
3. **Host-based attacks have no `X-Exercise-Run-ID`.** Kerberoasting, spraying, ARP poisoning and DNS tunneling do not go through the proxy. Proposal: my O-02 attack scripts write a scenario manifest `{run_id, technique, source_ip, target_asset, start, end}` that the O-06 incident manager uses for correlation and for `first_attack_event_at`.
4. **`containment.executed` and `approval.recorded` event types have no payload schema.** `validate_contracts.py` does not check their payloads, so anything passes. Proposal: either add two small schemas before v1.0.0 or remove the types from v1.0.0.
5. **Timestamps in `envelope` and `finding`** have the same `+02:00` problem as #3. Proposal: same pattern; owners Yassin (finding) and all three (envelope).

## C. Requests to Red (Yassin), as a Blue consumer of findings

1. **`verified_poc.requests[]` items are free objects.** O-07 must replay the PoC after a virtual patch. Proposal: each item requires `method` and `url`, optional `headers`, `body`, `identity` (which test account).
2. **Blue needs `source_ip` (or the Red egress IP) on a finding** to link it to proxy/WAF events when the run-ID header is stripped. Optional field is enough.

## D. O-01 check: incident fields in the task and in the handout

All nine fields that O-01 lists (`incident_id`, `exercise_run_id`, `target_asset`, `mitre_technique_id`,
`mttd_sec`, `mttc_sec`, `mttr_sec`, `containment_action`, `residual_status`) are in the schema's `required`
list, with the same names. This PR does not rename or remove any of them.


Incident and explanation fields cover every 411 requirement once A is merged and B.1 is enforced on the producer side:

| 411 requirement | Field |
|---|---|
| Explanation, not just confidence (§3) | `explanation` + anyOf rule + non-empty arrays |
| Confidence shown separately (§3) | `explanation.model_confidence` |
| Traceable, auditable response (§3, §4C) | `gate`, `approval` (with approver + decision_id) |
| MTTD / MTTC / MTTR to GRC (§4D, §5) | `mttd_sec`, `mttc_sec`, `mttr_sec` + raw timestamps |
| Containment + residual status (§5) | `containment_action`, `residual_status` |
| Virtual patch validated against Red PoC (§4D) | `virtual_patch_validation` |
| AI vs verified vs human (Bonus §3D) | `provenance` on explanation and narrative |

## E. What the 5-week plan (D-022) changes for this review

- The outbox is gone (plain REST + retry + duplicate check + dead-letter, H-08). Nothing in A depends on it.
- B.3 is now my own work: the attack scripts moved to me (O-02), so I will write the manifests myself.
- B.4 still stands: `containment.executed` and `approval.recorded` are still listed `event_type` values with no payload schema.
