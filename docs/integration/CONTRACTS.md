# CONTRACTS.md — Shared API Contracts (v1.0.0)

> Status: **Frozen at 1.0.0** (D-025). Every change needs a `contract-change` PR approved by the Red, Blue and GRC owners.
> Machine-readable source: `contracts/schemas/*.schema.json`. Examples: `contracts/examples/valid|invalid/`. Check with `python scripts/validate_contracts.py`.

## 1. Rules

1. **Handout fields are required and keep their exact names.** Our additions are optional, so a peer team's pipeline can still talk to us (D-010).
2. **Tolerant reader.** Consumers ignore unknown fields. They accept a bare handout payload *or* an envelope. A bare payload is wrapped server-side with `source_system: "external"` and `provenance: "deterministic"`.
3. **Strict producer.** Our own producers always send the full envelope and validate before sending.
4. **Idempotency.** `event_id` (UUIDv4) is unique per event. Re-sending the same event is safe.
5. **Time.** All timestamps are UTC ISO 8601 with milliseconds and `Z` (e.g., `2026-12-15T10:02:03.120Z`).
6. **Versioning.** `schema_version` uses semantic versioning. Adding an optional field = minor; renaming/removing/making required = major (needs all-owner approval).

## 2. Endpoints

| Method + path | Owner | Body / response | Status codes |
|---|---|---|---|
| `GET /api/v1/assets/profile` (`?asset_id=` optional) | GRC | `asset_profile_response` | 200 |
| `POST /api/v1/findings` | GRC **and** Blue | envelope(`finding.verified` / `finding.updated`) or bare `finding` | 202 accepted · 202 duplicate · 422 invalid (dead-lettered) · 401 · 403 · 503 |
| `POST /api/v1/incidents` | GRC | envelope(`incident.opened` / `incident.updated`) or bare `incident` (read as `incident.opened` only) | 202 · 422 · 401 · 403 · 503 |
| `GET /api/v1/trace/{exercise_run_id}` | GRC | `trace` (nodes + links + provenance); **console only** | 200 · 401 · 403 · 404 |
| `GET /api/v1/audit/verify` | GRC | `{ok, broken_at}` | 200 |
| `POST /api/v1/approvals/{decision_id}` | Blue | `{approver, decision, comment}` | 200 · 403 · 404 |

Authentication: header `X-TRIAD-Key: <per-service key>` (from `.env`). In "peer mode" a separate key is issued to the visiting team.

- **401**: key missing or wrong. **403**: valid key, but that service may not call the endpoint (GRC takes findings only from Red and incidents only from Blue). Nothing is stored for either.
- **503** + `Retry-After`: the receiver cannot store the event now (for example its database is down). Keep the event and retry; with the same `event_id`, a retry that did get through is answered `duplicate`.
- **Retry rule (senders):** retry **only on 503** (or when no reply arrives), always with the **same `event_id`**, after `Retry-After` seconds. Never retry 401, 403 or 422: the same request would fail again. Updates (`finding.updated`, `incident.updated`) are de-duplicated by `event_id` only, so a retry with a new `event_id` would be stored twice.
- `GET /api/v1/trace/{exercise_run_id}`: only the GRC console's key (`GRC_API_KEY`) may read it. The Red and Blue keys get **403**: the trace holds Red's findings and Blue's detections, so either team reading it during a running exercise would see the other side's ground truth and spoil the exercise numbers (agreed with Blue, Omar, 2026-12-16). Access for Red or Blue after a run is closed would be a later minor change.
- `GET /api/v1/assets/profile`: the key is optional for now (the console does not send one yet).
- `POST /api/v1/approvals/{decision_id}`: **404** for an unknown `decision_id` (already in `contracts/openapi.json` since 2026-12-06; this line only brings the summary table in step with it — no behaviour change).
- **Bare incidents mean `incident.opened` only.** To update a known incident (`mttc_sec`, `mttr_sec`, `residual_status`), send an `incident.updated` envelope; a second bare incident with the same `incident_id` is a duplicate and changes nothing.

## 3. Envelope

| Field | Required | Meaning |
|---|---|---|
| `event_id` | ✔ | UUIDv4, idempotency key |
| `event_type` | ✔ | `asset_profile.published`, `finding.verified`, `finding.updated`, `incident.opened`, `incident.updated`, `containment.executed`, `approval.recorded`, `risk.updated`, `aar.generated` |
| `schema_version` | ✔ | e.g. `1.0.0` |
| `exercise_run_id` | – | Required in practice for findings and incidents (inside payload too). When present, it must equal the payload's `exercise_run_id`; GRC answers 422 (dead-lettered) if they differ |
| `source_system` | ✔ | `red`, `blue`, `grc`, `mock`, `external` |
| `event_time` | ✔ | When the event happened (producer clock) |
| `received_time` | – | Set by the consumer |
| `provenance` | ✔ | `ai_generated`, `deterministic`, `verified`, `human_approved` |
| `evidence_refs` | – | Paths/URIs of artifacts |
| `correlation` | – | `finding_id`, `incident_id`, `parent_event_id` |
| `payload` | ✔ | The business object below |

## 4. Asset profile (GRC → Red, Blue)

Required (handout): `asset_id`, `ip_or_url`, `criticality_tier` (1 = most critical … 4), `mtd_minutes`, `rpo_minutes`, `applicable_standards`.
Optional (TRIAD): `name`, `asset_type`, `business_service`, `owner_role`, `rto_minutes`, `wrt_minutes`, `backup_interval_minutes`, `protected` (never-block), `dependencies`, `data_categories`, `profile_version`, `valid_until`.

Who uses what:

| Field | Red uses it for | Blue uses it for |
|---|---|---|
| `criticality_tier`, `mtd_minutes` | Prioritizing targets (planner score) | Alert severity weighting; policy-gate tier |
| `applicable_standards` | Tagging findings with affected frameworks | Incident context for GRC |
| `protected` | — | Never-block list |
| `valid_until` | Stale-context detection | Stale-context detection |

## 5. Finding (Red → GRC, Blue)

Required (handout): `finding_id`, `exercise_run_id`, `target_asset`, `cwe_id`, `stride_category`, `mitre_technique_id`, `cvss_vector`, `exploit_status`, `verified_poc`.

- `exploit_status`: our producers export only `verified`. Consumers treat other values as informational (no risk increase).
- `verified_poc`: object with `oracle`, `requests[]`, `expected`, `observed`, `artifact_sha256[]`, `replay_command`. A string is tolerated from peers.
- `chain` (optional): `{chain_id, goal, steps[]}` with **at least 2 steps**. Each step has `step_index`, `domain`, `action`, `oracle`, `verdict`, optional pre/postconditions, CWE, technique and evidence. In SARIF the same chain is a `codeFlow` (D-018).
- `mitre_technique_id`: ATT&CK (`T1190`) or ATLAS (`AML.T0051`) for LLM attacks.

## 6. Incident (Blue → GRC)

Required (handout): `incident_id`, `exercise_run_id`, `target_asset`, `mitre_technique_id`, `mttd_sec`, `mttc_sec`, `mttr_sec`, `containment_action`, `residual_status`.

- `mttc_sec` / `mttr_sec` may be `null` until containment/recovery happens; send `incident.updated` when they are known.
- `containment_action`: `none`, `block_ip`, `isolate_host`, `disable_account`, `kill_process`, `virtual_patch`, `rate_limit`, `other`.
- `residual_status`: `open`, `contained`, `monitoring`, `remediated`, `failed_containment`, `false_positive`, `accepted`.
- `explanation` (optional in the schema, **always sent by us**): must include `summary`, `evidence_event_ids` and at least one of `rule_id`, `features`, `indicators`. A confidence score alone is rejected (411 §3).
- `approval`: `{required, approved_by, approved_at, decision, comment}`.
- `virtual_patch_validation`: result of replaying Red's PoC after a virtual patch.

## 7. Common event (internal to Blue)

Normalized events use Elastic Common Schema names. Minimum fields:

| Field | Example |
|---|---|
| `event.id` | `EVT-9f2c1` |
| `@timestamp` | `2026-12-15T10:02:03.120Z` |
| `event.category` / `event.action` / `event.outcome` | `authentication` / `logon-failed` / `failure` |
| `observer.vendor` / `observer.product` | `Fortinet` / `FortiGate` |
| `source.ip`, `destination.ip`, `destination.port` | |
| `user.name`, `host.name`, `process.command_line` | |
| `dns.question.name`, `url.path`, `http.request.method` | |
| `labels.exercise_run_id` | from `X-Exercise-Run-ID` when present (never used as an ML feature) |
| `labels.asset_id`, `labels.criticality_tier`, `labels.stale_context` | enrichment from GRC |
| `event.original` | raw line |

## 8. Change log

| Version | Date | Change |
|---|---|---|
| 0.1.0-draft | 2026-11-29 | Initial draft for INT-01 review |
| 0.2.0-draft | 2026-11-30 | Incident: non-empty explanation arrays, UTC timestamp pattern, approval rules + `decision_id`, optional `gate` and `related_technique_ids`, `false_positive` status (Blue review for Y-02 / O-01, see `reviews/O-01_blue_review.md`) |
| 1.0.0 | 2026-12-10 | Contracts v1 frozen (D-025): all schemas in `contracts/schemas/` and `contracts/openapi.json` set to 1.0.0, no field changes |
| 1.0.0 | 2026-12-11 | Example only, no schema change: `valid/asset_profiles.json` AST-LNX-APP01 now passes both BIA rules (`rto_minutes` 300 -> 240, `backup_interval_minutes` 60 -> 30); a GRC contract test checks that valid asset examples pass BIA |
| 1.0.0 | 2026-12-11 | No schema or field change: `openapi.json` now documents the `X-TRIAD-Key` header (`securitySchemes.TriadKey`) and the 401 / 403 / 503 replies of the POST endpoints; section 2 says a bare incident means `incident.opened` only and that senders retry only on 503 with the same `event_id` (reviews of PRs 64, 65 and 72) |
| 1.0.0 | 2026-12-11 | No schema change: section 3 says the envelope's `exercise_run_id`, when present, must equal the payload's; GRC rejects a mismatch with 422 (Omar, review of PR 71) |
| 1.0.0 | 2026-12-11 | Example only, no schema change: `valid/asset_profiles.json` AST-LNX-APP01 now equals the register (`data/horusmart/assets.yaml`): Tier 2 -> 3, MTD 360 -> 1440, RTO 240 -> 600, WRT 90 -> 240, RPO 30 -> 240, backup 30 -> 120. A GRC contract test checks that example tier and BIA values equal the register, because the mock GRC serves this example |
| 1.1.0 | 2026-12-15 | New `trace.schema.json` (1.0.0) for the already-listed `GET /api/v1/trace/{exercise_run_id}`, and the path in `openapi.json`: nodes (asset, finding, detection, incident, containment, risk, risk_update, decision, aar) each with `provenance` and `source_system`; links with a fixed `relation` list. Additive: no existing field changes The trace is console only: it needs the console key `GRC_API_KEY` (401 without a key, 403 for the Red and Blue keys) (BONUS-3D, A-10) |
