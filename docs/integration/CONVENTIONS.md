# CONVENTIONS.md — Shared Identifiers, Time, Severity and Metrics

> Status: **DRAFT for approval in INT-02.** Approvers: Yassin (Red), Omar (Blue), Ahmed (GRC).

## 1. Identifier formats

| Object | Format | Example | Created by |
|---|---|---|---|
| Exercise run | `EXR-<YYYYMMDD>-<3–8 alnum>` | `EXR-20261215-001` | Purple runner / Red |
| Asset | `AST-<NAME>` | `AST-SHOP-WEB` | GRC |
| Finding | `FND-<run_id>-<nnn>` | `FND-EXR-20261215-001-002` | Red |
| Chain | `CHN-<run_id>-<nn>` | `CHN-EXR-20261215-001-01` | Red |
| Normalized event | `EVT-<hash or ulid>` | `EVT-9f2c1` | Blue normalizer |
| Alert | `ALR-<ulid>` | `ALR-01JF…` | Blue detection |
| Incident | `INC-<run_id or date>-<nn>` | `INC-EXR-20261215-001-01` | Blue |
| Risk | `RSK-<asset>-<nnn>` | `RSK-SHOP-WEB-004` | GRC |
| Event (envelope) | UUIDv4 | `6f1c2a1e-…` | Producer |

**Incidents outside an exercise run** use the run ID `EXR-<YYYYMMDD>-LIVE`, with the UTC date of the first malicious
event. Only Blue creates it, and no exercise run may use the suffix `LIVE`. Several incidents of one day share it, so the
incident ID tells them apart. `first_attack_event_at` is then the first event of the evidence. GRC handles the incident
like any other; averages over exercise runs (section 6) leave it out.

Never reuse an ID for a different object. IDs are case-sensitive.

## 2. Time

- UTC everywhere, ISO 8601 with milliseconds and `Z`.
- All hosts sync time (NTP from the lab gateway or host). Preflight checks skew.
- `event_time` = producer clock; `received_time` = consumer clock. If they differ by more than 5 s, the consumer logs a clock-skew warning.

## 3. Criticality tiers (GRC)

| Tier | Meaning | Typical MTD |
|---|---|---|
| 1 | Business stops or legal exposure immediately | ≤ 4 h |
| 2 | Major service degradation | ≤ 8 h |
| 3 | Limited impact; workaround exists | ≤ 24 h |
| 4 | Negligible | > 24 h |

## 4. Severity

Blue alert severity = base severity of the detection × asset tier weight.

| Base \\ Tier | 1 | 2 | 3 | 4 |
|---|---|---|---|---|
| High | critical | critical | high | medium |
| Medium | critical | high | medium | low |
| Low | high | medium | low | info |

Red finding severity comes from the CVSS base score (critical ≥ 9.0, high ≥ 7.0, medium ≥ 4.0, low > 0).

## 5. State machines

**Finding:** `candidate → verified | rejected | inconclusive`; `verified → retested_fixed | retested_still_vulnerable`. Only `verified` is exported.

**Incident:** `open → triaged → contained → recovered → closed`. Any state can go to `false_positive` (closed). `residual_status` is reported separately (see CONTRACTS.md).

**Risk entry:** `identified → assessed → treatment_proposed → treatment_approved (sign-off) → in_treatment → monitored`.

**AI artifact (mapping, narrative, AAR, policy):** `ai_generated → human_approved | rejected`.

## 6. Metric definitions (MTTD / MTTC / MTTR)

| Metric | Start | Stop | Source of timestamps |
|---|---|---|---|
| **MTTD** | First malicious event of the run (`first_attack_event_at`), from the Red step log or the Blue scenario manifest | First alert linked to the incident (`detected_at`) | Start: Red/manifest. Stop: Blue |
| **MTTC** | `detected_at` | Containment **verified** by the adapter's `verify()` (`contained_at`) | Blue |
| **MTTR** | `detected_at` | Recovery verified (`recovered_at`) — service healthy, rollback/remediation confirmed | Blue |

Notes: values are per incident in seconds; the "mean" is computed by GRC over incidents. MTTR is measured from detection (team choice — state this in the reports, because some sources measure from incident start).

## 7. Data ownership

| Data | Owner (source of truth) | Others may |
|---|---|---|
| Assets, tiers, BIA values, standards, risks, mappings, approvals of risk acceptance | GRC | Read |
| Findings, chains, PoC evidence | Red | Read, reference |
| Telemetry, alerts, incidents, containment records | Blue | Read, reference |
| Trace links, audit log | GRC | Append via API only |

## 8. Provenance labels

| Label | Use when |
|---|---|
| `ai_generated` | Produced by an LLM or ML model and not yet approved |
| `deterministic` | Produced by fixed rules/code (e.g., a Sigma rule match) |
| `verified` | Confirmed by an oracle or replay with stored evidence |
| `human_approved` | A named human approved it (recorded in the audit log) |
