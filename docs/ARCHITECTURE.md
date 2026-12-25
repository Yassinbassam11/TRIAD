# ARCHITECTURE.md — TRIAD System Design

> Status: **Proposed v1.0** — becomes "Approved" after the kick-off (PM-01). Decisions referenced as D-xxx are in `docs/DECISIONS.md`.
> Project name: **TRIAD** (D-001, approved).

## 1. Design principles

1. **Three identifiable systems, one platform.** Red (418), Blue (411) and GRC (419) are separate services with separate folders, Compose profiles, READMEs and reports. They talk only through documented contracts.
2. **The handout's interface is the contract.** Endpoint paths and field names are copied exactly from the handout, so even another team's "peer" pipeline could connect (D-010).
3. **The AI proposes; deterministic code decides.** LLM output is always schema-validated, and every finding, detection, mapping and action passes a deterministic check or a human approval.
4. **Evidence before claims.** No finding without an oracle verdict; no residual-risk reduction without remediation evidence; no "equivalent" mapping without quotes from both texts.
5. **Safe by construction.** Hard-coded allowlist, internal-only lab networks, never-block list, human approval for high-impact actions, local LLMs for lab data.
6. **Integrate early.** A stub end-to-end flow (walking skeleton) runs in week 2.

## 2. System context

```mermaid
flowchart LR
  subgraph LAB["Isolated lab (no internet, no university network)"]
    direction TB
    T1["Web targets<br/>Juice Shop · crAPI · HorusMart Assistant (RAG chatbot)"]
    PX["Instrumented reverse proxy<br/>nginx + ModSecurity CRS<br/>logs X-Exercise-Run-ID"]
    ENT["Enterprise VMs<br/>Windows DC + client (Sysmon)<br/>Ubuntu server (auditd)"]
    FW["Firewalls / IDS<br/>OPNsense + Suricata · FortiGate-VM · Cisco ASAv"]
    KALI["Attack-runner (Omar's laptop, Python)<br/>Blue scenario scripts"]
    PX --> T1
  end

  GRC["GRC Platform (CNC 419)<br/>assets · mapping · risk · BIA · sign-off · trace ledger"]
  RED["Red Agent (CNC 418)<br/>planner · adapters · oracles · SARIF"]
  BLUE["Blue Pipeline (CNC 411)<br/>collect · normalize · detect · explain · gate · SOAR"]
  CON["TRIAD Console<br/>(Streamlit)"]
  LLM["Local LLM server<br/>(Ollama)"]

  GRC -- "GET /api/v1/assets/profile" --> RED
  GRC -- "GET /api/v1/assets/profile" --> BLUE
  RED -- "HTTP with X-Exercise-Run-ID (allowlist only)" --> PX
  RED -- "POST /api/v1/findings (JSON) + SARIF" --> GRC
  RED -- "POST /api/v1/findings" --> BLUE
  PX -- "access + WAF logs" --> BLUE
  ENT -- "Fluent Bit" --> BLUE
  FW -- "syslog" --> BLUE
  KALI -. "attacks" .-> ENT
  BLUE -- "containment via APIs / WinRM / SSH" --> FW
  BLUE -- "containment" --> ENT
  BLUE -- "virtual patch" --> PX
  BLUE -- "POST /api/v1/incidents" --> GRC
  RED & BLUE & GRC --> LLM
  CON --> GRC & RED & BLUE
```

## 3. End-to-end Purple scenario (bonus §7)

```mermaid
sequenceDiagram
  autonumber
  participant OP as Operator (purple_run.py)
  participant G as GRC
  participant R as Red Agent
  participant P as Proxy/Targets
  participant B as Blue Pipeline
  participant H as Human approver
  OP->>G: Start exercise EXR-YYYYMMDD-NNN
  G-->>R: Asset profiles (tier, MTD, RPO, standards)
  G-->>B: Asset profiles
  R->>P: Recon + attack steps (X-Exercise-Run-ID)
  R->>R: Oracle verdicts per step (verified / rejected)
  P-->>B: Proxy + WAF logs, host and firewall telemetry
  R->>G: finding.verified (chain with steps, SARIF)
  R->>B: finding.verified (PoC for correlation)
  B->>B: Rules detect; explanation attached
  B->>B: LLM triage (validated narrative)
  B->>H: High-impact action? show explanation
  H-->>B: Approve / reject (written to audit log)
  B->>P: Containment (block IP / virtual patch) + verify
  B->>G: incident.updated (MTTD, MTTC, MTTR, residual_status)
  G->>G: Inherent risk up (finding) · exposure down (containment) · residual unchanged until remediation evidence
  G->>G: AAR draft + notification timeline + conflict flags
  OP->>G: GET /api/v1/trace/{run_id}
  G-->>OP: asset → finding → alert → incident → containment → risk update → AAR
```

## 4. Technology stack (proposed)

| Layer | Choice | Why (short) | Decision |
|---|---|---|---|
| Language (backends) | **Python 3.12** | Whole team knows it; best ML/security libraries | D-002 |
| API framework | **FastAPI + Pydantic v2** | Typed contracts, automatic OpenAPI docs | D-002 |
| Database | **PostgreSQL 16 + pgvector**, one instance, schemas `red`, `blue`, `grc`, `common` | One DB to run and back up; JSONB for events; vectors for RAG | D-004 |
| Store between Blue stages | **Postgres tables**: `blue.raw_events` (every line as received) → `blue.events` (normalized), cursor in `blue.normalizer_state` | No broker to run; replay = move the cursor back; one transaction per batch, so nothing is lost or read twice | D-022 (replaces D-009) |
| Cross-course transport | **REST (handout endpoints) + retry, duplicate check and dead-letter** (`triad_common.reliability`) | Handout mandates REST; the same `event_id` is sent again on retry and stored once | D-022 (replaces D-009) |
| LLM serving | **Ollama** (local open-weight models, OpenAI-compatible API) | Lab data never leaves the lab; models chosen by benchmark (AI-01) | D-005, D-006 |
| Agent orchestration | **Own planner loop** (LLM proposes JSON, policy scores and decides) | Fewer dependencies, easier to defend than a framework | D-011 |
| RAG | **Own pipeline**: PyMuPDF → clause splitter → LLM extraction → sentence-transformers → pgvector → cross-encoder re-rank → LLM judge with quote check | Small, transparent, each step testable | D-013 |
| Red execution | httpx, Playwright (Chromium), mitmproxy flows, OpenAPI importer | Covers APIs, SPAs/DOM, mobile traffic, chatbots | — |
| Red targets | OWASP Juice Shop, OWASP crAPI, own RAG chatbot | Public, documented, multi-domain | — |
| Telemetry agent | **Fluent Bit** on Windows and Linux; syslog input for network devices | One lightweight agent for all OSes | D-007 |
| Network devices | **OPNsense + Suricata** (primary), **FortiGate-VM** permanent trial, **Cisco ASAv** in CML-Free (if resources allow) | Real multi-vendor telemetry and APIs | D-008 |
| Detection | Sigma-style YAML rules (own engine) + scikit-learn/XGBoost + Isolation Forest + SHAP | Rules for crisp signatures, ML for statistics, both explainable | D-016 |
| SOAR | Own adapters: OPNsense/FortiGate REST, netmiko (Cisco), pywinrm (AD), Paramiko + nftables (Linux), ModSecurity rules (virtual patch) | Vendor-neutral interface with verify + rollback | — |
| Optimization | **OR-Tools CP-SAT** | Exact 0/1 optimization; Hamza has experience | — |
| Graph analysis | networkx (SPOF = articulation points) | Simple, standard | — |
| UI | **Streamlit** multipage console | Each owner builds their page in Python | D-014 |
| Containers | Docker Compose v2 with profiles | Each course runnable alone | D-003 |
| Lab virtualization | VirtualBox or VMware host-only networks (EVE-NG optional) | Lower RAM and setup cost than EVE-NG | D-003 |
| CI | GitHub Actions: ruff, pytest, contract validation, gitleaks, PM check | Catches broken contracts and leaked secrets | D-017 |

## 5. Shared integration layer

### 5.1 Contracts

All contracts are JSON Schema 2020-12 files in `contracts/schemas/`, explained in `docs/integration/CONTRACTS.md`:

| Schema | Producer → Consumer | Endpoint |
|---|---|---|
| `envelope.schema.json` | everyone | wraps every event |
| `asset_profile.schema.json` | GRC → Red, Blue | `GET /api/v1/assets/profile` |
| `finding.schema.json` (with optional `chain`) | Red → GRC, Blue | `POST /api/v1/findings` |
| `incident.schema.json` (with `explanation`, `approval`) | Blue → GRC | `POST /api/v1/incidents` |

Consumers accept either an envelope or a **bare handout payload** (they wrap bare payloads server-side and mark `source_system: "external"`). Unknown extra fields are ignored (tolerant reader). This keeps us compatible with peer pipelines (D-010).

### 5.2 Integration reliability (`libs/triad_common`)

```mermaid
flowchart LR
  subgraph Producer
    A["Business logic"] --> W["Sender: retry with back-off<br/>on 503 or no reply, same event_id<br/>(no outbox, D-022)"]
  end
  W -->|"POST envelope"| V
  subgraph Consumer
    V{"Validate schema"} -->|"invalid"| DL[("dead_letter<br/>+ reason")]
    V -->|"valid"| D{"event_id seen?"}
    D -->|"yes"| ACK["202 duplicate (no-op)"]
    D -->|"no"| C{"references known?"}
    C -->|"no"| PC[("pending_correlation")]
    C -->|"yes"| S["Store + trace link"]
    PC -. "linked when parent arrives" .-> S
  end
```

| Failure | Behaviour | Where tested |
|---|---|---|
| Duplicate event | Processed once (idempotent on `event_id`) | QA-05 |
| Malformed event | 422 + dead-letter with reason; never reaches risk register | QA-05 |
| Consumer down | Sender retries with back-off on 503 or no reply, with the same `event_id`; the consumer stores it once (D-022, contract rule from #72) | QA-05 |
| Out-of-order (incident before finding) | Stored as pending_correlation, linked later | QA-05 |
| GRC down / stale profiles | Cached profiles with `stale=true`; high-impact actions on tier 1–2 need approval | INT-07, QA-05 |
| Clock skew | `received_time` set by consumer; skew > 5 s flagged | QA-05 |

### 5.3 Traceability and audit

GRC keeps `trace_links (from_id, to_id, relation, source_event_id)` and an append-only `audit_log` where each row stores `sha256(prev_hash || row)`. `GET /api/v1/trace/{exercise_run_id}` returns the full chain; `GET /api/v1/audit/verify` detects tampering (INT-06).

### 5.4 Provenance

Every record carries `provenance`: `ai_generated`, `deterministic`, `verified`, or `human_approved`. The console shows it as a labelled badge (BONUS-3D).

## 6. CNC 418 — Red agent

```mermaid
flowchart TB
  SG["Scope guard<br/>(hard-coded allowlist, DNS re-check, redirects)"]
  REC["Recon<br/>surface map"]
  PL["Planner<br/>LLM proposes ranked actions (JSON)<br/>policy scores: tier, MTD, value, novelty, budget"]
  ST[("Attack state<br/>identities, tokens, objects,<br/>attempts, capabilities, blocks")]
  EX["Adapters<br/>HTTP · Browser · OpenAPI · mitm flows · LLM chat"]
  OR["Evidence Court (module)<br/>oracles → verdict + artifacts + sha256"]
  RP["Reporter<br/>JSON + SARIF 2.1.0 (chains = codeFlows)"]
  GRCAPI["GRC profiles"] --> PL
  REC --> ST
  PL --> EX --> SG --> TGT["Targets (via proxy)"]
  TGT --> EX --> OR
  OR -->|"verified: add capability"| ST
  ST --> PL
  OR -->|"verified only"| RP
  RP -->|"REST + retry"| OUT["GRC + Blue"]
```

- **Domains → modules:** web/session verifiers (RED-06), business logic + API (RED-05), LLM/ML (RED-04).
- **Oracles:** XSS = browser executes payload that calls the OOB listener with a one-time token; blind SQLi = repeated boolean/time tests against a measured baseline; SSRF = OOB callback; BOLA/IDOR = two real accounts and a planted marker; prompt injection = per-run canary.
- **Noise control:** token bucket, step budget, state hashing to stop loops, circuit breaker on 5xx spikes.
- **Chains:** a step's verified postconditions become capabilities; the planner searches for actions that use new capabilities (RED-08).

## 7. CNC 411 — Blue pipeline

```mermaid
flowchart LR
  SRC["Fluent Bit / syslog<br/>Windows · Linux · OPNsense · Suricata<br/>FortiGate · ASA · proxy"] --> ING["/ingest/raw"]
  ING --> RAW[("Postgres blue.raw_events<br/>every line as received")]
  RAW --> NOR["Normalizer<br/>vendor parsers → common event (ECS names)<br/>+ asset enrichment (tier, stale flag)"]
  NOR --> EV[("Postgres blue.events<br/>+ blue.dead_letter")]
  EV --> RU["Rule engine<br/>(Sigma-style, windows)"]
  EV -.->|"exported events"| ML["ML models, offline evaluation only<br/>GBM + IsolationForest + SHAP"]
  RU --> AL[("alerts + Explanation")]
  AL --> TR["Triage<br/>group → RAG → LLM narrative → evidence-ID validator"]
  TR --> GATE{"Policy gate<br/>impact × tier × confidence × stale"}
  GATE -->|"auto"| SOAR["SOAR adapters<br/>execute → verify → expire/rollback"]
  GATE -->|"approval"| HUM["Analyst approval<br/>(sees explanation)"] --> SOAR
  GATE -->|"deny"| NB["Never-block list"]
  SOAR --> INC["Incident manager<br/>MTTD/MTTC/MTTR"] --> GRCOUT["POST /api/v1/incidents"]
  REDF["Red findings"] --> INC
  INC --> VP["Virtual patch + PoC replay"]
```

### 7.1 Explanation object (attached to every alert and response)

| Field | Meaning |
|---|---|
| `summary` | One-sentence reason, generated deterministically from rule/feature data (LLM text is separate) |
| `evidence_event_ids` | Raw normalized events that support the decision (must exist) |
| `rule_id` / `features[]` | Matched rule, or top SHAP features `{name, value, contribution}` |
| `indicators[]` | Behavioural indicators (e.g., "27 distinct usernames from 10.10.20.5 in 5 min") |
| `model_confidence` | Shown separately; never accepted as the explanation by itself |
| `provenance` | `deterministic` (rules) or `ai_generated` (ML/LLM) |

### 7.2 Policy gate (draft decision table — finalize in BLU-06)

| Proposed action | Asset tier 3–4 | Asset tier 1–2 | Low confidence / ML-only | Stale context | Never-block asset |
|---|---|---|---|---|---|
| block_ip (30 min, expiring) | Auto | Approval | Approval | Approval on tier 1–2 | Deny |
| virtual_patch (WAF rule) | Auto | Approval | Approval | Approval | n/a |
| disable_account | Approval | Approval | Approval | Approval | Deny for admin/service accounts on list |
| isolate_host | Approval | Approval | Approval | Approval | Deny |

## 8. CNC 419 — GRC platform

As built on 2026-12-25. Items marked with a pull request number are not on `main` yet.

```mermaid
flowchart TB
  UP["Upload regulation"] --> PAR["Parse + clause split"] --> OBL["LLM obligation extraction<br/>+ word-for-word quote check"]
  OBL --> PRO["LLM proposes links<br/>one obligation + all 27 controls"]
  CTL[("Org controls<br/>(catalog)")] --> PRO
  PRO --> CHK{"Code checks: known control,<br/>quotes from both sides,<br/>rationale"}
  CHK -->|"fails"| REF["Refused, kept with reason"]
  CHK -->|"passes"| MAP[("Links: proposed")]
  MAP --> VER["Fixed verdict rules (PR #215)<br/>public-body duty · general policy"]
  MAP --> REV["CISO approves or rejects<br/>each link (PR #218)"]
  REV --> VER
  CAND["Candidate conflicts<br/>(article pairs listed by the team)"] --> CON["CISO reads both quotes<br/>and decides"]
  KB[("Standards KB + retrieval<br/>built and tested, not used<br/>by the mapping")]
  ASSETS[("HorusMart assets + BIA")] --> RISK["Risk engine (5 plug-ins)<br/>+ single points of failure"]
  FIND["Red findings"] --> UPD["Live update rules"]
  INC["Blue incidents"] --> UPD
  UPD --> RISK --> REG[("Risk register + timeline")]
  REG --> OPT["Budget optimizer<br/>(dynamic programming, D-033)"]
  REG --> SIGN["Treatment + CISO sign-off<br/>(audit log)"]
  INC --> AAR["AAR + breach-notification clocks"]
  ASSETS --> BIA["BIA validator<br/>RTO+WRT≤MTD · backup≤RPO"]
```

Differences from the first design: the mapping does not use retrieval or a cross-encoder re-ranker (D-013, still
*Proposed*, describes both), there is no confidence score or similarity check, and the optimizer uses dynamic
programming instead of CP-SAT (D-033, *Proposed*). The STRIDE proposals (`grc/risk/stride.py`) are not called by any
page or endpoint.

### 8.1 Live risk update rules (draft — finalize in GRC-08)

> **Proposed in D-026 (docs/DECISIONS.md):** the A-06 code (PR #100) uses fixed values and differs from this draft on likelihood, containment and retest. This table is kept as the original draft until the team decides.

| Event | Effect |
|---|---|
| `finding.verified` (single step) | Likelihood = max(current, f(CVSS exploitability, exposure)); compliance drift flag on mapped controls |
| `finding.verified` with chain | Additional likelihood step for chain length ≥ 3 and for chains reaching a tier 1–2 asset |
| `incident` contained | Current exposure lowered; **residual risk unchanged** |
| `incident` remediated + passing retest (Policy-to-Proof or PoC replay) | Residual risk lowered; evidence linked |
| Duplicate event | No change (idempotent) |
| Risk acceptance | Only with CISO sign-off recorded in the audit log |

## 9. AI components inventory

| Component | Model type | Reads untrusted input? | Can it act? | Control |
|---|---|---|---|---|
| Red planner | Local LLM | Yes (target responses) | Proposes actions only | Schema validation, policy scoring, allowlist, budgets |
| Red LLM probes | Local LLM (target) | — | — | Lab-only target |
| Blue ML detectors | GBM, Isolation Forest | Yes (telemetry) | No (alerts only) | Calibration, SHAP, low-confidence = review |
| Blue triage | Local LLM + RAG | Yes (log fields) | No | Evidence-ID validator, template fallback, injection tests |
| GRC extraction / judge | Local or hosted LLM (public text only) | Yes (uploaded docs) | No | Quote verification, review queue |
| GRC AAR / policy drafts | LLM | Incident data (synthetic) | No | `ai_generated` until human approval |
| GRC optimizer | CP-SAT (not AI) | No | Recommends | Sign-off for acceptance |

## 10. Deployment

### 10.1 Compose profiles

| Profile | Starts | Used for |
|---|---|---|
| `grc` | postgres, grc-api, console | 419 standalone demo (with mocks) |
| `red` | postgres, red-api, oob-listener + `targets` | 418 standalone demo |
| `blue` | postgres, blue-api, fluent-bit, blue-normalizer, console (the other Blue stages join as they are built, D-031) | 411 standalone demo (with lab VMs) |
| `targets` | juice-shop, crapi, chatbot, nginx-modsec | Red targets on the internal `lab_targets` network |
| `mocks` | mock-grc, mock-red, mock-blue | Isolated development |
| `all` | everything | Integrated bonus demo |

### 10.2 Hosts and RAM budget (estimate — confirm in INF-03)

| Host | Runs | Approx. RAM |
|---|---|---|
| A — "Blue lab" (≥ 24–32 GB) | Windows DC (4 GB), Windows client (4 GB), Ubuntu (2 GB), OPNsense (2 GB), FortiGate-VM (2 GB), Kali (3 GB), optional CML-Free with 1 ASAv (~8 GB) | 17–25 GB |
| B — "AI + Red" (GPU) | Ollama 7–8B model (6–8 GB VRAM/RAM), red-api, targets incl. crAPI (~3 GB) | 10–14 GB |
| C — "Platform" | postgres, grc-api, blue-api, fluent-bit, blue-normalizer and the other Blue stages, console | 4–6 GB |

If a shared server with ≥ 64 GB exists, run everything on it (D-021). During the integrated demo, hosts connect through an **isolated** switch or offline hotspot with no internet uplink.

### 10.3 Network segments (detail in `docs/lab/LAB_SETUP.md`)

| Segment | Example CIDR | Contains |
|---|---|---|
| lab-dmz | 10.10.10.0/24 | Proxy + web targets |
| lab-internal | 10.10.20.0/24 | DC, Windows client, Ubuntu server |
| lab-attack | 10.10.30.0/24 | Kali |
| lab-mgmt | 10.10.99.0/24 | Collectors, platform services, firewall management |
| docker `lab_targets` | 172.30.0.0/24 (internal) | Containerized targets |

The Red allowlist contains only these ranges plus loopback.

## 11. Security of the platform itself

- Secrets only in `.env` (never committed); `.env.example` documents names. gitleaks in CI.
- Service-to-service calls use per-service API keys (header `X-TRIAD-Key`), rotated per demo.
- Ports bound to `127.0.0.1` or the management segment only.
- Evidence folder access restricted; artifacts hashed.
- LLM prompts treat all external text as data (delimited, never instructions); outputs validated (AI-04).

## 12. Repository layout

```
triad/
├── README.md · AI_CONTEXT.md · CONTRIBUTING.md · CHANGELOG.md
├── docker-compose.yml · Makefile · .env.example
├── contracts/            JSON Schemas + valid/invalid examples (shared contract)
├── libs/triad_common/ shared Python package (contracts models, retry and back-off, validation, LLM client)
├── services/
│   ├── red/              CNC 418 agent (own README, Dockerfile, tests)
│   ├── blue/             CNC 411 pipeline
│   ├── grc/              CNC 419 platform
│   └── console/          Streamlit console
├── lab/                  target compose files, VM notes, collector configs
├── data/                 synthetic HorusMart data, standards summaries (licence-safe)
├── tests/                integration tests, mocks, fault injection
├── scripts/              PM generator, GitHub setup, contract validation, purple runner
├── docs/                 engineering docs (this file, requirements, decisions, testing, lab)
└── pm/                   project management (tasks, progress, roadmap, team files)
```
