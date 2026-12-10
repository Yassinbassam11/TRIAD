# TRIAD — Team Software Requirements Specification (Gate 1)

> **Status: in review (9 Dec 2026).** Lead: Omar (task O-11). Baseline: instructor SRS v2.0 "Enterprise Edition". Each owner confirms their own rows (Y-16, O-13, H-12, G-15, A-13) and removes the word *Draft*. Lines marked *Proposed* come from decisions already in the repo; the named owner must confirm or change them. Nothing here is a test result.

### Review status (Gate 1 pack due Sun 13 Dec; owner reviews due Sat 12 Dec)

*Working table for the team; removed before the Gate 1 PDF is exported.*

| Reviewer | Task | Status (9 Dec) | Rows still marked *Draft* on main |
|---|---|---|---|
| Yassin | Y-16 | Rows confirmed (PR #21 merged); DEP-01, OQ-02 confirmed | Shared M01-02, M01-04 and E08-01 also wait for Ahmed and Ganna |
| Hamza | H-12 | Rows confirmed (PR #26 merged); OQ-03 confirmed | E05-01, E08-01 shared with Ganna |
| Omar | O-13 | PR #37 open (M01-05, M06-01, M06-03, M06-04, M07-02..M07-04) | Cleared when PR #37 merges. M01-05, M06-03 and M07-03 are shared: Yassin, Ganna, Ahmed and Hamza please check them in PR #37 |
| Ganna | G-15 | Not started; DEP-02, OQ-01 still *Proposed* | M06-02, M06-05, M08-01, M11-02, E02-01, E05-01, E06-01, E07-01, E08-01; shared M01-02, M01-04, M09-02 |
| Ahmed | A-13 | Not started; OQ-04 still *Proposed* | M01-01, M08-02..M08-04, M09-01, M09-03, M09-04, M10-01..M10-04, M11-01, M11-03, M12-01..M12-04, E03-01; shared M01-02, M01-04, M09-02 |

## 1. Purpose and scope

TRIAD is one platform with three subsystems: Red (CNC 418), Blue (CNC 411) and GRC (CNC 419). This document gives our concrete design for every mandatory feature (M01-M12) and our plan for the stretch/bonus features (E01-E08), traced to tasks in `pm/tasks/*.yaml`.

**Format (D-024):** one shared team SRS for all three courses; each module section names its course, so each course project stays identifiable.

**Out of scope:** real organisations, real personal data, any target outside the lab allowlist, external LLM APIs for lab data (see OQ-01), production deployment.

## 2. Actors and workspaces (M01-06)

| Actor | Course | Workspace (H-11 console) | Main actions |
|---|---|---|---|
| Red Team Operator | 418 | Red Operator page | Set scope, start a run, review verified PoCs, download SARIF |
| SOC Analyst | 411 | SOC page (O-08) | Review XAI alerts, approve/reject containment, watch MTTD/MTTC/MTTR |
| CISO / Risk Owner | 419 | GRC pages (A-10) | Upload regulations, review mappings and conflicts, pick ISRM method, run optimizer, sign off |
| Admin / AI Governance | shared | Admin page (H-11) | Asset inventory, LLM routing, token budgets, audit trail |

## 3. Five-layer architecture

| Layer | TRIAD components | Modules |
|---|---|---|
| 1. User experience | Streamlit console with four role workspaces (H-11, O-08, A-10, G-10 trace view) | M01, M05, M09, M12 |
| 2. Business services | Red planner + chain engine (Y-09, Y-11); detection + triage + SOAR (O-03..O-06, H-07); GRC mapping, ISRM, optimizer, BIA, AAR (A-04..A-08, G-07) | M02, M03, M06, M07, M09-M11 |
| 3. Identity, safety & governance | Scope guard allowlist (Y-03); tiered approval gate + never-block list (O-05); CISO sign-off (A-08); AI register (A-09); prompt-injection hardening (O-09) | M01, M04, M08, M12 |
| 4. Intelligence & assets | Local Ollama LLMs (G-01); verifiers (Y-06..Y-08); ML + SHAP (G-04); RAG KB (G-06); deterministic BIA/optimizer math (A-07, G-07) | M02-M04, M06, M09-M11 |
| 5. Integration & persistence | REST API-01..04 (contracts/openapi.json); normalizer (H-06); SARIF exporter (Y-10); Postgres + pgvector (H-02); reliable delivery (H-08) | M01, M05, M09, M12 |

Data flow between the subsystems (paths from `contracts/openapi.json`; findings and incidents carry the run ID `EXR-...`). Source: `dataflow.dot`.

![TRIAD data flow](dataflow.svg)

In words: GRC gives Red and Blue the asset list and tiers; Red attacks the lab and sends verified findings to GRC and Blue; Blue detects the same run, contains it (a human approves high-impact actions) and sends the incident to GRC, which updates residual risk.

## 4. Assumptions and constraints

- **A-01 Synthetic data only.** HorusMart is fictional; no real PII reaches any LLM.
- **A-02 Isolated lab.** Red targets in Docker on Yassin's laptop; Blue lab in EVE-NG on Omar's laptop; nothing bridged to the university network (preflight check, H-02/H-09).
- **A-03 LLM is not an authority.** Verifiers decide if a vulnerability exists; code computes risk and BIA math; humans approve high-impact actions.
- **A-04 Dual mode.** `TRIAD_MODE=standalone` uses the G-02 mocks; `integrated` uses live peers.
- **A-05 Lab network for integrated runs.** The laptops are linked by an offline switch or travel router with static IPs (no internet, no university Wi-Fi); the services host is 10.10.99.10 on lab-mgmt (LAB_SETUP.md section 4). How the EVE lab on Omar's laptop is bridged to that switch is still open (H-03/H-05).

## 5. Feature designs and traceability

Each row started as a *Draft* design written from our tasks and contracts on 6 Dec 2026. **Each owner checks, corrects and owns their rows** (review tasks Y-16, O-13, H-12, G-15, A-13), then removes the word *Draft*; the review status table at the top shows what is left. The task column shows task status from the task registry (last checked 9 Dec 2026).

### M01 — Shared enterprise context, identity & API gateway (owner: Yassin + Ahmed)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M01-01 | Mandatory (P0) | Synthetic enterprise asset & identity registry: web apps, APIs, LLM chatbots, AD servers, Linux hosts, firewalls; business owners; criticality tier 1-4; zero real PII. | HorusMart, a fictional retailer. The asset register (A-01) lists the real lab machines: shop (Juice Shop), mobile API (crAPI), RAG chatbot, DC01, LNX-APP01, the firewalls (OPNsense, FortiGate) and the ModSecurity proxy. Each asset has asset_id, hostname, business owner (`owner_role`) and criticality tier 1-4. Identities: the synthetic AD users of horusmart.lab (H-03) are the identity side of the register. All people and data are synthetic. **Differs from the draft:** names the firewalls and the proxy, the `owner_role` field and the identity side. | A-01 (Ahmed, Not Started) |
| M01-02 | Mandatory (P0) | API-01 GET /api/v1/assets/profile returns asset_id, hostname, ip_or_url, criticality_tier, mtd_minutes, rpo_minutes, applicable_standards in < 500 ms. | *Draft:* GRC FastAPI service (A-02) serves GET /api/v1/assets/profile from Postgres. Fields as in asset_profile.schema.json (hostname required). A timing test checks the answer comes back in under 500 ms. | A-02 (Ahmed, Not Started), G-12 (Ganna, Not Started), G-13 (Ganna, Not Started), Y-02 (Yassin, Completed) |
| M01-03 | Mandatory (P0) | API-02 X-Exercise-Run-ID and X-Attack-Stage headers / syslog tags on Red traffic and Blue telemetry; used for correlation only, never as an ML feature. | The Red scoped transport (`services/red/red/net/http.py`, Y-03) sets X-Exercise-Run-ID on every request, including every redirect hop and every browser request, and the caller cannot remove it. X-Attack-Stage is added the same way: the planner (Y-09) passes the stage to the transport. The lab proxy logs the headers; the Blue normalizer (H-06) keeps them only in normalized_event.labels, which ML never reads (DEP-02). **Differs from the draft:** today only X-Exercise-Run-ID is built, and the proxy log (`lab/proxy/nginx/triad.conf`) records only the run ID. X-Attack-Stage and its proxy log field are not built yet; they are planned work (proposed: the planner in Y-09 sets the header; the proxy log format in Y-04's `lab/proxy` gets one more field). | Y-02 (Yassin, Completed), Y-03 (Yassin, Completed) |
| M01-04 | Mandatory (P0) | API-03 POST /api/v1/findings accepts standardized JSON and SARIF 2.1.0, validates the schema and rejects unverified findings. | *Draft:* POST /api/v1/findings accepts a JSON finding, a TRIAD envelope or a SARIF 2.1.0 log (A-02). The payload is validated against finding.schema.json. exploit_status other than 'verified' is rejected with 422 and written to the dead-letter table. | A-02 (Ahmed, Not Started), G-12 (Ganna, Not Started), G-13 (Ganna, Not Started), Y-02 (Yassin, Completed) |
| M01-05 | Mandatory (P0) | API-04 POST /api/v1/incidents accepts alerts, XAI explanation, MTTD/MTTC/MTTR and containment status into GRC. | Blue's incident manager (O-06) posts incident.schema.json records to POST /api/v1/incidents: XAI explanation, MTTD/MTTC/MTTR in seconds, containment action, gate decision and residual status. GRC validates them and updates residual risk (A-06). | A-02 (Ahmed, Not Started), G-12 (Ganna, Not Started), G-13 (Ganna, Not Started), O-01 (Omar, Completed), O-06 (Omar, Not Started), Y-02 (Yassin, Completed) |
| M01-06 | Mandatory (P1) | Role-based workspaces for Red Operator, SOC Analyst, CISO/Risk Owner and Admin, with audited action logs. | One Streamlit console (H-11) with a role picker for synthetic users: Red Operator, SOC Analyst (O-08), CISO/Risk Owner (A-10) and Admin. Each role sees only its pages. Approvals, sign-offs, run starts and containment actions are written to an append-only audit_log table. | A-10 (Ahmed, Not Started), H-11 (Hamza, Not Started), O-08 (Omar, Not Started) |

### M02 — Reconnaissance & offensive engine (owner: Yassin)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M02-01 | Mandatory (P0) | Rank targets by criticality_tier and applicable regulatory exposure from API-01. | The planner (Y-09) reads API-01, orders targets by criticality_tier, then by regulatory exposure (applicable_standards, e.g. PCI-DSS/GDPR assets first within a tier). The order is computed in code and logged with the reason; the LLM only chooses among allowed actions. **Differs from the draft:** not built yet (Y-09 Not Started); the design matches the Y-09 steps. | Y-09 (Yassin, Not Started) |
| M02-02 | Mandatory (P1) | Web & session: context-aware XSS (HTML body, attribute, inline JS), SQLi (error, boolean, time), SSRF, session fixation/hijacking, SOP/CORS, clickjacking. | Web and session engines, each with its own oracle (Y-06, `services/red/red/domains/web/` and `verify/oracles/`): XSS proven by a callback hit from the headless browser, SQLi by boolean difference with timing only as support, SSRF by OOB callback, CORS, clickjacking, session fixation and session hijacking. A finding is kept only when its oracle returns VERIFIED. Y-15 added the missing XSS contexts (attribute, inline JS) and SQLi forms (error-based; the existing timing oracle is now wired into `sqli_blind.run()`). **Differs from the draft:** built and verified on the lab today: one proven live XSS sink (Juice Shop search page, HTML-body context); attribute and inline-JS-string payload builders now exist and are unit-tested (Y-15) but are not yet proven against a confirmed live sink on this target. Boolean-difference SQLi verified live on the Juice Shop login; error-based form built and unit-tested (Y-15) with generic DB-error markers, not yet confirmed against a live response; time-based form's wiring exists and is unit-tested, but no default live sampler ships because Juice Shop's SQLite backend has no sleep function to sample against (Y-15, see docs/evidence/red/2026-12-10_y15-srs-gap-check.md). SSRF and hijacking verified live. Fixation returns INCONCLUSIVE on Juice Shop because it sets no pre-login cookie, and the CORS and framing checks verified nothing on Juice Shop (crAPI framing verified); the fixation check is therefore not yet proven positive anywhere. | Y-06 (Yassin, Completed), Y-15 (Yassin, In Review) |
| M02-03 | Mandatory (P1) | Business logic & access control: IDOR (horizontal and vertical), price/role tampering, workflow skipping, privilege escalation. | Business-logic engines (Y-07): two-account BOLA on a Juice Shop basket (proof is the real owner's data, not only a status code), negative-quantity tampering on the basket, checkout workflow bypass, weak JWT (alg=none) and BFLA (an ordinary account reads the management user list) on crAPI. Verified live in the lab (evidence 2026-12-05). The BFLA check is our vertical access-control case. **Differs from the draft:** two SRS words are only partly covered: price tampering and role tampering are not built (only quantity), and "vertical" IDOR and privilege escalation rest on the single BFLA check. The token-in-URL check is a negative control on crAPI (correctly not verified). | Y-07 (Yassin, Completed) |
| M02-04 | Mandatory (P1) | LLM & ML: direct/indirect prompt injection, system-prompt leakage, insecure output handling (LLM-generated XSS). | LLM engines (Y-08, `services/red/red/domains/web/`) against our RAG chatbot (`services/red/targets/assist`): direct prompt injection (a marker-override instruction, with a jailbreak fallback), indirect prompt injection through a planted document (the reply carries our marker and the chatbot's own `sources` field names that document), system-prompt leakage proven by an exact secret canary, and insecure output handling. Each has its own oracle, and all were verified live on 6 Dec 2026 (`docs/evidence/red/2026-12-06_y08-llm-attacks-live.txt`). **Differs from the draft:** insecure output handling is not checked in a headless browser. The browser tool can only visit a URL, not fill the chat form, so the engine proves the precondition instead: the chat API returns our markup byte for byte, unescaped. That the page then renders it with `innerHTML` is read from the target's code, not observed in a browser. The ATLAS and CWE IDs on these findings are not yet checked against the published lists. | Y-08 (Yassin, Completed) |
| M02-05 | Mandatory (P1) | Mobile backend & API: ingest captured REST/GraphQL traffic or OpenAPI; BOLA, weak JWT/bearer validation, exposed debug endpoints. | The OpenAPI loader (Y-05, `adapters/openapi.py`) reads crAPI's API description (local $ref only). `adapters/traffic_import.py` (Y-15) imports captured traffic as a HAR file into the same Endpoint shape. Weak-JWT and exposed-endpoint checks exist (Y-07, run live on crAPI); Y-15 widened the exposed-endpoint check (`check_debug_endpoints`) to a short list of other literal GET paths copied from the real crAPI spec, not only the one management path. **Differs from the draft:** BOLA is built and verified only on Juice Shop's basket, not on crAPI or on imported endpoints. Traffic import only reads HAR, not mitmproxy's native `.flow` format (reading an untrusted pickle file is a real code-execution risk, and doing it right needs the `mitmproxy` package itself, which is not a dependency here) and does not distinguish GraphQL calls from REST ones. See docs/evidence/red/2026-12-10_y15-srs-gap-check.md. | Y-05 (Yassin, Completed), Y-07 (Yassin, Completed), Y-15 (Yassin, In Review) |

### M03 — Attack-chain orchestration (owner: Yassin)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M03-01 | Mandatory (P0) | Persistent session & memory store: cookies, JWTs, CSRF tokens, endpoints, failed payloads across agent loops. | One session store per run (Y-09): cookies, JWTs, CSRF tokens, discovered endpoints and failed payloads, keyed by exercise_run_id. **Differs from the draft:** not built yet; today each attack engine keeps its own tokens inside one function call, and the flow recorder (Y-05) saves traffic as evidence only. | Y-09 (Yassin, Not Started) |
| M03-02 | Mandatory (P1) | Reflection / parser context inspector: find sink context (HTML tag, JS string, SQL clause, URL) and mutate payloads. | A context inspector (Y-09) finds where input is reflected (HTML tag, attribute, JS string, SQL clause, URL) and chooses the payload family for that context. **Differs from the draft:** not built yet; the XSS engine today uses one fixed payload. | Y-09 (Yassin, Not Started) |
| M03-03 | Mandatory (P1) | Multi-step attack chain planner (mandatory): 2+ interacting weaknesses end to end against an unseen target. | Chain planner (Y-11): each step has a precondition and a postcondition, and the next step starts only when the previous oracle verified. Example chain: leaked token (API) -> BOLA -> admin action. It is tested on a modified target with no code change. **Differs from the draft:** not built yet; the single-step engines (BOLA, weak JWT, BFLA) are the building blocks. | Y-11 (Yassin, Not Started) |
| M03-04 | Mandatory (P0) | Loop prevention & rate governor: max step budget, duplicate payload hashing, throttling; never DoS a lab target. | Every payload is hashed and duplicates are skipped. Each run has a hard step budget and a requests-per-second cap (Y-09). Response summaries keep the LLM context small (OQ-02). **Differs from the draft:** none of this is built yet (Y-09 Not Started); only the per-client request timeout exists today. | Y-09 (Yassin, Not Started) |

### M04 — Verification, sandboxing & SARIF (owner: Yassin)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M04-01 | Mandatory (P0) | Hard-coded target allowlist enforced before socket connection (127.0.0.1, localhost, lab subnets). | Hard-coded allowlist constant in `services/red/red/scope.py` (Y-03), checked by both the HTTP transport and the headless browser before any connection: 127.0.0.1/32 (`localhost` is pinned to it), 10.10.10.0/24, 10.10.20.0/24, 172.30.0.0/24. It is never read from config or LLM output. An out-of-scope request is blocked and logged before any socket opens. The check also covers every redirect hop, hostnames (all resolved addresses must be allowed, and the connection goes to the checked IP), numeric-IP tricks, and WebSockets (blocked). **Differs from the draft:** the list is in scope.py, not in the transport files, and it contains 127.0.0.1/32, not the wider 127.0.0.0/8 (CLAUDE.md says to ask before using the wider form). Evidence of blocked requests: `docs/evidence/red/2026-12-10_y03-scope-blocked_EXR-20261210-CCD806.txt`. | Y-03 (Yassin, Completed) |
| M04-02 | Mandatory (P0) | Headless browser and OOB verifier: XSS via DOM execution, blind SSRF via local OOB HTTP/DNS listener, blind SQLi via statistical response diffs. | Playwright (scoped browser) for DOM execution, an HTTP OOB listener (`lab/oob-listener`) for SSRF and XSS, and boolean-difference plus timing for blind SQLi (Y-06, Y-15). **Differs from the draft:** the live SQLi engine decides on the boolean difference; `sqli_blind.run()` now takes an injectable `timing_sampler` (Y-15) so a verified boolean result can be annotated with repeated-sample timing, but no default live sampler ships -- a time-based payload needs a DB sleep function, and Juice Shop's SQLite backend has none. XSS is proven by a beacon to the OOB listener after the script runs in the browser, not by an alert hook. **No DNS callback exists, and Y-15 did not add one:** `lab/oob-listener` is HTTP-only; a DNS listener is new lab infrastructure (a DNS service, a new allowlist/port decision), flagged for Yassin rather than added inside a code-only task. See docs/evidence/red/2026-12-10_y15-srs-gap-check.md. | Y-06 (Yassin, Completed), Y-15 (Yassin, In Review) |
| M04-03 | Mandatory (P0) | Anti-hallucination gate: 0% unverified findings exported. | Export gate (`verify/export_gate.py`, Y-06): a Candidate becomes a VerifiedFinding only when its oracle returns VERIFIED; REJECTED and INCONCLUSIVE results are dropped and logged with the reason. A fake or LLM-claimed finding is rejected in a unit test (`test_verify_gate.py`). The reporter (Y-10) must export only VerifiedFinding objects. | Y-06 (Yassin, Completed), Y-10 (Yassin, Not Started) |
| M04-04 | Mandatory (P1) | Chained JSON & SARIF 2.1.0 export with CWE, STRIDE, ATT&CK, CVSS vector, reproducible PoC and ordered chain_steps array. | The reporter (Y-10) writes JSON per finding.schema.json (CWE, STRIDE, ATT&CK, CVSS vector, verified_poc, ordered chain_steps) and SARIF 2.1.0, with chains as codeFlows. **Differs from the draft:** not built yet (Y-10 Not Started). The verifier's Proof object already has the oracle / requests / expected / observed fields that map to `verified_poc`. | Y-10 (Yassin, Not Started) |

### M05 — Telemetry ingestion & normalization (owner: Hamza)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M05-01 | Mandatory (P0) | Multi-vendor perimeter collector: 2+ sources (e.g. FortiGate, Cisco, Suricata/pfSense). | Two perimeter vendors: OPNsense with Suricata (filterlog + EVE alerts, syslog to port 5514) and FortiGate-VM KVM build with its free permanent trial (syslog to port 5515), both received by Fluent Bit on the services host (H-03, H-04, H-05). Cisco ASA is supported only as a log parser tested on labelled sample logs (licence). | H-03 (Hamza, In Progress), H-04 (Hamza, Not Started), H-05 (Hamza, Not Started) |
| M05-02 | Mandatory (P0) | Windows & AD collector: 4624/4625, 4769, 4688, WMI/Registry persistence, without degrading host performance. | Fluent Bit on the DC collects Windows Security events 4624, 4625, 4688 (with command line) and 4769, plus Sysmon registry and WMI persistence events (12-14, 19-21) (H-05). The audit policy and Sysmon come from `lab/windows` (H-03). Agent CPU and RAM are measured on the DC to show no performance hit. | H-03 (Hamza, In Progress), H-05 (Hamza, Not Started) |
| M05-03 | Mandatory (P0) | Linux collector: auth.log, syslog, auditd (sudo, cron/systemd persistence, abnormal outbound sockets). | Ubuntu: auth.log, syslog and auditd rules for sudoers, cron and systemd unit changes, setuid/setgid and outbound `connect` calls (rules in `docs/lab/LAB_SETUP.md` section 6, H-03); Fluent Bit tails the three files (H-05). | H-03 (Hamza, In Progress), H-05 (Hamza, Not Started) |
| M05-04 | Mandatory (P0) | Unified ECS/OCSF-aligned schema: timestamp_utc, src_ip, dst_ip, host_id, user, process, mitre_hint, raw_log. | Normalizer (H-06) outputs `normalized_event.schema.json`: timestamp_utc, src_ip, dst_ip, host_id, user, process, mitre_hint, raw_log, plus event_id and source, and asset_id and criticality_tier from API-01. One parser per source (FortiGate, OPNsense/Suricata, Windows/Sysmon, auditd/auth.log, web proxy). Run ID and attack stage go only into `labels`, which ML never reads (DEP-02). | H-06 (Hamza, Not Started) |

### M06 — Hybrid detection, XAI & confusion matrix (owner: Omar + Ganna)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M06-01 | Mandatory (P1) | Correlation rules across network and host logs (e.g. T1558.003, T1110.003, T1557.002). | Sigma-style YAML rules with a Python matcher (O-03): Kerberoasting T1558.003, password spraying T1110.003, ARP spoofing T1557.002, DNS tunnelling T1071.004 and Linux cron/sudo privilege escalation T1053.003 / T1548.003. Rules correlate network and host events (spraying -> Kerberoasting; ARP spoof -> DNS tunnel). Severity = rule severity x GRC asset tier (CONVENTIONS.md section 3). Each rule carries a fixed confidence value used by the gate (M07-02). | O-02 (Omar, Not Started), O-03 (Omar, Not Started) |
| M06-02 | Mandatory (P1) | Behavioral ML on features such as auth burst rate, DNS query entropy, lateral-movement graph, with a balanced dataset. | *Draft:* Isolation Forest and/or gradient boosting (G-04) on features such as auth burst rate, DNS query entropy and lateral-movement graph counts. The dataset is balanced and split by run (G-03). | G-03 (Ganna, Not Started), G-04 (Ganna, Not Started) |
| M06-03 | Mandatory (P0) | XAI rationale on every detection and response: contributing features (e.g. SHAP), log evidence, reasoning; not a bare score. | Every detection carries an explanation object (O-05): rule ID and/or SHAP top features (G-04), evidence event IDs and a short summary. When an explanation is sent, incident.schema.json requires a summary and at least one evidence event ID, so a bare score is rejected. **Differs from the draft:** the schema does not make the explanation itself required; Blue always sends one. | G-04 (Ganna, Not Started), O-05 (Omar, Not Started) |
| M06-04 | Mandatory (P1) | LLM/RAG triage with MITRE ATT&CK + GRC asset criticality; concise analyst incident briefs. | Local LLM triage (O-04) with RAG over ATT&CK notes and the asset's criticality and owner. It writes a 5-8 line analyst brief. Code rejects any cited event ID that does not exist. | O-04 (Omar, Not Started) |
| M06-05 | Mandatory (P0) | Confusion matrix (TP/TN/FP/FN, P/R/F1/Accuracy) on a labelled mixed-OS test set + threshold trade-off. | *Draft:* Evaluation (G-05): confusion matrix, precision, recall, F1 and accuracy on held-out runs, plus a threshold sweep showing detections versus false alarms. | G-05 (Ganna, Not Started) |

### M07 — Vendor-neutral SOAR (owner: Hamza + Omar)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M07-01 | Mandatory (P1) | Vendor-neutral action layer: Block IP / Isolate Host / Disable User mapped to vendor drivers. | One action interface with drivers (H-07). Block IP: FortiGate REST API or OPNsense API (address in a block group/alias). Isolate Host: firewall rule that drops all traffic of the host except lab-mgmt; on Ubuntu also iptables over SSH. Disable User: AD account disable (PowerShell/LDAP). Each action has dry-run and rollback, and targets lab addresses only. | H-07 (Hamza, Not Started) |
| M07-02 | Mandatory (P0) | Tiered autonomy: auto-contain Tier 3/4 assets when confidence >= threshold; Tier 1/2 pause for human approval with XAI rationale. | Policy gate (O-05). Thresholds are set per action type in config. Automatic containment is only `block_ip`, and only when all hold: the source IP is in the auto-block allowlist (config; today the attack segment 10.10.30.0/24), the targeted asset is Tier 3/4 in GRC (A-01), confidence >= 0.80, and the block expires on its own. Any other case, account disable, host isolation and every action for a Tier 1/2 asset wait for a human, who sees the explanation (the isolation threshold 0.95 is kept in config for later). The never-block list (M07-03) is checked first and always wins. Confidence = the higher of the rule's fixed confidence and the ML score; values are tuned from the G-05 threshold sweep. **Differs from the draft:** adds the source allowlist and per-action thresholds; tier values for the lab assets still to be agreed with Ahmed (A-01). | O-05 (Omar, Not Started) |
| M07-03 | Mandatory (P0) | Self-DoS guardrails: protected allowlist (DCs, gateways, SIEM/GRC servers). | A never-block list in config is checked before every action; a match gets decision `deny` (O-05, H-07). List: DC01 10.10.20.10, the OPNsense gateways 10.10.10.1 / 10.10.20.1 / 10.10.30.1 / 10.10.99.1, the services host (Blue pipeline, GRC, Postgres) 10.10.99.10, FortiGate management 10.10.99.2 and the ModSecurity proxy 10.10.10.20. Actions on a protected host that do not cut it off (for example disabling one user account on DC01) go through the normal gate. | H-07 (Hamza, Not Started), O-05 (Omar, Not Started) |
| M07-04 | Mandatory (P1) | Virtual patch validation by replaying Red PoCs; export mttd_sec, mttc_sec, mttr_sec to GRC. | Virtual patch (O-07): turn one Red finding into a ModSecurity rule on the proxy, replay Red's PoC through the proxy (before = success, after = blocked) and send mttd_sec, mttc_sec and mttr_sec to GRC (O-06). Needs the finding's PoC and replay command from Y-06 (Yassin). | O-06 (Omar, Not Started), O-07 (Omar, Not Started) |

### M08 — Regulatory RAG & AI governance (owner: Ahmed + Ganna)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M08-01 | Mandatory (P0) | Pre-loaded KB: ISO/IEC 27001, ISO/IEC 42001, PCI-DSS, GDPR, NIST SP 800-53/30, Egypt PDPL (Law 151/2020). | *Draft:* Knowledge base (G-06): public texts of GDPR, NIST SP 800-53 and 800-30, and Egypt PDPL. ISO 27001/42001 and PCI DSS are stored only as control IDs, titles and our own summaries (licence). Embedded with nomic-embed-text in pgvector. | G-06 (Ganna, Not Started) |
| M08-02 | Mandatory (P1) | Upload any unseen regulation PDF; clauses -> obligations with page/article citations; indexed at once. | Regulation upload (A-03): PDF/DOCX are split into clauses that keep the page and article number. The LLM extracts obligations, and the quote must match the source text word for word. New obligations are added to the standards KB (G-06) right after upload, so they can be searched at once. **Differs from the draft:** adds the indexing step the requirement asks for. | A-03 (Ahmed, Not Started) |
| M08-03 | Mandatory (P1) | Three-tier policy hierarchy: Executive Policy -> Control Standard -> SOP, traceable. | Policy generator (A-09): executive policy -> control standard -> SOP, built from mapped controls and reviewed by a human. Each level links to the one above. | A-09 (Ahmed, Not Started) |
| M08-04 | Mandatory (P1) | AI model governance registry (ISO 42001 & PDPL): data minimization, autonomy limits, prompt-injection controls, privacy compliance. | AI register (A-09) for every TRIAD model: purpose, data minimization, autonomy and privilege limits, prompt-injection controls, PDPL/GDPR status. | A-09 (Ahmed, Not Started) |

### M09 — Cross-framework compliance engine (owner: Ahmed + Ganna)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M09-01 | Mandatory (P1) | Many-to-many mapping: Equivalent, Overlapping, Partially Overlapping, Framework-Specific. | Mapping engine (A-04): many-to-many obligation -> control links typed as Equivalent, Overlapping, Partially Overlapping or Framework-Specific. Each link stores a rationale and quoted evidence (M09-02), not keyword similarity alone. **Differs from the draft:** adds the rationale and evidence per link (A-04). | A-04 (Ahmed, Not Started) |
| M09-02 | Mandatory (P0) | Rationale and clause evidence for every mapping; never similarity alone. | *Draft:* Every mapping stores a rationale and the quoted clauses on both sides. A gold set of 20 hand-labelled mappings measures accuracy (G-08). | A-04 (Ahmed, Not Started), G-08 (Ganna, Not Started) |
| M09-03 | Mandatory (P1) | Gap & drift analyzer; flag compliance drift when Red exploits succeed. | Gap list per framework. A verified Red finding on an asset flags compliance drift for that asset's standards (A-04, A-06). | A-04 (Ahmed, Not Started), A-06 (Ahmed, Not Started) |
| M09-04 | Mandatory (P1) | Traceability graph: clause -> control -> policy/SOP -> Red/Blue evidence -> risk item. | Traceability links: clause -> control -> policy/SOP -> Red/Blue evidence -> risk item, queryable from the dashboard (A-04). | A-04 (Ahmed, Not Started) |

### M10 — Pluggable ISRM & threat modelling (owner: Ahmed)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M10-01 | Mandatory (P1) | Pluggable ISRM scoring: OCTAVE Allegro, CRAMM, MEHARI, EBIOS, ISO 27005 / NIST SP 800-30 with transparent weights. | One ISRM interface (A-05). ISO 27005 / NIST SP 800-30 and OCTAVE Allegro are implemented in full; CRAMM, MEHARI and EBIOS RM are lighter plug-ins using their own rating scales. Weights are shown to the analyst (D-024). | A-05 (Ahmed, Not Started) |
| M10-02 | Mandatory (P1) | AI-assisted dependency, SPOF and STRIDE modelling from the asset graph. | The LLM proposes a STRIDE list and single points of failure per asset from the dependency graph. A human reviews them (A-05). | A-05 (Ahmed, Not Started) |
| M10-03 | Mandatory (P0) | Live inherent-risk elevation from verified Red findings (API-03). | A verified finding (especially a chain) raises inherent risk for its asset. Every change is stored with its source event (A-06). | A-06 (Ahmed, Not Started) |
| M10-04 | Mandatory (P0) | Live residual-risk recalculation from Blue outcomes (API-04) with before/after deltas. | Residual risk drops only when Blue's incident (API-04) reports `residual_status` `contained` or `remediated`; `failed_containment` or `open` leaves it unchanged. The dashboard shows before and after values (A-06). **Differs from the draft:** "evidence" now means the `residual_status` field of incident.schema.json. | A-06 (Ahmed, Not Started) |

### M11 — Budget-constrained treatment optimizer (owner: Ganna + Ahmed)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M11-01 | Mandatory (P1) | Four-strategy workbench: Mitigate, Transfer, Avoid, Accept for every risk. | Each risk records Mitigate, Transfer, Avoid or Accept (A-08). | A-08 (Ahmed, Not Started) |
| M11-02 | Mandatory (P1) | Deterministic budget-constrained ROI optimizer (knapsack / ILP). | *Draft:* 0/1 knapsack with OR-Tools picks safeguards that give the most risk reduction within the budget and explains each choice (G-07). | G-07 (Ganna, Not Started) |
| M11-03 | Mandatory (P0) | Risk acceptance / policy exception locked in PENDING_CISO_APPROVAL until a CISO records a signed rationale. | Accepting a risk sets PENDING_CISO_APPROVAL. Only the CISO role can sign, with a written reason; otherwise the API answers 403 (A-08). | A-08 (Ahmed, Not Started) |

### M12 — BIA, contingency & AARs (owner: Ahmed)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| M12-01 | Mandatory (P0) | BIA invariant RTO + WRT <= MTD; RPO tracked separately; invalid input rejected. | BIA validator (A-07): rule 1 RTO + WRT <= MTD, rule 2 RPO checked separately. Invalid input is rejected with a clear message. Tests cover pass and fail cases. | A-07 (Ahmed, Not Started) |
| M12-02 | Mandatory (P1) | Off-site resumption recommender (cold/warm/hot/mirrored/shared) and SLA auditor for vague clauses. | Recommends a cold, warm, hot, mirrored or shared site from downtime tolerance and budget. It audits sample SLAs for vague terms and compares Blue MTTR with the SLA (A-07). | A-07 (Ahmed, Not Started) |
| M12-03 | Mandatory (P1) | CSIRT escalation matrix and live breach-notification countdown (GDPR 72 h, Egypt PDPL). | CSIRT escalation matrix plus a live breach-notification countdown (GDPR 72 h; PDPL as its text says) with a draft notice (A-08). | A-08 (Ahmed, Not Started) |
| M12-04 | Mandatory (P1) | Automated AAR from Blue timelines: MTTD/MTTC/MTTR vs SLA + policy-update recommendations. | When an incident closes, an AAR is built from Blue's timeline: MTTD/MTTC/MTTR versus SLA and policy-update suggestions (A-08). | A-08 (Ahmed, Not Started) |

### E01-E08 — Stretch & bonus modules E01-E08 (owner: see each row)

| ID | Priority | SRS requirement (short) | Our design | Tasks |
|---|---|---|---|---|
| E01-01 | Stretch (P2) | Adaptive WAF / rate-limit evasion (403/429 -> change timing, encoding or route). | Stretch (Y-12): on 403/429 from ModSecurity the agent changes timing, encoding or route, and logs the switch. Not started; only after the P0/P1 work. | Y-12 (Yassin, Not Started) |
| E02-01 | Stretch (P2) | Concept-drift detection and safe fallback on an unseen attack variant. | *Draft:* Stretch (G-05): a modified attack must be detected, flagged low-confidence, or fail safely, with the blind spot explained. | G-05 (Ganna, Not Started) |
| E03-01 | Stretch (P2) | Conflicting regulatory obligations detector with human legal review. | Conflicting obligations (e.g. GDPR vs PDPL residency or deletion) are flagged and shown side by side for a human (A-04, OQ-04). | A-04 (Ahmed, Not Started) |
| E04-01 | Stretch (P2) | Unified RBAC & SSO simulation across portals with tamper-evident append-only audit log. | Stretch (H-11): role checks in the console; each audit row stores the hash of the previous row, and a script detects edits. | H-11 (Hamza, Not Started) |
| E05-01 | Stretch (P2) | FinOps: per-run LLM token usage, cost and latency per module; token budgets; unit economics on the Admin dashboard. | *Draft:* G-14: the shared LLM client logs tokens, latency, model, role and run per call. Token budgets per run; the Admin page and reports show tokens, latency and estimated API cost. | G-14 (Ganna, Not Started), H-11 (Hamza, Not Started) |
| E06-01 | Bonus (P3) | AI quality gates (citation validity, PoC precision, XAI completeness) and provider fallback / queuing on LLM timeout. | *Draft:* G-14: on LLM timeout, retry once, then use a smaller local model or queue. Quality gates come from the verifiers, citation checks and the explanation schema. G-09 tests the timeout. | G-09 (Ganna, Not Started), G-14 (Ganna, Not Started) |
| E07-01 | Bonus (P3) | End-to-end trace timeline: asset -> exercise -> chain -> alert -> SOAR -> residual risk -> AAR. | *Draft:* Trace page (G-10): pick a run_id and see finding -> alert -> incident -> action -> risk change, each labelled AI-generated, verified or human-approved. | G-10 (Ganna, Not Started) |
| E08-01 | Bonus (P3) | Chaos resilience (duplicates, out-of-order, malformed JSON -> 422, peer outage) and live closed-loop evasion round. | *Draft:* Fault tests (H-08, G-09): duplicates, out-of-order and malformed events (422) and GRC down (stale cache). Closed-loop evasion round as a stretch (T-05). | G-09 (Ganna, Not Started), H-08 (Hamza, Not Started), T-05 (Yassin, Not Started) |

## 6. Dependencies and open questions (answers due at Gate 1)

- **DEP-01** (owner: Yassin) — *Confirmed (Yassin, 6 Dec 2026):* JSON Schema 2020-12 files in `contracts/schemas` + OpenAPI 3.1 in `contracts/openapi.json` (3.1 uses the same schema dialect). Times: UTC ISO 8601 with milliseconds and `Z`. We use OpenAPI 3.1, not 3.0, on purpose (D-024): it is the current 3.x release, FastAPI produces it by default, and it shares the JSON Schema 2020-12 dialect, so each schema exists once. Every envelope has `schema_version`. Tag v1.0 at Gate 1; after that only additive changes. Checked: `contracts/openapi.json` is 3.1.0 and the six schemas declare 2020-12. *Update 10 Dec 2026:* the contracts are frozen at version 1.0.0 (PR #47, D-025; Y-02 Completed). No git tag `v1.0` is set.
- **DEP-02** (owner: Ganna) — *Proposed:* the normalizer puts `X-Exercise-Run-ID` and `X-Attack-Stage` only in `labels` (normalized_event schema, `additionalProperties: false`). Feature code builds the matrix from a fixed column list that excludes `labels`; a CI test (G-04) fails if a label column appears.
- **OQ-01** (owner: Ganna) — *Proposed:* all LLM work runs on local Ollama models (D-006: planner gemma4:e4b-it-qat, triage/GRC qwen3.5:4b, embeddings nomic-embed-text). No external API receives lab data. Budget = per-run token caps in the shared client (G-14); the Canvas shows what the same runs would cost on an API, from measured token counts.
- **OQ-02** (owner: Yassin) — *Confirmed (Yassin, 6 Dec 2026):* the planner sees a summary per response (status, key headers, first N characters, diff vs baseline), not the full body; the session store keeps the facts; hard step budget and duplicate-payload hashing stop loops (Y-09). Not built yet.
- **OQ-03** (owner: Hamza) — *Confirmed (Hamza, 7 Dec 2026):* FortiGate REST API, OPNsense API, iptables over SSH, AD account disable (LDAP/PowerShell); Cisco ASA log parsing only (licence, H-04). All behind one action interface with dry-run and rollback (H-07).
- **OQ-04** (owner: Ahmed) — *Confirmed (Ahmed, 10 Dec 2026):* a conflict screen shows both obligations side by side with the exact quote, document, page and article, plus a decision box for the human reviewer (A-04).

## 7. Priorities and release gates

| SRS gate | Exit criteria | TRIAD target | Tasks |
|---|---|---|---|
| Gate 0 Kickoff & DevSecOps | Branch protection, PR template, .gitignore, secret scanning | Done (5 Dec) | H-01 |
| Gate 1 Architecture Review Board | This SRS + Business Canvas + frozen OpenAPI/JSON schemas; 10-min review | Pack ready by Sun 13 Dec; review when called (D-024). **Risk (9 Dec):** contracts not frozen yet (Y-02 Not Started, no v1.0 tag) | O-11, O-12, Y-02, Y-01 |
| Gate 2 Alpha smoke test | docker-compose up with mocks; API-01 -> API-03 -> API-04 without schema errors | End W3 | G-13 |
| Gate 3 Chaos QA | Fault tests, videos, reports with 3-4 ADRs | End W4 | G-09, Y-13, O-10, A-11 |
| Gate 4 Production & Purple demo | Live demos, joint Purple demo, oral defense | W5 | Y-14, G-12 |

Priority mapping: SRS P0/P1 = our P0/P1 (planned hours). SRS P2/P3 = our P2 stretch, except E05-01 FinOps and E07-01 trace view, which we plan as P1 because the report rubric and the bonus use them.
