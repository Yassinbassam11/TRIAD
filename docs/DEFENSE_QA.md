# DEFENSE_QA.md — Oral Defense Question Bank

> Every member adds at least 10 questions + short answers for their own module (DOC-05). In mock defenses, questions go to someone who did **not** build that module.
> Answers must describe what *our* code does. If something is not implemented, say so.

## Integration (everyone)

| # | Question | Answer owner | Answer (fill in) |
|---|---|---|---|
| 1 | Trace exercise run X from asset profile to AAR. Which tables and endpoints are involved? | Yassin | |
| 2 | What happens if Blue sends the same incident twice? Show the code. | Hamza | Nothing changes twice. GRC inserts with `ON CONFLICT DO NOTHING` on two unique keys: `event_id` (same event again) and the incident ID (a second "create"). It answers 202 `duplicate`, and only a new event may change a risk (`services/grc/grc/pg_store.py`, `save()` in `grc/api/app.py`). Blue keeps the same `event_id` when it retries. |
| 3 | What happens if GRC is down when Red starts? | Ganna | |
| 4 | How do you tell an AI-generated conclusion from a verified observation in the UI and the data? | Ganna | |
| 5 | Why REST + outbox instead of a message broker? | Yassin | |

## CNC 418 Red

| # | Question | Answer owner | Answer |
|---|---|---|---|
| 1 | Show where the allowlist is defined. Can the LLM or a config file change it? | Yassin | |
| 2 | How do you stop DNS rebinding? | Yassin | |
| 3 | How does the blind SQLi oracle avoid false positives from network jitter? | Omar | |
| 4 | How is a chain represented in SARIF? | Yassin | |
| 5 | Why does the bait endpoint never produce a finding? | Omar | |

## CNC 411 Blue

| # | Question | Answer owner | Answer |
|---|---|---|---|
| 1 | Why is Kerberoasting a rule and DNS tunneling an ML detection? | Omar | |
| 2 | Show how a FortiGate log and an OPNsense log become the same event. | Hamza | The tag picks the parser. `parse_fortigate` reads `key=value`, `parse_opnsense` reads the filterlog CSV; both call `make_event` with the same fields, and FortiGate `deny` and OPNsense `block` both become `action: deny` (`normalize/network.py`, `FORTI_ACTION`, `FILTER_ACTION`). The original line stays in `raw_log`. |
| 3 | How did you avoid label leakage in the dataset? | Ganna | |
| 4 | What does the analyst see before approving host isolation? | Omar | |
| 5 | What stops the system from blocking the domain controller? | Omar | |

## CNC 419 GRC

| # | Question | Answer owner | Answer |
|---|---|---|---|
| 1 | Why can't cosine similarity establish "equivalent"? What does your engine require? | Ahmed | |
| 2 | Show the seeded conflict and why it is a real conflict, not an overlap. | Ahmed | |
| 3 | Explain RTO + WRT ≤ MTD and why RPO is separate. | Ahmed | |
| 4 | Formulate the optimizer: variables, constraints, objective. | Hamza | x_s is 0 or 1 for each safeguard s. Maximise the sum of r_s·x_s (risk points removed). The sum of c_s·x_s must be at most the budget, and at most one safeguard per risk. It is a grouped knapsack, solved exactly by dynamic programming, no LLM (`grc/optimizer/solver.py`); 600 random cases match brute force. |
| 5 | Why doesn't containment reduce residual risk? | Ahmed | |

## Infrastructure, logs, containment and console (Hamza's modules)

| # | Question | Answer owner | Answer |
|---|---|---|---|
| 1 | How do you know the lab cannot reach the internet or the university network? | Hamza | `scripts/preflight.py --exercise` tests it before every session: two public addresses must be unreachable, the targets' Docker network is `internal`, and ports are published only on the chosen address. One FAIL means we do not start. At home it fails on purpose, because Wi-Fi is on. |
| 2 | The same log line arrives twice. What happens? | Hamza | `event_id` is a SHA-256 of source, host and raw line, and it is the primary key of `blue.events`. The second insert does nothing. Live: 712 raw rows gave 359 events. Limit: two real events with exactly the same text, time included, count as one. |
| 3 | A device changes its log format. Do you lose logs? | Hamza | No. The raw line is stored before parsing. A line the parser does not know goes to `blue.dead_letter` with the reason, and the worker continues. It happened with our real firewall: on 20 Dec OPNsense sent 314 lines in the old BSD format. They were stored, so after the fix we could read all of them again. |
| 4 | An attacker stops the log agent. What do you see? | Hamza | Each agent sends a heartbeat every 60 s. After 3 minutes without a row we write `source_silent` (T1562.006), which becomes an alert. If all sources are silent together it is one `pipeline_silent`: probably the cable, not an attack. |
| 5 | What stops the system from cutting off its own network? | Hamza | `check()` in `soar/base.py` runs before anything is sent. The lab ranges and the never-block list (gateways, DC01, web proxy) are constants in code, not in `.env` and not from an LLM. GRC can add protected assets, never remove one. |
| 6 | What if the device says OK but the block did not work? | Hamza | We do not trust the answer. `verify()` reads the state back from the device. If the block is not there we roll back, and the status is `failed_containment`; the page says "NOT contained" in red. |
| 7 | Why two locks for a real action? | Hamza | The request must say `execute`, and `blue-soar` must run with `SOAR_ALLOW_EXECUTE=true`. So a bug in the gate alone cannot change a device. The default is a dry run. |
| 8 | Can an admin change the audit log without anyone noticing? | Hamza | A service role cannot update or delete, and a trigger refuses it for the admin too. An admin could switch the trigger off, but each row holds the hash of the row before, so `audit_verify()` shows the edit. Limits: someone who recalculates every later hash, or deletes only the newest rows, is not caught; that needs a copy of the last hash somewhere else. |
| 9 | The analyst clicks Approve. In which order do things happen? | Hamza | 1. The audit row is written; if that fails, nothing is sent. 2. The gate checks that the proposal is still open. 3. `blue-soar` runs guard, execute, verify. 4. The page shows the device result, not only "approved". |
| 10 | How do you prove a virtual patch works and breaks nothing? | Hamza | We replay Red's own PoC before (200, logged in) and after (403), then variants, then normal logins that must not change. If a check fails the patch is removed. The block must come from our rule, not from another CRS rule. |
| 11 | Why no virtual patch for BOLA? | Hamza | The request looks normal; only the application knows who owns the order. A WAF rule would block everyone or nobody, so the tool refuses and the code must be fixed. |
| 12 | Did you test on real Cisco or FortiGate devices? | Hamza | Cisco: no, only simulated ASA lines, and the report says so. FortiGate: the parser and adapter are written, but not tested on the FortiGate VM yet. Update this answer after the lab session. |
