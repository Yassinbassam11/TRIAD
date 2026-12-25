# CNC 411 report: Hamza's sections (H-10)

Draft text for Omar's report (O-10). Three sections, about 4.5 of the 8–10 pages: **architecture and lab**,
**§4-A log collection and schema**, **§4-C vendor-neutral containment**. Video parts are in
[DEMO_411_HAMZA.md](DEMO_411_HAMZA.md).

How to read this file:

- Every claim points to code or to a file in `docs/evidence/`. A number we have not measured is `TODO(result)`.
- Status, checked on 2026-12-24: ✅ merged on `main` · 🟡 built, in an open PR · 🔬 needs the next lab session
  (the cable link itself is built and tested, 20 Dec) · ❌ not built.
- Parts owned by Omar (rules, triage, policy gate, incidents) and Ganna (ML: dataset, models, evaluation) are only
  named here, so the report links them in one place; they write those sections. The ML section is
  `REPORT_411_GANNA.md` (🟡 #197).
- Before the PDF: update the status markers, replace every `TODO(result)`, and cut to the page budget.

---

## 1. Architecture and lab (1.5 pages)

### 1.1 Where the lab runs

Following Dr. Hataba's notice of 14 Dec 2026 (issue #95), the work is split in two:

- **EVE-NG (Omar's laptop):** only the network and the victim endpoints. OPNsense with Suricata (perimeter),
  FortiGate-VM (H-04: placement and steps ✅ #94, cabling fixed for the EVE Cloud ✅ #165, ❌ not built yet), Windows
  Server DC01 (AD, Sysmon), LNX-APP01 (Ubuntu, auditd). There is no Kali VM (Dr. Hataba): the O-02 attack-runner runs
  as Python on Omar's laptop through a VMware host-only adapter and an EVE Cloud, so its traffic still enters the lab
  at 10.10.30.50 and passes the firewalls (D-034).
- **docker-compose.yml (services host, Hamza's laptop):** every service (D-031). Blue (ingest API, Fluent Bit
  aggregator, normalizer, SOAR service `blue-soar`), GRC, the shared console, the Red agent and its web targets, the
  local LLM (`llm`, Ollama) and Postgres 16. A clean clone starts all of it with `docker compose --profile all up`
  (README; checked in CI, H-14 ✅ #123); LAB_SETUP §9 lists what runs in EVE-NG and what runs in compose.
- **The link:** one Ethernet cable between the two laptops extends the lab management network `lab-mgmt`
  (10.10.99.0/24) to the services host (10.10.99.10). Nothing else is bridged, and the services host has no gateway
  into the lab except static routes to the three lab segments ([LAB_LINK.md](../lab/LAB_LINK.md), ✅ #98).
  **Built and tested on 20 Dec** with Omar ([evidence](../evidence/lab/H-03/2026-12-20_lab-link_omar-laptop.md),
  ✅ #162): the link (L1), the isolation check with clock offset +0.935 s to DC01 (L3, P7), OPNsense syslog reaching
  the collector (L4: 17, then 54 and 210 events per 10 min during attack runs), the SOAR paths to OPNsense, DC01 and
  LNX-APP01 (L6) and no IPv4 on the EVE host's cable side (L8) pass; the agent tests (L5, L7) wait for the Fluent Bit
  agents. The services host publishes the APIs on 10.10.99.10 but keeps Postgres on 127.0.0.1 (✅ #164).

| Segment | Network | Hosts |
|---|---|---|
| DMZ | 10.10.10.0/24 | web proxy 10.10.10.20 |
| Internal | 10.10.20.0/24 | DC01 10.10.20.10, LNX-APP01 10.10.20.30 |
| Attacker | 10.10.30.0/24 | attack-runner 10.10.30.50 (Omar's laptop, D-034) |
| lab-mgmt | 10.10.99.0/24 | OPNsense 10.10.99.1, FortiGate mgmt 10.10.99.2, services host 10.10.99.10 |

Isolation is checked by `scripts/preflight.py` before every exercise (✅; P4 and P7 automated, ✅ #97): `.env`
is not in git, published ports bind only to the chosen address, internal Docker networks have no route out, SOAR
device addresses are lab addresses, Red's hard-coded allowlist matches the approved one (P4), and the clock is within
the limit of the shared NTP source (P7, needed to compare MTTD across machines). A full rebuild from a clean clone is
documented step by step and was run once on 14 Dec ([LAB_SETUP.md](../lab/LAB_SETUP.md) §10,
[evidence](../evidence/infra/2026-12-14_h09-clean-rebuild_services-host.txt), ✅ #97).

### 1.2 The Blue pipeline

Figure: the Blue part of [ARCHITECTURE.md](../ARCHITECTURE.md) §7, which now shows what is built: raw logs go to
**Postgres** `blue.raw_events`, not Redis as the early plan said (D-009 superseded by D-022).

1. **Collect** (H-05, ✅): Fluent Bit everywhere. Agents on DC01 and LNX-APP01; one aggregator container receives
   syslog from the firewalls (5514 OPNsense + Suricata, 5515 FortiGate, 5516 Cisco ASA ✅ #102); a forwarder ships
   the web proxy's access and ModSecurity logs (✅ #99). All of them `POST /ingest/raw` with a token; nothing is
   parsed on the way.
2. **Store raw** (✅): blue-api writes each record unchanged to `blue.raw_events`. The tag `<source>.<host>` must
   name a known source, else 422.
3. **Normalize** (H-06, ✅): a worker reads new raw rows in order, picks the parser by source, and writes one
   `normalized_event` per line to `blue.events`.
4. **Enrich** (✅): each event gets `asset_id` and `criticality_tier` from GRC's asset profiles (API-01).
5. **Detect, triage, decide** (Omar O-03…O-05, 🟡 #179, #180, #121): rules read `blue.events`; a local LLM writes a
   short brief for the analyst; the policy gate decides auto / approval / deny. The ML models (Ganna, G-03…G-05) are
   **not part of this live pipeline**: they are evaluated offline on events exported from the lab runs, and no service
   sends a model score to the gate.
6. **Contain** (H-07, ✅ code, 🔬 lab test): the `blue-soar` service (✅ #127) carries out the gate's decision
   through the SOAR adapters and logs every step (section 3).
7. **Report** (O-06, 🟡 #181): the incident with MTTD/MTTC/MTTR goes to GRC (API-04).

**Reliable delivery** (H-08, ✅, [evidence](../evidence/blue/2026-12-09_h08-reliable-delivery_services-host.txt)):

| Problem | What happens | Shown live |
|---|---|---|
| Same line sent twice | `event_id` = hash of source, host and raw line, so the second copy is a duplicate | 712 raw rows → 359 events, 353 duplicates |
| Line no parser knows | Stored in `blue.dead_letter` with the reason; the worker continues | 2 bad lines → 2 dead letters |
| Database restart | Worker waits and retries; no crash, no lost line | yes |
| GRC down or profiles expired | Last profiles kept, every event marked `stale_context: true` | unit tests only |
| Late event | `ingested_at` stored next to `timestamp_utc` | 359 of 359 events |
| Fluent Bit or Blue down | Forwarder keeps unsent chunks on disk and retries | yes, proxy forwarder (✅ #99) |
| Collector reached from the lab | O-02 run markers sent from Omar's laptop over the cable | 6 of 6 markers stored (20 Dec) |

---

## 2. §4-A: Log collection, unified schema, high-signal artifacts (1.5 pages)

### 2.1 One schema for every vendor

Every parser returns the same `normalized_event`
([schema](../../contracts/schemas/normalized_event.schema.json), frozen contract shared with Red and GRC). Field
names follow the Elastic Common Schema where one exists (`src_ip`, `user`, `url`, `http_method`, `user_agent`).

| Group | Fields |
|---|---|
| Required | `event_id`, `timestamp_utc`, `source`, `host_id`, `raw_log` |
| Network | `src_ip`, `dst_ip`, `src_port`, `dst_port` |
| Who / what | `user`, `process`, `event_code`, `action`, `mitre_hint` |
| Context from GRC | `asset_id`, `criticality_tier` |
| Exercise only | `labels` (`exercise_run_id`, `attack_stage`), never used by detection (DEP-02) |

Design rules we can defend:

- **One vocabulary for `action`.** A FortiGate `deny`, an OPNsense `block`, an ASA `Deny` and an ACL `denied` all
  become `deny`; a Windows 4625, an SSH "Failed password" and an ASA 605004 all become `logon_failure`. One
  detection rule then fires on any vendor (411-G1).
- **Never guess.** A line the parser recognises but has no rule for keeps only its `event_code`; a line it does not
  recognise goes to the dead-letter table with the reason. A format change raises an error instead of producing a
  half-filled event.
- **Time in UTC with milliseconds.** A device time without a zone is read as UTC, and the clocks are checked by
  preflight P7.
- **`raw_log` is always kept**, so an analyst (and the LLM triage) can see the original line.
- **`mitre_hint` is only a hint** set by fixed rules (for example 4769 with RC4 → T1558.003); detection decides.

### 2.2 Sources and parsers

| Source | Parser | What is read | Status |
|---|---|---|---|
| OPNsense filterlog, Unbound DNS | `normalize/network.py` | RFC 5424 or BSD syslog: block/pass with addresses; DNS queries | ✅, 🟡 BSD ([evidence](../evidence/blue/2026-12-23_h06-real-opnsense-waf-lines_services-host.md)) |
| Suricata (on OPNsense) | `network.py` | alert SID and signature as `rule_name` | ✅ |
| FortiGate | `network.py` | key=value traffic, IPS and event logs | ✅ code, 🔬 real device (H-04) |
| Cisco ASA / FTD | `normalize/cisco.py` | ACL deny/permit, built connections with direction, logins, threat detection | ✅ #102, **simulated**: no Cisco device |
| Windows Security (DC01) | `normalize/windows.py` | 12 event IDs (table 2.3) | ✅ |
| Sysmon (DC01) | `windows.py` | 10 event IDs (table 2.3) | ✅ |
| Linux auth / syslog (LNX-APP01) | `normalize/linux.py` | SSH logins, sudo | ✅ |
| auditd (LNX-APP01) | `linux.py` | rule keys: exec, sudoers, cron, systemd, privesc, outbound | ✅ |
| Web proxy + ModSecurity | `normalize/web.py` | every request; CRS alerts only past CRS's own anomaly threshold; `deny` only when ModSecurity itself blocked | ✅ #99 |
| O-02 attack-runner | `network.py` | run markers (start / end, run ID, runner's clock) as source `other`, `run_marker` | ✅ #163 |

The Windows and Linux parsers were tested on real exports from DC01 (Omar, H-03) and synthetic lines; the
firewall parsers on lines written in each vendor's documented format. OPNsense lines from the lab already reach
`blue.raw_events` over the cable (L4, 20 Dec). **31,738 real lines** of DC01, LNX-APP01 and OPNsense, from 27 O-02 runs,
give one valid event each, all with the asset and its tier
([evidence](../evidence/blue/2026-12-24_h06-real-lines-every-lab-host_services-host.md)). In the lab session
of 24 Dec, 56,273 live events of the same three hosts all had their asset, and 95% reached Postgres within 7 s
([evidence](../evidence/blue/2026-12-24_lab-attack-runs_services-host.md)). The first live DC01 lines were **not** readable: the agent sends another format than the export we had tested.
We fixed the parser during the session; after that the acceptance run had 0 unknown lines (R1).

### 2.3 High-signal artifacts

We collect the events that the five handout techniques leave behind, not everything:

| Technique (handout §4-D) | Artifact we collect | Where it is set |
|---|---|---|
| T1558.003 Kerberoasting | 4769 with ticket encryption 0x17 (RC4) | `windows.py` |
| T1110.003 Password spraying | 4625, 4771 (many users, one source); SSH "Failed password" | `windows.py`, `linux.py` |
| T1053 / T1548 cron, sudo abuse | auditd keys `cron`, `sudoers`, `privesc`; sudo lines | `linux.py`, auditd rules in LAB_SETUP §6 |
| T1557.002 ARP poisoning | OPNsense kernel warning `arp: <ip> moved from <mac> to <mac>` → `arp_change` (needs `kernel` in OPNsense's remote logging) | `network.py` ✅ #163 |
| T1071.004 DNS tunnelling | Unbound query log (long or high-volume names); Sysmon 22, both filling `dns_query` (✅ #122) | `network.py`, `windows.py` |
| Persistence | Sysmon 12/13/14 on `\CurrentVersion\Run`; WMI 19–21 (T1546.003); 4720, 4728 | `windows.py` |
| Web attacks (Red's targets) | ModSecurity CRS rule ID and message (T1190), scanner tags (T1595.002) | `web.py` ✅ #99 |

### 2.4 Endpoint performance and stealth coverage

- **Agent cost:** Fluent Bit on DC01 used 0.1% CPU and 12 MB RAM (24 Dec, [evidence](../evidence/blue/2026-12-24_lab-acceptance_services-host.md)). That is the idle value.
  During an AD attack run it used **0.3% CPU and 13 MB** over 60 s (25 Dec, run AD04, [evidence](../evidence/blue/2026-12-25_lab-runs-video_services-host.md)).
- **Stealth coverage:** the agents read the OS logs. An attacker who stops the agent cannot change past events,
  because they are already stored on the services host. What the attacker does leave is a gap, and the gap itself is
  detected (H-08, ✅ #110):
  - The DC01 and LNX-APP01 agents send a heartbeat every 60 s. A host with no row for 3 minutes becomes one
    `source_silent` event (`mitre_hint` T1562.006, Indicator Blocking), and `source_resumed` when it is back.
    Firewalls send syslog only, so they get 15 minutes. All limits are settings.
  - If every source goes quiet at once, that is the cable or the collector, not an attack on one host. It becomes
    one `pipeline_silent` event instead of one per host.
  - Omar's rules (O-03) split the two: R-SILENT-01 turns `source_silent` into a security alert through the policy
    gate, with no automatic containment (there is no attacker address, and it may be a reboot). R-HEALTH-01 turns
    `pipeline_silent` into a pipeline-health notice, kept out of the detection metrics, so a cable test never
    counts as a detected attack.
  - Live test with two real Fluent Bit agents: stopping the DC01 agent gave `source_silent` for DC01 with asset
    AST-DC01 (tier 1); stopping both gave exactly one `pipeline_silent`
    ([evidence](../evidence/blue/2026-12-15_h08-source-silence_services-host.md)). The same passed in the
    lab with the real 60 s / 3 min timing (24 Dec, L7 and L9): agent stopped on DC01 → `source_silent` DC01, cable out →
    one `pipeline_silent`, and the line sent meanwhile arrived 23 s after reconnecting ([evidence](../evidence/blue/2026-12-24_lab-acceptance_services-host.md)).
  - Known limit: firewall syslog is UDP, so lines sent during a cable outage are lost; `pipeline_silent` makes that
    window visible instead of silent.

---

## 3. §4-C: Vendor-neutral containment and human in the loop (1.5 pages)

### 3.1 One interface, four adapters

Every containment action is an `Action` (what, target, who asked, why, incident ID, time to live) carried out by an
`Adapter` with three methods: `execute`, `verify`, `rollback` (`services/blue/blue/soar/base.py`). The playbook
says *what* (`block_ip`); the adapter knows *how* on one device.

| Action | Adapter | How | Status |
|---|---|---|---|
| `block_ip` | OPNsense | add the IP to alias `TRIAD_BLOCK` (REST API); a floating rule drops it | ✅ lab, 24 Dec |
| `block_ip` | FortiGate | quarantine via REST API, expires by itself after the TTL | ✅ code, not run on the device |
| `isolate_host` | OPNsense | alias `TRIAD_ISOLATE`: traffic only to/from lab-mgmt | ✅ code, 🔬 |
| `disable_account` | Windows AD | WinRM to DC01: `Disable-ADAccount`, verify with `Get-ADUser` | ✅ lab, 24 Dec |
| `isolate_host` | Linux | SSH to LNX-APP01: iptables chain `TRIAD_ISOLATE`, keeps loopback and lab-mgmt | ✅ in the lab (25 Dec) |

Two firewall vendors and two operating systems share one interface and one runner, so adding a vendor means one new
class and no change to the playbooks (411-R3).

**One service.** The runner is the compose service `blue-soar` (✅ #127, API in
[SOAR_API.md](SOAR_API.md)): the policy gate asks for an action over HTTP, rolls it back, or reads its steps. The CLI
`python -m blue.soar` runs the same code for lab tests. The service holds the lab files the adapters need (SSH key,
known_hosts, lab CA) in a read-only folder that git ignores, and publishes no port on the host.

### 3.2 Safety, in the order it is checked

The runner (`soar/runner.py`) never sends anything before these pass:

1. **Hard-coded guard** (`base.check`, constants in code, never from `.env` or an LLM): target only in the three lab
   segments; never-block list from SRS M07-03 (all gateways, DC01, the web proxy); lab-mgmt can never be a target;
   accounts `Administrator`, `krbtgt`, `da_admin` can never be disabled; GRC assets marked `protected` are added.
   Disabling one user on DC01 is allowed, because it does not cut DC01 off.
2. **Device address in the lab** and its TLS certificate checked against our own CA bundle.
3. **Dry-run by default, two locks.** A device changes only when the request says `execute` **and** the service runs
   with `SOAR_ALLOW_EXECUTE=true`, so a bug in the gate alone cannot block anything. Only the gate, holding the
   `SOAR_API_KEY`, is served. If GRC's protected-asset list was never loaded, an execute is denied (fail closed); if
   GRC is down later, the last list is used and the reply says it is stale.
4. **Verify after every change.** If the device does not show the change, the runner rolls back and the status is
   `failed_containment`; reported to GRC in the incident, it never lowers residual risk (A-06).
5. **Every step is a row** in `blue.soar_actions` (guard, plan, execute, verify, rollback) with who, why and the
   incident.
6. **Blocks expire.** `block_ip` lives 30 minutes, then the expiry loop inside `blue-soar` undoes it under the same
   action ID; account disable and isolation stay until a human rolls them back
   ([evidence](../evidence/blue/2026-12-09_h07-soar-log-expiry_services-host.txt)).

The service was checked live on the compose stack, called from another container as the gate will call it: plan,
second lock, DC01 denied, key refused without it, no host port
([evidence](../evidence/blue/2026-12-17_h07-soar-service_services-host.md)).

### 3.3 Human in the loop with the explanation

The policy gate (Omar, O-05, 🟡 #121, draft) decides per action: the SOAR guard runs first and its refusal is final
(one never-block list, not two); no valid explanation means deny; stale context, Tier 1–2 or an unknown asset, any
action other than `block_ip`, a source outside the allowed range, or confidence below 0.80 means analyst approval;
only a self-expiring `block_ip` on a Tier 3–4 asset is automatic. LLM triage is not an input, so the model can never
make an action automatic.

- **Approval screen** (O-08, 🟡 #176): the explanation next to the Approve / Reject buttons: rule or top features, the
  cited log events, confidence shown apart, never alone. A proposal with only a score cannot be approved. A reason is
  required. "Approved" is not shown as "blocked": the page is green only when the device confirmed the change; a dry run
  is yellow; a refusal, a failure or no answer is red. Checked live with the real gate and `blue-soar`; the device was a
  pretend one ([evidence](../evidence/ui/2026-12-22_o08-soc-page_services-host.md)).
- **AI brief next to the alert** (O-04 text, shown by O-08): advice only. Each sentence names the events it cites or
  says that it cites none, and the page says it can be wrong, because the model reads log text an attacker can write.
- **Audit before action** (H-11, ✅): the console writes the approval to the append-only, hash-chained audit log
  **before** anything runs; if the row cannot be written, nothing is done (`services/console/console/context.py`).
  An Admin button re-checks the hash chain.

### 3.4 Virtual patch from Red's finding (411-I2)

A web flaw is not contained by blocking an address. For a SQL injection that Red has proven, `virtual_patch.py` (O-07,
🟡 #177) writes one ModSecurity rule for exactly that method, page and parameter, and proves it by replaying Red's own
PoC ([evidence](../evidence/blue/2026-12-22_o07-virtual-patch_services-host.md)):

| Request | Before | After |
|---|---|---|
| Red's PoC (login bypass) | 200, logged in | 403 |
| Same attack with an upper-case path or a trailing slash | 200, logged in | 403 |
| Normal logins and the home page | unchanged | unchanged |

If the PoC still works, normal use changes, or a variant gets through, the tool removes the patch again. The code is not
fixed, so the incident is "contained", not "remediated". Only SQL injection is supported: a WAF cannot know which order
belongs to which customer, so a BOLA finding is refused. The approver is typed on the command line; the gate does not
handle this action yet.

**One attack through the whole chain** ([evidence](../evidence/blue/2026-12-22_web-run_services-host.md), one laptop, no
lab network): Red's attack → WAF alert → incident linked to Red's finding → patch → `contained` → accepted by GRC. With
the log forwarder running: alert after 1.4 s, contained 7.8 s later. The second number is a script's time, not a person's.
The first run took 39.8 s to detect, because the forwarder had only just started.

### 3.5 Results

Lab session of 24 Dec (H-07 acceptance, one command: `scripts/lab/acceptance.py`, ✅ #109): 14 PASS, 1 FAIL, 1 SKIP
([evidence](../evidence/blue/2026-12-24_lab-acceptance_services-host.md)).
The rehearsal on the local stack already shows the guard: `block_ip 10.10.20.10` with `--execute` was denied with
nothing sent, and the four adapters produced their dry-run plans (DRY, not counted as results)
([evidence](../evidence/blue/2026-12-22_lab-acceptance-rehearsal_services-host.md)).

| Test | Expected | Result |
|---|---|---|
| OPNsense `block_ip` 10.10.30.50 while the attack-runner pings | ping stops; rollback → ping back | PASS: verified on the device after 2.8 s, rollback works |
| FortiGate `block_ip` 10.10.30.50 (quarantine of the attack-runner, #94) | attack-runner cut off; rollback → back | SKIP: not run on the device, no API key (H-04) |
| AD `disable_account helpdesk01` | logon fails; rollback → works | PASS: verified after 5.8 s, rollback works |
| Linux `isolate_host 10.10.20.30` | only lab-mgmt reaches it; rollback → normal | 24 Dec **FAIL**: isolated after 4.4 s, but the check after the rollback was wrong ([cause and fix](../evidence/blue/2026-12-24_h07-s4-rollback-check_services-host.md)). 25 Dec **PASS** with the fix: verified after 2.6 s, rollback works ([evidence](../evidence/blue/2026-12-25_h07-s4-repeat_services-host.md)) |
| `block_ip 10.10.20.10` (DC01) with `--execute` | denied by the guard, nothing sent | PASS: denied by the guard, nothing sent |
| Time from decision to verified action | seconds | automatic block: 0.7 s from the gate's decision, 6.9 s from the attack line (LNX02). With a person's approval: 5.6 s to disable an account on DC01 (AD04, [evidence](../evidence/blue/2026-12-25_lab-runs-video_services-host.md)) |

Known limits:

- An OPNsense block stops new connections only. In the lab the attacker's open SSH session lived 98 s longer and changed
  a cron file after the block ([evidence](../evidence/blue/2026-12-24_lab-attack-runs_services-host.md)). Killing open connections is not built.
- An OPNsense line in the old BSD format has no zone or fraction, so its time is only right to the second and only if
  the firewall's clock is in UTC. The lab setting is RFC 5424.
