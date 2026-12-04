# LAB_SETUP.md — Isolated Lab Plan

> Status: **Draft**. Owner: Hamza (H-02, H-03, H-04, H-09) with Omar (H-03 host). IP values are proposals — replace them with the real plan and keep GRC's asset register in sync.

## 1. Hard rules

1. Lab VMs have **no NAT/bridged adapter** during exercises. Only host-only/internal networks.
2. Docker network `lab_targets` is `internal: true`.
3. Platform ports bind to `127.0.0.1` or the management segment only.
4. No lab credential is reused anywhere else. Credentials live in `.env` (never committed).
5. Run `make preflight` before every session and every demo.
6. Snapshot every VM as `clean-baseline` and revert after destructive tests.

## 2. Hardware (from the team, 4 Dec 2026)

| Member | Machine | RAM | GPU | Free disk | Role in the lab |
|---|---|---|---|---|---|
| Omar | i7 13th gen | 40 GB | RTX 4060 8 GB | 100 GB | **EVE-NG host** (VMware Workstation) + Ollama for Blue |
| Yassin | Dell G15 5530, i7-13650HX | 16 GB | RTX 4060 8 GB | 100 GB (after cleanup) | Red stack in Docker Desktop + Ollama for Red |
| Hamza | (to confirm in H-02) | 16 GB expected | — | 30+ GB expected | Services host (Postgres, GRC, Blue, Fluent Bit, Streamlit) |
| Ganna | (to confirm) | — | — | — | Ollama for GRC and ML work |
| Ahmed | — | 7 GB | 6 GB | — | Development only (no Docker, no LLM) |

Rule: nobody adds or buys hardware. Docker Desktop must not run on the EVE host (Hyper-V breaks VMware nesting). Full install list: `docs/PLAN.md` section 6.

## 3. Placement (decided in D-022, see `docs/PLAN.md` section 9)

| Host | Components |
|---|---|
| Omar's laptop | EVE-NG: OPNsense + Suricata, FortiGate-VM, Windows Server DC, Ubuntu, Kali. Windows client only if 30+ GB free. Ollama (Blue triage) |
| Yassin's laptop | Docker Desktop: Red agent, Juice Shop, crAPI, chatbot target, proxy. Ollama (Red planner) |
| Hamza's laptop | Compose: Postgres + pgvector, GRC and Blue services, Fluent Bit, Streamlit |
| Ganna's laptop | Ollama for GRC and ML work |

Integrated demo: laptops connect through an isolated switch or an offline hotspot (no uplink). Run preflight (H-09) on each host.

## 4. Proposed IP plan

| Segment | CIDR | Gateway | Hosts |
|---|---|---|---|
| lab-dmz | 10.10.10.0/24 | 10.10.10.1 (OPNsense) | 10.10.10.20 proxy (nginx+ModSecurity) → targets |
| lab-internal | 10.10.20.0/24 | 10.10.20.1 | 10.10.20.10 DC01 (horusmart.lab), 10.10.20.21 WS01, 10.10.20.30 LNX-APP01 |
| lab-attack | 10.10.30.0/24 | 10.10.30.1 | 10.10.30.50 Kali |
| lab-mgmt | 10.10.99.0/24 | 10.10.99.1 | 10.10.99.10 collector/platform, 10.10.99.2 FortiGate mgmt, 10.10.99.3 optional Cisco ASA (H-04) |
| docker lab_targets | 172.30.0.0/24 | — | juice-shop, crapi, assist-llm, oob-listener |
| docker platform | 172.31.0.0/24 | — | postgres, apis |

Red allowlist (Y-03): `127.0.0.0/8`, `::1/128`, `10.10.10.0/24`, `10.10.20.0/24`, `172.30.0.0/24`. Nothing else.

## 5. Windows domain (H-03)

- Domain `horusmart.lab`, DC `DC01`.
- Users: 10 normal users (synthetic names), `svc_sql` with SPN `MSSQLSvc/lnx-app01.horusmart.lab:1433` and a weak password (Kerberoasting target), `helpdesk01` (spray target with seasonal password), `da_admin` (protected, never disable).
- GPO: Advanced Audit — Account Logon (Kerberos Service Ticket Operations, Kerberos Authentication Service: Success/Failure), Logon/Logoff (Logon: Success/Failure), Account Management, Process Creation (+ command line).
- Sysmon with sysmon-modular or SwiftOnSecurity configuration.

## 6. Linux server auditd rules (H-03)

```bash
# /etc/audit/rules.d/triad.rules
-a always,exit -F arch=b64 -S execve -k exec
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /var/spool/cron/ -p wa -k cron
-a always,exit -F arch=b64 -S setuid -S setgid -k privesc
```

Apply with `sudo augenrules --load`; check with `sudo auditctl -l`.

## 7. Collector ports

| Source | Transport | Port on collector |
|---|---|---|
| OPNsense filterlog + Suricata | syslog UDP/TCP | 5514 |
| FortiGate | syslog | 5515 |
| Cisco ASA | syslog | 5516 |
| Fluent Bit agents → blue-api | HTTP(S) `/ingest/raw` | 8090 |

## 8. Preflight checks (H-09)

| # | Check | Pass when |
|---|---|---|
| P1 | Docker `lab_targets` network is internal | `docker network inspect` shows `"Internal": true` |
| P2 | A target container cannot reach the internet | `curl -m 3 https://example.com` fails |
| P3 | Lab VMs have no default route to the internet | ping 8.8.8.8 fails from Kali and Ubuntu |
| P4 | Red allowlist contains only lab ranges | Import `red.scope.ALLOWED_NETWORKS` and compare |
| P5 | SOAR adapter targets are lab IPs | All adapter hosts in `.env` inside lab ranges |
| P6 | Platform ports not on 0.0.0.0 | `docker compose ps` shows 127.0.0.1 bindings |
| P7 | Clock skew between hosts < 2 s | compare `date -u` / NTP offset |
| P8 | `.env` not tracked by git | `git ls-files .env` empty |
