# LAB_SETUP.md — Isolated Lab Plan

> Status: **Draft**. Owner: Hamza (INF-03, INF-05, INF-07–INF-09), Omar (INF-06). IP values are proposals — replace them with the real plan and keep GRC's asset register in sync.

## 1. Hard rules

1. Lab VMs have **no NAT/bridged adapter** during exercises. Only host-only/internal networks.
2. Docker network `lab_targets` is `internal: true`.
3. Platform ports bind to `127.0.0.1` or the management segment only.
4. No lab credential is reused anywhere else. Credentials live in `.env` (never committed).
5. Run `make preflight` before every session and every demo.
6. Snapshot every VM as `clean-baseline` and revert after destructive tests.

## 2. Hardware inventory (INF-03 — fill in)

| Member | Laptop/PC | CPU cores | RAM | GPU (VRAM) | Free disk | OS | Can host |
|---|---|---|---|---|---|---|---|
| Yassin | | | | | | | |
| Omar | | | | | | | |
| Ganna | | | | | | | |
| Hamza | | | | | | | |
| Ahmed | | | | | | | |
| University server? | | | | | | | |

## 3. Placement (fill after inventory → decision D-021)

| Host | Owner | Components |
|---|---|---|
| A — Blue lab | | Windows DC, Windows client, Ubuntu, OPNsense, FortiGate-VM, Kali, (CML-Free + ASAv) |
| B — AI + Red | | Ollama, red-api, targets profile |
| C — Platform | | postgres, redis, grc-api, blue-api/workers, console |

Integrated demo: hosts connect through an isolated switch or an offline hotspot (no uplink). Verify with preflight on each host.

## 4. Proposed IP plan

| Segment | CIDR | Gateway | Hosts |
|---|---|---|---|
| lab-dmz | 10.10.10.0/24 | 10.10.10.1 (OPNsense) | 10.10.10.20 proxy (nginx+ModSecurity) → targets |
| lab-internal | 10.10.20.0/24 | 10.10.20.1 | 10.10.20.10 DC01 (horusmart.lab), 10.10.20.21 WS01, 10.10.20.30 LNX-APP01 |
| lab-attack | 10.10.30.0/24 | 10.10.30.1 | 10.10.30.50 Kali |
| lab-mgmt | 10.10.99.0/24 | 10.10.99.1 | 10.10.99.10 collector/platform, 10.10.99.2 FortiGate mgmt, 10.10.99.3 ASAv mgmt |
| docker lab_targets | 172.30.0.0/24 | — | juice-shop, crapi, assist-llm, oob-listener |
| docker platform | 172.31.0.0/24 | — | postgres, redis, apis |

Red allowlist (RED-01): `127.0.0.0/8`, `::1/128`, `10.10.10.0/24`, `10.10.20.0/24`, `172.30.0.0/24`. Nothing else.

## 5. Windows domain (INF-06)

- Domain `horusmart.lab`, DC `DC01`.
- Users: 10 normal users (synthetic names), `svc_sql` with SPN `MSSQLSvc/lnx-app01.horusmart.lab:1433` and a weak password (Kerberoasting target), `helpdesk01` (spray target with seasonal password), `da_admin` (protected, never disable).
- GPO: Advanced Audit — Account Logon (Kerberos Service Ticket Operations, Kerberos Authentication Service: Success/Failure), Logon/Logoff (Logon: Success/Failure), Account Management, Process Creation (+ command line).
- Sysmon with sysmon-modular or SwiftOnSecurity configuration.

## 6. Linux server auditd rules (INF-05)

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

## 8. Preflight checks (INF-08)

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
