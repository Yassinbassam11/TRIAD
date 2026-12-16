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
| Hamza | Ryzen 5 7535HS, 6 cores / 12 threads (measured 4 Dec, H-02) | 15.2 GB usable | RTX 4050 Laptop 6 GB | C: 98 GB, E: 252 GB | Services host (Postgres, GRC, Blue, Fluent Bit, Streamlit) |
| Ganna | (to confirm) | — | — | — | Ollama for GRC and ML work |
| Ahmed | — | 7 GB | 6 GB | — | Development only (no Docker, no LLM) |

Rule: nobody adds or buys hardware. Docker Desktop must not run on the EVE host (Hyper-V breaks VMware nesting). Full install list: `docs/PLAN.md` section 6.

## 3. Placement (decided in D-022)

| Host | Components |
|---|---|
| Omar's laptop | EVE-NG: OPNsense + Suricata, FortiGate-VM, Windows Server DC, Ubuntu, Kali. Windows client only if 30+ GB free. Ollama (Blue triage) |
| Yassin's laptop | Docker Desktop: Red agent, Juice Shop, crAPI, chatbot target, proxy. Ollama (Red planner) |
| Hamza's laptop | Compose: Postgres + pgvector, GRC and Blue services, Fluent Bit, Streamlit |
| Ganna's laptop | Ollama for GRC and ML work |

Integrated demo: laptops connect through an isolated switch or an offline hotspot (no uplink). Run preflight (H-09) on each host. The EVE lab reaches the services host over one Ethernet cable that extends lab-mgmt (10.10.99.0/24): [LAB_LINK.md](LAB_LINK.md). A Wi-Fi hotspot cannot carry the EVE side (VMware bridging over Wi-Fi drops the extra MAC addresses).

### 3.1 Services host base stack (H-02)

Postgres 16 + pgvector with schemas `red`, `blue`, `grc`, `common` and one login role per service (D-004):
`red_svc`, `blue_svc`, `grc_svc`. Each role can use only its own schema plus `common` and `public` (pgvector).

**First time** (Docker Desktop with WSL2 installed; `[wsl2]` + `memory=8GB` in `%UserProfile%\.wslconfig`):

1. Copy `.env.example` to `.env` and replace every `change-me*` password (and the matching `*_DATABASE_URL`).
2. `docker compose --profile base up -d --wait`
3. `python scripts/preflight.py` must end with `0 failed`.

The init scripts in `lab/postgres-init/` run only when the `pgdata` volume is empty. After changing a database
password in `.env`, recreate it: `docker compose --profile base down -v` (this deletes all platform data).

**Integrated runs:** set `PLATFORM_BIND_IP=10.10.99.10` (this laptop's static address on the lab switch) so teammates
can reach Postgres (`10.10.99.10:5432`) and the APIs. Never use `0.0.0.0`: it also exposes them on any other network
the laptop is on, and preflight fails.

## 4. Proposed IP plan

| Segment | CIDR | Gateway | Hosts |
|---|---|---|---|
| lab-dmz | 10.10.10.0/24 | 10.10.10.1 (OPNsense) | 10.10.10.20 proxy (nginx+ModSecurity) → targets |
| lab-internal | 10.10.20.0/24 | 10.10.20.1 | 10.10.20.10 DC01 (horusmart.lab), 10.10.20.21 WS01, 10.10.20.30 LNX-APP01 |
| lab-attack | 10.10.30.0/24 | 10.10.30.1 | 10.10.30.50 Kali |
| lab-mgmt | 10.10.99.0/24 | 10.10.99.1 | 10.10.99.10 collector/platform, 10.10.99.2 FortiGate mgmt, 10.10.99.3 optional Cisco ASA (H-04) |
| docker lab_targets | 172.30.0.0/24 (internal) | 172.30.0.1 | Red targets, fixed IPs below |
| docker platform | 172.31.0.0/24 | — | postgres, apis |
| docker targets_edge | 172.29.0.0/24 | — | proxy only (publishes its ports) |

Red allowlist (Y-03): `127.0.0.0/8`, `::1/128`, `10.10.10.0/24`, `10.10.20.0/24`, `172.30.0.0/24`. Nothing else.

### 4.1 Red targets (Y-04)

| IP (lab_targets) | Service | From the host (through the proxy) | From a container on lab_targets |
|---|---|---|---|
| 172.30.0.10 | proxy (nginx + ModSecurity, DetectionOnly) | — | — |
| 172.30.0.20 | juice-shop | http://127.0.0.1:8080 | http://proxy:8080 |
| 172.30.0.30 | crapi-web | http://127.0.0.1:8081 (mail: `/mailhog/`) | http://proxy:8081 |
| 172.30.0.40 | assist-llm (chatbot) | http://127.0.0.1:8082 | http://proxy:8082 |
| 172.30.0.50 | oob-listener (port 8080) | http://127.0.0.1:8088 | http://proxy:8088 |
| 172.30.0.31–.37 | crapi-identity, -community, -workshop, postgresdb, mongodb, mailhog, crapi-gateway | — | — |
| 172.30.0.41 | ollama (chatbot model) | — | — |

Red sends traffic to the proxy, not to the target IPs, so that every request is logged with its `X-Exercise-Run-ID`. Targets call the OOB listener directly at `http://172.30.0.50:8080/<token>`; read the result with `GET /hits?token=<token>`. Proxy logs are in the `proxy-logs` volume (`access.json`, `modsec.json`).

**First time (needs internet):**

1. Limit WSL2 memory: put the two lines `[wsl2]` and `memory=8GB` in `%UserProfile%\.wslconfig`, then run `wsl --shutdown`.
2. Copy `.env.example` to `.env`.
3. `python scripts/lab/targets.py pull-model`
4. `python scripts/lab/targets.py up` (downloads and builds the images)

**Every session** (`make targets-up` etc. do the same):

| Command | What it does |
|---|---|
| `python scripts/lab/targets.py up` | Start all targets and wait until healthy |
| `python scripts/lab/targets.py status` | PASS/FAIL per container, IP, URL, run-ID logging and isolation |
| `python scripts/lab/targets.py down` | Stop, keep data |
| `python scripts/lab/targets.py reset` | Fresh targets; keeps the platform DB, proxy logs and model |

The targets are deliberately vulnerable. Never publish their ports on anything other than 127.0.0.1.

EVE-NG image folders, upload and install steps: [EVE_IMAGES.md](EVE_IMAGES.md). Nodes, links and OPNsense
settings: [LAB_TOPOLOGY.md](LAB_TOPOLOGY.md).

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
# systemd persistence (SRS M05-03): new or changed unit files
-w /etc/systemd/system/ -p wa -k systemd
-w /usr/lib/systemd/system/ -p wa -k systemd
# outbound connections (SRS M05-03); the normalizer keeps remote address and process
-a always,exit -F arch=b64 -S connect -F a2=16 -k outbound
-a always,exit -F arch=b64 -S connect -F a2=28 -k outbound
```

`a2` is the address length passed to `connect`: 16 is IPv4 and 28 is IPv6, so local Unix-socket calls (most of
the noise) are not logged. If the log is still too large, add `-F auid>=1000 -F auid!=unset` to keep only
connections started by logged-in users.

Apply with `sudo augenrules --load`; check with `sudo auditctl -l`. `lab/linux/setup_lnx_app01.sh` writes the same
rules; keep both in sync.

## 7. Collector ports

| Source | Transport | Port on collector |
|---|---|---|
| OPNsense filterlog + Suricata | syslog UDP/TCP | 5514 |
| FortiGate | syslog | 5515 |
| Cisco ASA (simulated: no device yet, D-008) | syslog | 5516 |
| Fluent Bit agents → blue-api | HTTP(S) `/ingest/raw` | 8090 |

Configs, tag rules and install steps: [lab/collectors/README.md](../../lab/collectors/README.md). Every request carries
`X-Ingest-Token` (`INGEST_TOKEN` in `.env`).

## 8. Preflight checks (H-02, final re-run in H-09)

`python scripts/preflight.py` (or `make preflight`) runs P1, P2, P5, P6 and P8 plus the D-004 role and pgvector checks.
`python scripts/preflight.py --exercise` also checks that this host cannot reach the internet (`1.1.1.1:443`,
`8.8.8.8:53`) or any `host:port` listed in `PREFLIGHT_BLOCKED_HOSTS` (for example a university server); run it once the
laptop is on the lab switch only. A check that does not apply on a host is shown as SKIP. P3, P4 and P7 are not
automated yet (P4 is covered by Y-03's scope tests).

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

## 9. What runs where (D-031)

| In EVE-NG | In docker-compose |
|---|---|
| OPNsense + Suricata | red-api |
| FortiGate-VM | blue stages (each its own service) |
| Windows AD DC + Sysmon | grc-api, console |
| Ubuntu + auditd | postgres, fluent-bit |
| Kali (optional) | targets, mocks, llm, attack-runner |

Kali is optional and for manual use only.
