# LAB_SETUP.md — Isolated Lab Plan

> Status: **Draft**. Owner: Hamza (H-02, H-03, H-04, H-09) with Omar (H-03 host). IP values are proposals — replace them with the real plan and keep GRC's asset register in sync.
>
> **New to the project?** Follow [section 10](#10-step-by-step-rebuild-h-09) from top to bottom. Sections 1-8 explain the rules and the plan behind it.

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
| Omar's laptop | EVE-NG: OPNsense + Suricata, FortiGate-VM, Windows Server DC, Ubuntu. The attack-runner (Python) runs on this laptop outside EVE-NG (D-034). Windows client only if 30+ GB free. Ollama (Blue triage) |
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

**Integrated runs:** set `PLATFORM_BIND_IP=10.10.99.10` (this laptop's static address on the lab switch) so the lab
and teammates can reach the APIs and the log collector. Postgres has its own setting, `POSTGRES_BIND_IP`, and stays on
`127.0.0.1`: since D-031 every service runs in compose on this laptop, so nothing outside needs the database (data
for the ML dataset comes from `scripts/lab/export_events.py`). Never use `0.0.0.0`: it also exposes ports on any other
network the laptop is on, and preflight fails.

## 4. Proposed IP plan

| Segment | CIDR | Gateway | Hosts |
|---|---|---|---|
| lab-dmz | 10.10.10.0/24 | 10.10.10.1 (OPNsense) | 10.10.10.20 proxy (nginx+ModSecurity) → targets |
| lab-internal | 10.10.20.0/24 | 10.10.20.1 | 10.10.20.10 DC01 (horusmart.lab), 10.10.20.21 WS01, 10.10.20.30 LNX-APP01 |
| lab-attack | 10.10.30.0/24 | 10.10.30.1 | 10.10.30.50 attack-runner (Omar's laptop, D-034) |
| lab-mgmt | 10.10.99.0/24 | 10.10.99.1 | 10.10.99.10 collector/platform, 10.10.99.2 FortiGate mgmt, 10.10.99.3 optional Cisco ASA (H-04) |
| docker lab_targets | 172.30.0.0/24 (internal) | 172.30.0.1 | Red targets, fixed IPs below |
| docker platform | 172.31.0.0/24 | — | postgres, apis |
| docker targets_edge | 172.29.0.0/24 | — | proxy only (publishes its ports) |

Red allowlist (Y-03, hard-coded in `services/red/red/scope.py`): `localhost`, `127.0.0.1`, `10.10.10.0/24`,
`10.10.20.0/24`, `172.30.0.0/24`. Nothing else. The wider `127.0.0.0/8` and `::1/128` are not approved (CLAUDE.md);
preflight check P4 fails if the code and this list differ.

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

Red sends traffic to the proxy, not to the target IPs, so that every request is logged with its `X-Exercise-Run-ID`. Targets call the OOB listener directly at `http://172.30.0.50:8080/<token>`; read the result with `GET /hits?token=<token>`. Proxy logs are in the `proxy-logs` volume (`access.json`, `modsec.json`). The `proxy-forwarder` service sends both to Blue (`lab/collectors/README.md`, "Web proxy logs"); set `BLUE_INGEST_HOST` and `INGEST_TOKEN` in `.env`.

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

`python scripts/preflight.py` (or `make preflight`) runs P1, P2, P4, P5, P6, P7 and P8 plus the D-004 role and pgvector
checks. `python scripts/preflight.py --exercise` also checks that this host cannot reach the internet (`1.1.1.1:443`,
`8.8.8.8:53`) or any `host:port` listed in `PREFLIGHT_BLOCKED_HOSTS` (for example a university server); run it once the
laptop is on the lab switch only. A check that does not apply on a host is shown as SKIP.

- P4 reads `ALLOWED_NETWORKS` and `PINNED_HOSTS` from `services/red/red/scope.py` as text (it does not import Red code)
  and compares them with the approved list in section 4.
- P7 asks `PREFLIGHT_NTP_SERVER` (DC01, `10.10.20.10`, on the lab switch) for the time and fails above 2 s offset. It is
  SKIP when the setting is empty.
- P3 runs inside the lab VMs, so it stays manual (section 10.7).
- The first line of the output gives the UTC time and git commit, so a saved run is usable as evidence.

| # | Check | Pass when |
|---|---|---|
| P1 | Docker `lab_targets` network is internal | `docker network inspect` shows `"Internal": true` |
| P2 | A target container cannot reach the internet | `curl -m 3 https://example.com` fails |
| P3 | Lab VMs have no default route to the internet | ping 8.8.8.8 fails from Kali and Ubuntu (manual, section 10.7) |
| P4 | Red allowlist contains only lab ranges | `scope.py` lists exactly the networks of section 4 |
| P5 | SOAR adapter targets are lab IPs | All adapter hosts in `.env` inside lab ranges |
| P6 | Platform ports not on 0.0.0.0 | `docker compose ps` shows 127.0.0.1 bindings |
| P7 | Clock skew between hosts < 2 s | NTP offset to `PREFLIGHT_NTP_SERVER` (DC01) below 2 s |
| P8 | `.env` not tracked by git | `git ls-files .env` empty |

## 9. What runs where (D-031)

**In EVE-NG, and nothing else:** OPNsense + Suricata, FortiGate-VM, Windows AD DC (DC01, with Sysmon), Ubuntu
(LNX-APP01, with auditd). No Kali (D-034); the attack-runner runs on Omar's laptop outside EVE-NG.

**In docker-compose, everything else.** A clean clone starts all of it with `docker compose --profile all up`
(README, "Run the whole platform"). CI checks `docker compose --profile all config` on every PR.

| SRS layer (SRS section 3) | Compose service | Profile | State on `main` |
|---|---|---|---|
| 1. User experience | `console` (role workspaces H-11, O-08, A-10) | grc, red, blue, all | ✅ service |
| 2. Business services | `red-api` (planner, chain engine) | red, all | ✅ service |
| 2. Business services | `grc-api` (mapping, ISRM, BIA, AAR, optimizer) | grc, all | ✅ service |
| 2. Business services | `blue-console-api` (O-08, `services/blue/blue/console_api.py`) | blue, all | ✅ service, read-only; the SOC page reads it |
| 2. Business services | `blue-api` (ingest, `/ingest/raw`) | blue, all | ✅ service |
| 2. Business services | `blue-detector` (O-03, rules in `services/blue/blue/detect/rules/`) | blue, all | ✅ service |
| 2. Business services | `blue-triage` (O-04, needs the `llm` service or a native Ollama; without it, briefs are written by code) | blue, all | ✅ service |
| 2. Business services | `blue-soar` (H-07, API in `docs/blue/SOAR_API.md`) | blue, all | ✅ service (#127); the gate (O-05) calls it |
| 2. Business services | `blue-incidents` (O-06; host port 8002 for Red's findings) | blue, all | ✅ service |
| 3. Identity, safety & governance | `blue-gate` (O-05, tiers, never-block list, approvals; API in `services/blue/blue/gate/README.md`) | blue, all | ✅ service (#121) |
| 3. Identity, safety & governance | `blue-approval-relay`, `n8n` (H-13, optional approval form; `lab/n8n/README.md`) | n8n (not in `all`) | ✅ service |
| 3. Identity, safety & governance | scope guard (Y-03), sign-off (A-08), AI register (A-09) | - | ✅ inside `red-api` and `grc-api` |
| 4. Intelligence & assets | `llm` (local Ollama, D-005, H-14) | llm, all | ✅ service (GPU: `docker-compose.gpu.yml`) |
| 4. Intelligence & assets | verifiers (Y-06..Y-08), RAG KB (G-06) | - | inside `red-api` and `grc-api` |
| 4. Intelligence & assets | ML + SHAP (G-04) | blue, all | placeholder: Ganna and Omar decide if it is part of the detector or its own service |
| 5. Integration & persistence | `postgres` (+ pgvector) | base and every profile | ✅ service |
| 5. Integration & persistence | `fluent-bit` (syslog aggregator) | blue, all | ✅ service |
| 5. Integration & persistence | `proxy-forwarder` (proxy logs to Blue, H-05) | targets, all | in PR #99 |
| 5. Integration & persistence | `blue-normalizer` (H-06, H-08) | blue, all | ✅ service |
| Lab support | targets (`proxy`, Juice Shop, crAPI, chatbot and its own `ollama`, `oob-listener`) | targets, all | ✅ services |
| Lab support | `attack-runner` (O-02: attack scripts against the EVE lab) | lab (new) | placeholder: Omar |
| Lab support | `mock-grc` (G-02) | mocks | ✅ service (not in `all`: the real GRC is) |

A placeholder means the code is not on `main` yet; the owner adds the compose service in the same PR as the code.

The `llm` row above is a service on `main`, but H-14 itself is still 🟦 In Progress (`pm/TASKS.md`): the one acceptance
item left is a clean clone of the repo starting the whole stack (`docker compose --profile all up`) on another
member's laptop, which has not been done yet.

**Windows attack-runner (Omar's laptop, D-034):** the ARP stage needs Npcap (https://npcap.com, install with "WinPcap API-compatible mode") because Scapy cannot send raw ARP on Windows without it. Keep the 10.10.20.50 leg disabled except during the ARP stage.

## 10. Step-by-step rebuild (H-09)

From an empty laptop to a running, checked stack. Each step ends with what you should see; if you see something else,
stop and look at 10.10. Commands are for PowerShell on Windows 11, run in the repo folder. Steps 10.1-10.5 are for the
services host (Hamza's laptop); other hosts use 10.6 and 10.7.

### 10.1 What you need

| Item | Version / note |
|---|---|
| Windows 11 with virtualization on in BIOS | |
| Docker Desktop with the WSL2 engine | 4.x. Not on the EVE-NG host (section 2) |
| Git | any recent |
| Python | 3.11 or newer (CI uses 3.12). Steps 10.3-10.5 use only the standard library |
| Free disk | 15 GB for the services host images and volumes; 30 GB more for the Red targets (10.6); about 10 GB for the LLM models (10.5, `OLLAMA_MODELS_DIR` can put them on another drive) |
| Internet | only for the first build (images and packages); never during an exercise |

Limit WSL2 memory first: put the two lines `[wsl2]` and `memory=8GB` in `%UserProfile%\.wslconfig`, then run
`wsl --shutdown` and start Docker Desktop.

### 10.2 Get the code

```powershell
git clone https://github.com/Yassinbassam11/TRIAD.git
cd TRIAD
```

You should see `docker-compose.yml`, `.env.example` and `scripts\` in the folder.

### 10.3 Create `.env`

```powershell
netsh interface ipv4 show excludedportrange protocol=tcp
python scripts/lab/make_env.py --console-port 8650
```

- The first command lists ports Windows keeps for itself. If `8501` is inside one of the ranges (it often is, for
  example `8431-8530`), give the console another free port with `--console-port`; otherwise leave the option out.
  Also check that 5432, 8002, 8003, 8090, 5514, 5515, 5516 and 11435 are not inside a range.
- `make_env.py` copies `.env.example` to `.env` and replaces every `change-me` with a random value (the same value in
  a password and in its `*_DATABASE_URL`), and fills `RED_API_KEY`, `BLUE_API_KEY`, `GRC_API_KEY` and `SOAR_API_KEY`
  (four different values). It prints only the names.
  It refuses to overwrite an existing `.env`.
- **Integrated runs:** all hosts need the same `RED_API_KEY`, `BLUE_API_KEY` and `INGEST_TOKEN`. One person
  generates them; the others copy those three lines into their own `.env`. Share them privately, never in git.

You should see `wrote ...\.env; generated values for: POSTGRES_PASSWORD, ...`. `.env` is in `.gitignore`.

### 10.4 Start the base stack and run preflight

```powershell
docker compose --profile base up -d --wait
python scripts/preflight.py
```

You should see `postgres ... Healthy`, then preflight ending with `0 failed`. On a laptop without the Red targets and
off the lab switch, the targets network, the clock check and the offline check are SKIP; that is expected.

### 10.5 Start GRC, Blue and the console

```powershell
docker compose --profile grc --profile blue up -d --build --wait
curl.exe -s http://127.0.0.1:8003/healthz
curl.exe -s http://127.0.0.1:8090/healthz
python scripts/lab/send_test_events.py
python scripts/preflight.py
```

You should see:

- `grc-api`, `blue-api`, `blue-soar`, `blue-console-api`, `fluent-bit`, `console` healthy or started (`blue-normalizer` has no health
  check);
- GRC: `{"status":"ok","assets":8,...}`; Blue: `{"status":"ok"}`;
- `send_test_events.py`: events counted per source (OPNsense, Suricata, FortiGate, Windows);
- the console at `http://127.0.0.1:<CONSOLE_PORT>` (8650 above); pick a user in the sidebar;
- preflight: `0 failed`, now with one "ports ... not on all interfaces" line per container.

The first `--build` downloads base images and packages and takes several minutes.

**Local LLM (D-005, D-031):** the platform's models run in the compose service `llm`.

```powershell
docker compose --profile llm up -d --wait
python scripts/lab/llm_models.py
python scripts/lab/llm_models.py list
```

You should see `triad-llm-1 ... Healthy`, then one `--- pull <model>` per model named in `.env` and
`OK: 3 models` (or 4 with a second embedding model); `list` shows them. The first pull downloads several GB: set
`OLLAMA_MODELS_DIR=D:/triad-models` in `.env` first if C: is small. With an NVIDIA GPU, add
`-f docker-compose.yml -f docker-compose.gpu.yml` to the `up` command. On a laptop that cannot run Docker, use a
native Ollama with `python scripts/lab/llm_models.py --native` and point `LLM_BASE_URL` at it.

**SOAR files (services host only, before a lab session):** `blue-soar` reads the lab files from `lab/soar/secrets/`
(git ignores it; what goes there and the matching `.env` lines: `lab/soar/README.md`). Keep
`SOAR_ALLOW_EXECUTE=false` except while a lab test or a recording really changes a device.

### 10.6 Red targets (Yassin's laptop)

Follow section 4.1 "First time" (pull the chatbot model, `python scripts/lab/targets.py up`), then
`python scripts/lab/targets.py status` and `python scripts/preflight.py`. Both must show no FAIL; preflight now
also checks that `triad_lab_targets` is internal and that a container on it cannot reach the internet.

### 10.7 EVE-NG lab (Omar's laptop)

Images and install steps: [EVE_IMAGES.md](EVE_IMAGES.md). Nodes, links, addresses, OPNsense and FortiGate settings:
[LAB_TOPOLOGY.md](LAB_TOPOLOGY.md). Windows domain and Linux audit rules: sections 5 and 6 above. Log agents:
[lab/collectors/README.md](../../lab/collectors/README.md).

**P3 (manual, every VM, after the `setup-nat` link is removed):**

| VM | Command | Pass when |
|---|---|---|
| Kali, LNX-APP01 | `ping -c 2 -W 2 8.8.8.8` and `ip route` | 100% packet loss; no `default` route leaving the lab |
| DC01 | `Test-NetConnection 8.8.8.8 -Port 53` | `TcpTestSucceeded : False` |

Save the output (screenshot or text) in `docs/evidence/lab/` with the date in the file name.

### 10.8 Before every exercise or demo

1. Unplug or disable Wi-Fi uplinks; connect every laptop only to the lab switch or the offline hotspot.
2. Services host `.env`: `PLATFORM_BIND_IP=10.10.99.10` and `PREFLIGHT_NTP_SERVER=10.10.20.10`, then
   `docker compose --profile grc --profile blue up -d` so the ports move to the lab address.
3. On every host: `python scripts/preflight.py --exercise`. All must end with `0 failed`.
4. Save the services host run as evidence:
   `python scripts/preflight.py --exercise > docs/evidence/lab/<date>_preflight-exercise_services-host.txt`.
5. Revert lab VMs to `clean-baseline` if the last run changed them (section 1 rule 6).

### 10.9 Stop and reset

| Command | Effect |
|---|---|
| `docker compose --profile grc --profile blue down` | stop GRC, Blue, console; keep data |
| `docker compose --profile base down` | also stop Postgres; keep data |
| `docker compose --profile all down -v` | **delete all platform data** (database, proxy logs). Only to start again from 10.3 |

### 10.10 Problems we have hit

| Symptom | Cause | Fix |
|---|---|---|
| `bind: An attempt was made to access a socket in a way forbidden by its access permissions` on 8501 | Windows reserves a port range that includes 8501 | `CONSOLE_PORT` to a free port (10.3) |
| The same message on 8002, 8003, 8080-8090 or another fixed port, often only after a restart | `netsh interface ipv4 show dynamicport tcp` starts at 1024 instead of 49152, so Windows reserves blocks among our ports, others at every restart | PowerShell as administrator: `netsh interface ipv4 set dynamicport tcp start=49152 num=16384`, restart Windows, check the ranges again |
| `RED_DB_PASSWORD ... is empty` and Postgres exits on first start | `.env` without the service passwords | `make_env.py`, or fill them, then `docker compose --profile base down -v` |
| Services get `password authentication failed` after `.env` was changed | init scripts ran only on the first start, with the old passwords | `docker compose --profile all down -v` (deletes data), then start again |
| Blue normalizer log: `GRC rejected our X-TRIAD-Key (401): check BLUE_API_KEY` | `BLUE_API_KEY` differs between the Blue and GRC hosts | same key on both hosts (10.3) |
| GRC answers 503 `GRC has no API keys configured` | `RED_API_KEY` or `BLUE_API_KEY` empty on the GRC host | fill both (10.3) |
| preflight FAIL `ports of ... not on all interfaces: 0.0.0.0` | `PLATFORM_BIND_IP=0.0.0.0` or a port written without an address | use `127.0.0.1` or `10.10.99.10` |
| `invalid pool request: Pool overlaps with other one on this address space` | another Docker network already uses 172.29, 172.30 or 172.31.0.0/24 (another project, or an old copy of this one) | `docker network ls`, then `docker network rm <name>` for the unused one (only networks without containers) |
| `--build` shows no progress for many minutes at `load metadata for docker.io/library/python:3.12-slim` | a stuck request to Docker Hub (seen once, internet was fine) | Ctrl+C, build the stuck image alone (`docker compose --profile grc build console`), then run the `up` command again |
| VMware VMs in EVE-NG fail to start | Docker Desktop / Hyper-V on the EVE-NG host | do not install Docker on that laptop (section 2) |
