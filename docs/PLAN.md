# TRIAD — Final 5-Week Plan

> **Updated 6 Dec 2026 for the instructor's Enterprise SRS v2.0 — see section 10.** Source of truth for tasks is `pm/tasks/*.yaml` (generated views: `pm/TASKS.md`, `pm/team/*.md`). This file keeps the roles, timeline, hardware and install plan. Per-task steps live in the task files. Requirement coverage: `docs/REQUIREMENTS.md`.

## 1. What changed from the first plan

- Strict roles: Red work is only Yassin's, Blue work only Omar's and Hamza's, GRC work Ahmed's with Ganna's help. No Red tasks for Blue members.
- 5 weeks instead of 8. Milestones are simply the end of each week.
- 58 tasks instead of 77 (only 2 are stretch). Each task is one clear piece of work.
- Removed or simplified: Redis Streams and the outbox pattern (plain REST + retry + duplicate check), one of the three risk methods (two plug-ins remain: ISO 27005 / NIST SP 800-30 and OCTAVE Allegro), the separate trace ledger, a mandatory Cisco ASAv, and most of the stretch features.
- Fitted to real hardware: Omar's laptop (40 GB RAM) hosts the EVE-NG lab and the Blue LLM, Yassin's runs Red + its LLM, Ganna's runs the GRC LLM and ML.
- Every requirement in the handout is still covered by at least one task (checked automatically against all 90 requirement IDs in docs/requirements.yaml).
- 6 Dec 2026: aligned with the instructor's Enterprise SRS v2.0 (feature IDs M01-M12, E01-E08, Gates 0-4). 73 SRS IDs added to docs/requirements.yaml; 6 new tasks; 163 requirement IDs now covered. Details in section 10.

## 2. Roles

| Member | Role | Own tasks | Planned hours (P0+P1) |
|---|---|---|---|
| **Yassin Bassam** | Team Leader & Red Team (CNC 418) | 16 | 95 h |
| **Omar Sameh** | Blue Team - detection, AI triage, response (CNC 411) + team SRS lead | 13 | 74 h |
| **Hamza Ahmed** | Blue Team - lab, logs, containment (CNC 411) + shared console | 14 | 78 h |
| **Ganna Mokhtar** | AI/ML, Data & QA Lead + GRC support | 15 | 77 h |
| **Ahmed Mohammed** | GRC Lead (CNC 419) | 13 | 78 h |

Red is a one-person subsystem, so Yassin's load is higher. To balance it, the Purple scenario runner (G-12) moved to Ganna, and the team SRS and Business Canvas (Gate 1) went to Omar. About 35 of Yassin's hours (Y-03 to Y-07) were already in progress or in review on 6 Dec.

## 3. Simple architecture

- **Red (Yassin):** Python agent: scope guard -> tools (httpx, Playwright, OpenAPI, chat) -> attacks + verifiers -> LLM planner (picks from a code-built list) -> JSON + SARIF reporter. Targets: Juice Shop, crAPI, small RAG chatbot.
- **Blue (Omar + Hamza):** EVE-NG lab (OPNsense + Suricata, FortiGate-VM, Windows AD DC, Ubuntu, Kali) -> Fluent Bit -> normalizer -> rules + ML detector -> LLM triage -> approval gate -> SOAR adapters -> incidents to GRC.
- **GRC (Ahmed + Ganna):** FastAPI + Postgres/pgvector: asset profiles, regulation upload, mapping, risk engine, BIA, optimizer, CISO sign-off, AAR. Streamlit dashboard.
- **Shared:** Ollama local LLMs on three GPU laptops (Yassin: Red; Omar: Blue; Ganna: GRC; models per D-006, still Proposed), one Docker Compose file, JSON contracts in contracts/, run ID on every event.

Data flow: **GRC** publishes asset profiles → **Red** attacks by criticality and sends verified findings → **Blue** detects, explains, contains and sends incidents → **GRC** updates risk. One `exercise_run_id` links everything.

## 4. Timeline

| Week | Dates | Goal | End-of-week checkpoint (SRS gate) |
|---|---|---|---|
| W1 | 06 Dec - 12 Dec | Foundations | Gate 0 done (5 Dec). SRS + Canvas drafts; contract draft v0.2 reviewed; lab and Compose base up; Red targets running; asset register + GRC API stub; LLM client ready. |
| W2 | 13 Dec - 19 Dec | Core engines (part 1) | **Gate 1**: SRS + Canvas + frozen contracts ready by Sun 13 Dec; ARB review when Dr. Hataba calls it (D-024). Red tools + web attacks; logs flowing and normalized; regulation upload; standards KB; attack scripts started. |
| W3 | 20 Dec - 26 Dec | Core engines (part 2) + first link-up | Planner, logic/API/LLM attacks, SARIF; detection, triage, approval gate, SOAR; mapping, risk engine, BIA; first finding reaches Blue and GRC. **Gate 2** smoke test (G-13). |
| W4 | 27 Dec - 02 Jan | Integration + evaluation | Purple scenario end to end; confusion matrix; **Gate 3** chaos tests; shared console; report drafts with ADRs. |
| W5 | 03 Jan - 09 Jan | Finish + defend | **Gate 4**: videos, final reports, rehearsals with surprise inject, submission. |

### What each person does each week

| Member | W1 | W2 | W3 | W4 | W5 |
|---|---|---|---|---|---|
| Yassin | Y-01, Y-02, Y-03, Y-04, Y-05, Y-16 | Y-01, Y-05, Y-06, Y-07, Y-09, Y-15 | Y-01, Y-07, Y-08, Y-09, Y-10, Y-11, Y-15 | Y-01, Y-11, Y-12, Y-13 | Y-01, Y-13, Y-14 |
| Omar | O-01, O-02, O-11, O-12, O-13 | O-02, O-03, O-11, O-12 | O-02, O-03, O-04, O-05, O-06 | O-06, O-07, O-08, O-09, O-10 | O-10 |
| Hamza | H-01, H-02, H-03, H-12 | H-03, H-04, H-05, H-06, H-14 | H-06, H-07, H-08, H-11, H-14 | H-07, H-09, H-10, H-11, H-13 (stretch) | H-10, H-13 (stretch) |
| Ganna | G-01, G-02, G-15 | G-03, G-06 | G-03, G-04, G-07, G-13, G-14 | G-05, G-08, G-09, G-10, G-12 | G-11 |
| Ahmed | A-01, A-02, A-13 | A-02, A-03, A-04 | A-04, A-05, A-06, A-07 | A-06, A-08, A-09, A-10, A-11 | A-11, A-12 |

**Priority:** P0 = must do · P1 = needed for full marks · P2 = stretch (not in planned hours). SRS P0/P1 = our P0/P1; SRS P2/P3 = our P2, except E05-01 FinOps and E07-01 trace view, planned as P1.  
**Status:** Not Started · In Progress · In Review · Blocked · Completed.


## 5. Tasks by member

The full task cards (steps, acceptance checks, dependencies, status) are in `pm/TASKS.md` and `pm/team/<Name>.md`. They are generated from `pm/tasks/*.yaml` by `python scripts/pm/generate.py`.

## 6. Hardware plan and what to install

### 6.1 Hardware plan - where things run

| Machine | Owner | Runs |
|---|---|---|
| Omar's laptop - Core i7 13th gen, 40 GB RAM, RTX 4060 8 GB, ~100 GB free | Omar hosts; Hamza builds the lab | VMware Workstation -> EVE-NG with the Blue lab (see 'EVE-NG images'). Ollama on the RTX 4060 for Blue triage (qwen3.5:4b + nomic-embed-text). No Docker Desktop on this laptop. |
| Yassin's laptop - Dell G15 5530: i7-13650HX (14 cores / 20 threads), 16 GB RAM, RTX 4060 8 GB, Windows 11 Home, ~100 GB free | Yassin | Red stack in Docker Desktop (WSL2): Juice Shop, crAPI, ModSecurity proxy, mitmproxy, chatbot target, Red agent. Ollama on the RTX 4060 for the Red planner and the chatbot target. |
| Ganna's laptop - RTX 3050 6 GB, 16 GB RAM, Windows 11 | Ganna | Ollama for GRC (qwen3.5:4b + nomic-embed-text), also used by Ahmed over the lab network; ML training/evaluation. |
| Ahmed's laptop - 7 GB RAM, 6 GB GPU | Ahmed | Development only: Python venv (no Docker), Streamlit pages, GRC code. Uses Postgres on the services host, the GRC LLM on Ganna's laptop, and the mocks (G-02) when offline. |
| Hamza's laptop - 16 GB RAM, 6 GB VRAM, 200 GB free (reported; record in H-02) - services host | Hamza | Postgres + pgvector, GRC API, Blue services, Fluent Bit aggregator, Streamlit console. |
| All laptops | Each member | Dev tools (see 'Developer tools'). Linked by an offline switch or travel router with static IPs - no internet, no university Wi-Fi during exercises. |

**Why this placement**

- Omar's laptop is the EVE host: 40 GB RAM easily holds the lab (~9.5 GB lean, ~12.5 GB with the Windows client) plus Windows and Ollama. Give the EVE VM 16-20 GB RAM and 8 vCPUs.
- Disk is Omar's limit: the lean lab needs ~60-80 GB; adding the Windows client needs ~20 GB more. With 100 GB free, build the lean lab first and add the client only if 30+ GB is still free.
- Omar must not install Docker Desktop (it turns on Hyper-V and stops EVE). Also turn off Memory Integrity (Core Isolation) if VMware reports that nested virtualization is unavailable.
- Each subsystem now has its own LLM host: Red on Yassin's RTX 4060, Blue on Omar's RTX 4060, GRC on Ganna's RTX 3050. No model swapping, and one slow GPU cannot stall the whole demo.
- Yassin's laptop stays Red-only; 100 GB free is more than enough (~20-30 GB used).
- Ahmed's laptop (7 GB RAM) is too small for Docker or a local LLM next to an IDE, so it is a development machine only. His GRC service runs on the services host for integration and demos.
- Hamza's laptop is the services host: Postgres, the Blue and GRC services, Fluent Bit and Streamlit need only ~3-5 GB RAM and ~15-25 GB disk, so 16 GB RAM and 200 GB free is plenty. Keep Docker memory at about 8 GB. The 6 GB GPU can run a small fallback Ollama model (3B to 7B, Q4), but not together with the full stack during demos. Docker Desktop is fine here because it is not the EVE host.
- Hardware rule: no one adds or buys hardware. Everything is planned on the laptops the team has now.
- Yassin's Windows build (26300) looks newer than the normal release builds; if VMware, Docker or GPU drivers misbehave, check this first.

### 6.2 Accounts to create

- FortiCloud account (FortiGate image + permanent trial) - one trial per account.
- Cisco account for CML-Free (only if you try ASAv).
- Microsoft Evaluation Center form (Windows eval ISOs; eval period covers the 5 weeks).
- GitHub account per member (added by Yassin as repo owner).

### 6.3 EVE-NG images (Blue lab)

Images go in `/opt/unetlab/addons/qemu/<folder>/` on the EVE VM.

| Node | Get it from | EVE folder | Disk file | Suggested size | Notes |
|---|---|---|---|---|---|
| OPNsense (firewall + Suricata IDS) | opnsense.org/download (DVD ISO) | opnsense-<ver> | cdrom.iso -> install to virtioa.qcow2 | 1 vCPU / 2 GB | Follow EVE's OPNsense how-to; enable Suricata and remote syslog. |
| FortiGate-VM | support.fortinet.com > VM Images, KVM build starting with FGT (FortiCloud account) | fortinet-FGT-<ver> | virtioa.qcow2 (renamed fortios.qcow2) | 1 vCPU / 2 GB (trial limit) | Permanent trial: 1 CPU, 2 GB, max 3 interfaces/policies/routes, one trial per account. Needs internet once to activate. |
| Windows Server (domain controller) | Microsoft Evaluation Center (Server 2022 or 2025 eval ISO) | winserver-<ver> | hda.qcow2 | 2 vCPU / 3 GB | AD DS + DNS; audit policy via GPO; Sysmon + Fluent Bit. Target of the AD scenario. |
| Windows 10/11 client (optional) | Microsoft Evaluation Center (Enterprise eval ISO) | win-<ver> | hda.qcow2 | 2 vCPU / 3 GB | Only if Omar has 30+ GB free disk after the lean lab; domain-joined; Sysmon + Fluent Bit. |
| Ubuntu Server 24.04 | ubuntu.com (server ISO) | linux-ubuntu-<ver> | virtioa.qcow2 | 1 vCPU / 1.5 GB | auditd + Fluent Bit; target for the Linux scenario. |
| Kali Linux (attacker) | kali.org (installer ISO or QEMU image) | linux-kali-<ver> | virtioa.qcow2 | 2 vCPU / 2 GB | Runs Omar's attack scripts; only inside the lab. |
| Cisco ASAv (optional) | CML-Free only (not EVE) | - | - | - | Licensed only inside Cisco Modeling Labs; CML-Free runs up to 5 nodes. Otherwise use the parser + sample-log option (H-04). |

### 6.4 Agents and settings inside the lab

| Host | Install / enable |
|---|---|
| Windows DC (+ client if used) | Sysmon (Sysinternals) with a community config, e.g. SwiftOnSecurity sysmon-config; Fluent Bit for Windows; advanced audit policy (GPO). |
| Ubuntu | auditd, Fluent Bit. |
| OPNsense | Suricata (built-in Intrusion Detection), remote syslog, DNS query logging (Unbound). |
| FortiGate | Remote syslog to the Fluent Bit host; REST API admin + token for H-07. |
| Kali | Standard Kali tools used by O-02 (e.g. impacket); only inside the lab. |

### 6.5 Docker images

| Image | Purpose | Owner |
|---|---|---|
| bkimminich/juice-shop | Red target (web, logic) | Yassin |
| OWASP crAPI (compose file in github.com/OWASP/crAPI, deploy/docker) | Red target (API, BOLA) | Yassin |
| owasp/modsecurity-crs (nginx tag) | Proxy/WAF in front of targets; logs the run ID | Yassin (Omar adds virtual patches) |
| Own image: small RAG chatbot (FastAPI + Ollama) | Red LLM target | Yassin |
| Own image: callback listener | Out-of-band checks for verifiers | Yassin |
| mitmproxy/mitmproxy | Records Red traffic as evidence | Yassin |
| pgvector/pgvector:pg16 | Postgres 16 + pgvector for all services | Hamza |
| fluent/fluent-bit | Log aggregator on the services host | Hamza |
| python:3.12-slim (base) | Base for the Red, Blue and GRC service images | Each service owner |

### 6.6 LLM models (Ollama)

Install Ollama on the GPU laptop, then `ollama pull <model>` for each:

| Model | Used for | Note |
|---|---|---|
| `qwen3.5:4b` | Blue triage (Omar's laptop), GRC (Ganna's laptop), chatbot target (Yassin's laptop) | Chosen in Ganna's benchmark (D-006, still Proposed). |
| `gemma4:e4b-it-qat` | Red planner (Yassin's laptop, provisional) | Better on Red tasks, but loops sometimes; swapping models costs ~7-12 s. |
| `nomic-embed-text` | Embeddings for RAG (Ganna's and Omar's laptops; 768-dim -> pgvector vector(768)) | Used by G-06 and O-04. |

### 6.7 Developer tools and Python packages

- Git + a GitHub account added to the repo
- Python 3.12 + venv
- VS Code (Python, Ruff, Docker extensions)
- VMware Workstation Pro (free) - Omar only (EVE host)
- Docker Desktop with WSL2 (Windows/Mac) or Docker Engine (Linux) - not on the EVE host
- Postman or Bruno (API testing)
- WinSCP or FileZilla (only who uploads images to EVE)

| Part | Python packages |
|---|---|
| All services | fastapi, uvicorn, pydantic, httpx, psycopg, sqlalchemy, pgvector, jsonschema, pyyaml, pytest, ruff |
| Red (Yassin) | playwright (+ `playwright install chromium`), mitmproxy |
| Blue (Omar, Hamza) | pandas, scikit-learn, shap, ldap3, paramiko |
| AI/ML + QA (Ganna) | ollama, pandas, scikit-learn, shap, matplotlib, ortools |
| GRC (Ahmed) | pypdf or pdfplumber, python-docx, ortools |
| Console | streamlit |

### 6.8 Watch out

- EVE-NG needs Intel VT-x/EPT (or AMD-V) and nested virtualization. On Windows, VMware cannot nest while Hyper-V/WSL2/memory integrity is on - so do not run Docker Desktop on the EVE laptop; put Docker on another machine or a Linux VM.
- Activate the FortiGate trial while the VM has internet, then move it into the isolated lab and check `get system status`.
- EVE folder names must use the exact lowercase prefix (fortinet-, winserver-, win-, linux-, opnsense-) and the right disk name, then run `/opt/unetlab/wrappers/unl_wrapper -a fixpermissions`.
- Never connect a lab segment to EVE's management/NAT network or the university Wi-Fi. Use a separate offline switch or router to link the laptops.
- Do not copy Cisco CML images into EVE (licence).
- VMware Workstation cannot do nested virtualization while the Windows Hypervisor Platform is on (a known issue with recent Workstation versions). On Omar's laptop turn off Hyper-V, Virtual Machine Platform, Windows Hypervisor Platform, WSL and Memory Integrity, then restart.
- All RAM/disk sizes here are planning estimates. Hamza confirms them in H-02 once the lab is built.

### 6.9 What each member downloads and installs

Do the steps in order. Each member also needs a GitHub account (Yassin adds you to the repo). Download sizes and exact versions change, so check the vendor page when you download.

#### Omar - EVE-NG host + Blue LLM

| # | Install | From | Notes |
|---|---|---|---|
| 1 | Turn off Hyper-V features | Windows Features (Hyper-V, Virtual Machine Platform, Windows Hypervisor Platform, WSL), Core Isolation > Memory Integrity OFF | Needed so VMware can do nested virtualization. Restart. Do NOT install Docker Desktop on this laptop. |
| 2 | BIOS virtualization | BIOS/UEFI: Intel VT-x / Virtualization ON | Check in Task Manager > Performance > CPU: Virtualization = Enabled. |
| 3 | VMware Workstation Pro (free) | VMware / Broadcom download page (linked from eve-ng.net/index.php/download) | A free Broadcom account may be needed. |
| 4 | EVE-NG Community Edition (OVA) | eve-ng.net/index.php/download > Free EVE Community Edition | Import: VMware > File > Open the OVA. Set 8 vCPU, 16-20 GB RAM, enable 'Virtualize Intel VT-x/EPT', network NAT at first (updates, FortiGate activation); switch to host-only for exercises. |
| 5 | EVE-NG client pack | From the EVE web page (new EVE versions offer it from the server)  | Gives telnet / VNC / Wireshark links from the browser. |
| 6 | Lab images (Hamza downloads, you upload) | See table 'EVE-NG images' above; upload with WinSCP | Then run fixpermissions (see 'Watch out'). |
| 7 | Ollama + models | ollama.com; then: ollama pull qwen3.5:4b ; ollama pull nomic-embed-text | Update the NVIDIA driver first. Check: ollama list. |
| 8 | Dev tools | Git, Python 3.12, VS Code, Postman or Bruno | Python packages: pandas, scikit-learn, shap, ldap3, paramiko + the 'All services' set. |

**Done when:** EVE web page opens, one test node starts, `ollama list` shows both models, `python --version` shows 3.12.

#### Yassin - Red + team leader

| # | Install | From | Notes |
|---|---|---|---|
| 1 | Docker Desktop with WSL2 | docker.com | Limit WSL memory to about 10 GB in .wslconfig so Windows keeps room. Check: docker run hello-world. |
| 2 | Ollama + models | ollama.com; ollama pull gemma4:e4b-it-qat ; ollama pull qwen3.5:4b | Red planner and the chatbot target. Update the NVIDIA driver first. |
| 3 | Docker images | docker pull bkimminich/juice-shop ; owasp/modsecurity-crs (nginx tag) ; mitmproxy/mitmproxy ; crAPI compose from github.com/OWASP/crAPI (deploy/docker) | Own images (chatbot, callback listener) are built in Y-04. |
| 4 | Python 3.12 + venv + packages | python.org | playwright (then: playwright install chromium), mitmproxy, httpx + the 'All services' set. |
| 5 | Dev tools | Git, VS Code, Postman or Bruno | Yassin owns the repo and adds collaborators. |
| 6 | Free disk | - | Keep 100 GB free (images and models use about 20-30 GB). |

**Done when:** Juice Shop opens on localhost, `ollama list` shows the models, `playwright` runs a test page.

#### Hamza - Blue lab + services host

| # | Install | From | Notes |
|---|---|---|---|
| 1 | Docker Desktop with WSL2 | docker.com | Limit WSL memory to about 8 GB in .wslconfig. Check: docker run hello-world. |
| 2 | Docker images | docker pull pgvector/pgvector:pg16 ; fluent/fluent-bit | Postgres 16 + pgvector and the log aggregator. |
| 3 | Accounts for the lab images | FortiCloud (FortiGate VM), Microsoft Evaluation Center form (Windows Server / client eval ISO), optional Cisco account for CML-Free | Create them in W1; the FortiGate trial needs internet once. |
| 4 | Download the lab images | OPNsense DVD ISO (opnsense.org), FortiGate-VM KVM (support.fortinet.com), Windows Server eval ISO, Ubuntu Server 24.04 ISO, Kali (kali.org) | Send to Omar's laptop with WinSCP (or a USB disk). Sizes and folder names: table 'EVE-NG images'. |
| 5 | Lab agents (installed inside the VMs) | Sysmon + SwiftOnSecurity config (Windows DC), Fluent Bit (Windows and Linux), auditd (Ubuntu) | Done during H-03 / H-05. |
| 6 | WinSCP or FileZilla | winscp.net / filezilla-project.org | To upload images to EVE. |
| 7 | Python 3.12 + packages | python.org | 'All services' set + pandas, scikit-learn, shap, ldap3, paramiko. |
| 8 | Dev tools | Git, VS Code, Postman or Bruno | Optional: Ollama + a 3B-7B Q4 model as a fallback (6 GB VRAM). |

**Done when:** `docker compose up` starts Postgres, `psql` connects, images are on Omar's laptop, the isolation check passes (H-02).

#### Ganna - AI/ML, Data & QA + GRC support

| # | Install | From | Notes |
|---|---|---|---|
| 1 | Ollama + models | ollama.com; ollama pull qwen3.5:4b ; ollama pull nomic-embed-text | Serves the GRC LLM to Ahmed over the lab network. Update the NVIDIA driver first. |
| 2 | Python 3.12 + venv + packages | python.org | ollama, pandas, scikit-learn, shap, matplotlib, ortools + the 'All services' set. |
| 3 | Dev tools | Git, VS Code, Postman or Bruno | Docker Desktop is optional (only to run the full stack locally). |
| 4 | Benchmark and test files | From the repo (PR #1: tests/llm_bench) | Rebase PR #1 first (see CHANGELOG). |

**Done when:** `ollama list` shows both models, the LLM benchmark runs, `pytest` passes.

#### Ahmed - GRC lead (development laptop only)

| # | Install | From | Notes |
|---|---|---|---|
| 1 | Python 3.12 + venv | python.org | No Docker and no local LLM on this laptop (7 GB RAM). |
| 2 | Python packages | 'All services' set + pypdf or pdfplumber, python-docx, ortools, streamlit | Install in the venv. |
| 3 | Dev tools | Git, VS Code, Postman or Bruno | Keep other apps closed while the IDE runs. |
| 4 | Connections | Postgres on Hamza's laptop; GRC LLM on Ganna's laptop; mocks from G-02 when offline | Get the IP addresses from Hamza and Ganna. |

**Done when:** `pytest` passes, a Streamlit page opens, the GRC API answers a health check.


## 7. Team-wide items

| Item | Week | Status | Requirements | Note |
|---|---|---|---|---|
| Each member installs their tools (see section 6.9 checklist) | W1 | Not Started | BONUS-2 | Omar: VMware + EVE-NG + images; Ganna: Ollama + models; Yassin: Red Docker images; all: dev tools. |
| Proposal package (backgrounds, contract, proposal) | Before W1 | Completed | ADMIN-01 | Documents dated 24 Nov 2026; submitted to the instructor (confirmed by Yassin on 2026-12-10). |
| Bonus evidence pack: diagram, contracts, traced run, failure tests, approvals record | W4-W5 | Not Started | BONUS-9 | Yassin collects; each owner adds their part. |
| Every member explains another member's code and the interfaces | W5 | Not Started | GEN-02, BONUS-10 | Done in Y-14 rehearsals. |
| Closed-loop evasion round (Red adapts to Blue) - stretch | W5 | Not Started | BONUS-4 | Only if all P0 tasks are done. |


## 8. Rules

- Attack only the lab. The target allowlist is in code. Nothing is bridged to the university network.
- Synthetic data only. No real or personal data goes to any hosted LLM.
- A task is Completed only when its evidence (PR, test, screenshot, log) is linked.
- Never invent results, citations or test numbers. If something fails, report it.
- Every member must be able to explain their own code and the interfaces in the oral defense.
- Disclose AI assistance in each submission, as the handout requires.

## 9. Decision D-022 — Final 5-week plan, strict roles, simpler design, fixed hardware plan

- **Date / author:** 2026-12-04, Yassin (with AI assistance). **Status:** Proposed — approve at the kick-off.
- **Context:** The first plan (8 weeks, 77 tasks) was over-engineered and gave Red tasks to Blue members. The team asked for 4–5 weeks, strict roles, and no hardware upgrades.
- **Choice:**
  1. **Roles:** Yassin = Red + leader. Omar and Hamza = Blue. Ganna = AI/ML, Data & QA + GRC support. Ahmed = GRC.
  2. **Plan:** 5 weeks, 58 tasks + 5 team-wide items (T-01..T-05). Milestones M0..M5. Only 3 stretch items (Y-12, A-12, T-05).
  3. **Simpler design:** no Redis Streams and no outbox (plain REST + retry + duplicate check + dead-letter; supersedes the outbox part of D-009/D-010, W1–W8 in D-020, and the open D-021). Two risk plug-ins (NIST 800-30 / ISO 27005 style, and OCTAVE Allegro). No separate trace ledger or hash-chained audit log (trace view only). No mandatory Cisco ASAv.
  4. **Hardware (nobody adds hardware):** Omar's laptop runs EVE-NG in VMware Workstation and Ollama (Blue). Yassin's laptop runs the Red stack in Docker Desktop and Ollama (Red). Hamza's laptop is the services host. Ganna's laptop runs Ollama (GRC/ML). Ahmed's laptop is development only. Docker Desktop must not run on the EVE host (Hyper-V breaks VMware nesting).
  5. **Licensing:** Cisco ASAv images from CML-Free may only be used inside CML. H-04 offers CML-Free on a separate machine or a log parser tested on labelled sample logs.
- **Consequences:** Old task IDs are retired (map below). `pm/tasks/*.yaml` was replaced. Requirement coverage is unchanged: all 90 requirement IDs are covered by at least one task (418-R3S and PROPOSAL-A5 by stretch tasks only). Some older docs (ARCHITECTURE, TESTING, service READMEs) may still use old task IDs, Redis or the outbox; use this map and treat this plan as the newer source.

### Old → new task ID map

| Old ID | New ID | Old ID | New ID |
|---|---|---|---|
| PM-00 | T-02 | BLU-01 | H-05 |
| PM-01, PM-02, PM-03, PM-04 | Y-01 | BLU-02 | H-06 |
| INF-01 | H-01 | BLU-03 | O-02 (moved from Ganna to Omar) |
| INF-02 | H-01 | BLU-04 | O-03 |
| INF-03, INF-04 | H-02 | BLU-05 | O-04 |
| INF-05, INF-06 | H-03 | BLU-06 | O-05 |
| INF-07 | H-04 | BLU-07 | H-07 |
| INF-08, INF-10 | H-09 | BLU-08 | O-06 |
| INF-09 | Y-04 | BLU-09 | O-07 |
| INT-01, INT-02 | Y-02 (+ O-01, A-02) | GRC-01 | A-01 |
| INT-03 | H-08 | GRC-02 | A-02 |
| INT-04 | G-02 | GRC-03 | A-03 |
| INT-05 | G-02, G-12 | GRC-04 | G-06 |
| INT-06 | G-10 (trace view only; no hash-chained ledger) | GRC-05, GRC-06 | A-04 |
| INT-07 | H-08 | GRC-07 | A-05 |
| INT-08 | G-12 (moved from Yassin to Ganna) | GRC-08 | A-06 |
| INT-09 | T-05 (stretch) | GRC-09 | A-07 |
| INT-10 | A-12 (stretch) | GRC-10 | A-08 |
| RED-01 | Y-03 | GRC-11 | G-07 (moved from Hamza to Ganna) |
| RED-02 | Y-05 | GRC-12, GRC-13 | A-09 |
| RED-03 | Y-09 | AI-01 | G-01 |
| RED-04 | Y-08 (moved from Omar to Yassin) | AI-02 | G-03 |
| RED-05 | Y-07 | AI-03 | G-04 |
| RED-06 | Y-06 | AI-04 | O-09, G-10 |
| RED-07 | Y-06 (verifiers) | QA-01, QA-02, QA-03 | G-05 |
| RED-08 | Y-11 | QA-04 | G-08 |
| RED-09 | Y-10 | QA-05 | G-09 |
| RED-10 | Y-12 (stretch) | QA-06 | folded into Y-13 |
| UI-01 | G-10 | DOC-01 | Y-13 |
| UI-02 | O-08 | DOC-02 | O-10 (+ H-10, G-11) |
| UI-03 | A-10 | DOC-03 | A-11 (+ G-11) |
| UI-04 | Y-10 (Red run page dropped) | DOC-04 | T-03 |
| DOC-05, DOC-06 | Y-14, T-04 | | |

## 10. Alignment with the instructor's Enterprise SRS v2.0 (6 Dec 2026)

Dr. Hataba sent `CNC_418_411_419_Enterprise_SRS.docx` with the announcement "For Those Who Treated the First Project Handout Like Terms & Conditions". It restates the same capstone as a software-house specification: 12 mandatory modules (M01-M12), 8 stretch/bonus modules (E01-E08), P0-P3 priorities, assumptions, open questions, a Business Model Canvas and release gates. Every feature ID is mapped to the 100-point rubrics. **The scope is mostly the same as the handout. What is new is the paperwork, a few named features and some exact field names.**

### 10.1 What is new and what we changed

| SRS item | What it asks | Change in TRIAD |
|---|---|---|
| Gate 1 (ARB) | Team SRS for M01-M12/E01-E08, 1-page Business Canvas, frozen OpenAPI/JSON schemas, 10-min review with Dr. Hataba before scaling code | New tasks **O-11** (SRS, lead Omar, every owner writes their modules) and **O-12** (Canvas). Skeletons in `docs/srs/`. Y-01 books the review; Y-02 freezes the contracts. |
| M01-02 API-01 | Asset profile returns `hostname`; answers in < 500 ms | `hostname` is now required in `asset_profile.schema.json`; A-01/A-02 updated; latency test in A-02. |
| M01-03 API-02 | `X-Attack-Stage` header next to `X-Exercise-Run-ID` | Added to Y-02/Y-03 and the OpenAPI file; Blue keeps both only in `labels`. |
| M01-04 API-03 | Findings API accepts JSON **and SARIF 2.1.0**; rejects unverified findings | A-02: SARIF input + 422 for `exploit_status != verified`. |
| M04-04 | Ordered `chain_steps` array | New top-level `chain_steps` in `finding.schema.json`; `chain` keeps `chain_id`/`goal`; old `chain.steps` accepted until the v1.0 freeze. |
| M05-04 | Unified schema with `timestamp_utc, src_ip, dst_ip, host_id, user, process, mitre_hint, raw_log` | New `normalized_event.schema.json`; H-06 uses it. |
| DEP-01 | Frozen OpenAPI 3.0 / JSON Schema contract | New `contracts/openapi.json` (OpenAPI 3.1, same schema dialect as our JSON Schemas); checked by `scripts/validate_contracts.py`. |
| DEP-02 | Prove the run ID never becomes an ML feature | `labels` object in the normalized event (no extra keys allowed) + a CI test in G-04. |
| M01-06 | Role workspaces (Red Operator, SOC, CISO, Admin) with audited action logs | New task **H-11** (shared console, audit log, Red Operator and Admin pages). The Red run page that was dropped in D-022 is back here. |
| M07-02 | Autonomy depends on asset tier: auto only on Tier 3/4 above a confidence threshold; Tier 1/2 always need approval | O-05 changed. |
| M10-01 | Pluggable ISRM with OCTAVE Allegro, CRAMM, MEHARI, EBIOS and ISO 27005 / NIST 800-30 | A-05 now implements all five (two in full, three lighter plug-ins); 8 h -> 11 h. This reverses part of D-022. |
| M11-03 | State name `PENDING_CISO_APPROVAL` | A-08 updated. |
| M12-03 | Live breach-notification countdown | A-08 updated. |
| E05-01 / report rubric | FinOps: tokens, cost, latency per run; token budgets | New task **G-14** (metering, budgets, fallback in the shared LLM client); numbers feed the Canvas and the reports. |
| Gate 2 | Each subsystem up with mocks; API-01 -> API-03 -> API-04 without schema errors | New task **G-13** (smoke test, end W3). |
| Gate 3 / reports | 3-4 ADRs in each report; FinOps metrics (418), confusion matrix (411), BIA proofs (419) | Y-13, O-10, A-11 updated. |
| M02-M04 details | XSS contexts, error-based SQLi, statistical blind SQLi, OOB DNS, imported mobile traffic, debug endpoints | New task **Y-15** checks the existing Red code against the SRS and adds only what is missing. |
| Smaller items | Session memory, context inspector, payload hashing, response compression (OQ-02); SOAR driver list (OQ-03); conflict screen with both citations (OQ-04); page/article citations; Sysmon persistence events; auditd outbound sockets | Steps added to Y-09, H-07, A-04, A-03, H-05, H-03. |

Every SRS feature ID, gate and open question is now a requirement ID in `docs/requirements.yaml` (course "SRS"), so `docs/REQUIREMENTS.md` shows which task covers it. Result: **163 requirement IDs, 0 uncovered** (3 stretch-only, as before).

### 10.2 Gates and our calendar

The SRS uses semester weeks (Gate 1 = week 4, Gate 2 = week 9, Gate 3 = week 12, Gate 4 = final week). Dr. Hataba will not give more information, so the team set its own targets (D-024): Gate 0 = done (H-01, 5 Dec), **Gate 1 pack ready by Sun 13 Dec**, Gate 2 = end W3, Gate 3 = end W4, Gate 4 = W5. We present the Gate 1 review whenever he calls it.

### 10.3 Open points decided by the team

The SRS leaves four points open and no extra input from the instructor is expected, so the team decided them in D-024 (section 10.5).

### 10.4 Decision D-023 - Adopt the Enterprise SRS as the engineering baseline

- **Date / author:** 2026-12-06, Yassin (with AI assistance). **Status:** Proposed - approve at the next sync.
- **Context:** The instructor asked every team to adopt SRS v2.0 as its baseline and to trace every feature ID to the rubric.
- **Choice:** Keep the D-022 plan and roles. Add the SRS IDs to the requirement registry; add tasks O-11, O-12, H-11, G-13, G-14, Y-15; update contracts to v0.2 (hostname, chain_steps, normalized event, OpenAPI); implement all five ISRM methods (reverses the "two plug-ins" part of D-022); bring back a Red Operator page inside the shared console.
- **Consequences:** Planned hours rise from 358 h to 393 h. Contract changes are additive except `hostname`, which is now required (examples and mocks updated). Y-02 freezes v1.0 at Gate 1.

### 10.5 Decision D-024 - Team decisions on the open SRS points

- **Date / author:** 2026-12-06, Yassin with the team (with AI assistance). **Status:** Accepted by the team leader.
- **Context:** The SRS leaves the gate dates, the OpenAPI version, the depth of the ISRM methods and the SRS format open. Dr. Hataba will not provide more information, so the team decides and records the reasons for the oral defense.
- **Choice:**
  1. **Gate dates:** Gate 1 pack (SRS, Canvas, frozen contracts) ready by Sun 13 Dec; Gate 2 = end W3; Gate 3 = end W4; Gate 4 = W5. Reason: the real dates are unknown, so being ready early is the safe choice.
  2. **OpenAPI version:** keep OpenAPI 3.1 (`contracts/openapi.json`). Reason: it is the current OpenAPI 3.x release, FastAPI produces it by default, and it uses the same JSON Schema 2020-12 dialect as our schema files, so there is one copy of each schema. If a 3.0 copy is ever required, it can be converted in about 1-2 hours.
  3. **ISRM methods:** all five SRS methods behind one interface: ISO 27005 / NIST SP 800-30 and OCTAVE Allegro in full; CRAMM, MEHARI and EBIOS RM as lighter plug-ins (A-05). Reason: matches the SRS wording exactly.
  4. **SRS format:** one shared team SRS (`docs/srs/SRS.md`) with a clearly marked section per course. Reason: same shape as the instructor's SRS, and each course stays easy to grade.
- **Consequences:** Y-01 no longer waits for instructor answers. Every feature row of the team SRS now has a draft design; five 1-hour review tasks (Y-16, O-13, H-12, G-15, A-13) make each owner check and own their rows by Sat 12 Dec, and O-11 drops from 6 h to 5 h. Planned hours: 393 h -> 397 h.

### 10.6 Decision D-030 - Workflow tools (n8n): allowed, not adopted for now

- **Date / author:** 2026-12-10, Yassin with the team (with AI assistance). **Status:** Accepted by the team leader.
- **Context:** Dr. Hataba's announcement allows self-hosted workflow tools such as n8n as glue (webhooks, human approvals, alerts). It forbids using them in place of our own offensive verification, ML/XAI detection, RAG mapping and risk/BIA code. Every workflow JSON must be committed to GitHub and defended orally.
- **Choice:** Do not use n8n in the P0/P1 plan. Our approval gate (O-05), SOAR drivers (H-07) and incident posting (O-06) stay plain REST in our own code (D-022). One optional stretch task, H-13 (Hamza), may add an n8n approval/alert flow after all P0 tasks are done.
- **Reason:** n8n adds another container to the services host and workflow JSON that four more people must learn and defend, with no marks for it. The decision is easy to reverse.
- **Rules if n8n is ever added:** it only carries messages and waits for a human; decisions, tier checks, the never-block list and the drivers stay in our code; it runs as a compose service; no cloud nodes; telemetry off; no secrets in the JSON; JSONs in `lab/n8n/`; every member who touches it can explain it.
- **Consequences:** One stretch task (H-13, 4 h, P2, not counted in planned hours). No contract changes.

### 10.7 Decision D-031 - EVE-NG scope and docker-compose reproducibility

- **Date / author:** 2026-12-16, Yassin with the team (with AI assistance). **Status:** Accepted by the team leader.
- **Context:** Dr. Hataba's notice says EVE-NG may be used only as the network and victim-endpoint lab for CNC 411 (firewalls, Windows AD, Linux VMs). All Red, Blue AI/SOAR, GRC services and application/LLM targets must run reproducibly from docker-compose.yml. Every SRS specification and every rubric deliverable is mandatory; cutting corners means severe grade penalties.
- **Choice:**
  1. **In EVE-NG only:** OPNsense + Suricata, FortiGate-VM, Windows AD DC, Ubuntu server, and Kali (optional, manual use).
  2. **Everything else is a compose service** that starts from a clean clone with `docker compose --profile all up`: Red agent, every Blue stage as its own service (ingest, normalizer, detector, triage, approval gate, SOAR, incident poster), GRC API, console, Postgres, Fluent Bit, targets, mocks and the LLM.
  3. **LLM:** compose gets an `llm` (Ollama) service and the shared LLM client reads `LLM_BASE_URL`. On our laptops we may point it at a native Ollama, because Omar's laptop cannot run Docker Desktop (it is the EVE host). We record this in an ADR.
  4. **Attack scripts (O-02)** run from an `attack-runner` container on the services host, which reaches the lab through the host-only network. The Kali VM is optional. (Narrowed by D-034: the acceptance runs use the same code as Python on Omar's laptop, because a container on the services host has source 10.10.99.10.)
  5. **Proof:** the Gate 2 smoke test (G-13) also starts a clean clone, and CI validates `docker compose --profile all config`.
- **Consequences:** New task H-14 (Hamza, P0, 2 h). G-13, G-14 and O-02 get +1 h each. Planned hours 397 h -> 402 h. No contract changes. If n8n (D-030) is ever added, it is a compose service too.
