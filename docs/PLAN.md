# TRIAD — Final 5-Week Plan

> Source of truth for tasks is `pm/tasks/*.yaml` (generated views: `pm/TASKS.md`, `pm/team/*.md`). This file keeps the roles, timeline, hardware and install plan. Per-task steps live in the task files. Requirement coverage: `docs/REQUIREMENTS.md`.

## 1. What changed from the first plan

- Strict roles: Red work is only Yassin's, Blue work only Omar's and Hamza's, GRC work Ahmed's with Ganna's help. No Red tasks for Blue members.
- 5 weeks instead of 8. Milestones are simply the end of each week.
- 58 tasks instead of 77 (only 2 are stretch). Each task is one clear piece of work.
- Removed or simplified: Redis Streams and the outbox pattern (plain REST + retry + duplicate check), one of the three risk methods (two plug-ins remain: ISO 27005 / NIST SP 800-30 and OCTAVE Allegro), the separate trace ledger, a mandatory Cisco ASAv, and most of the stretch features.
- Fitted to real hardware: Omar's laptop (40 GB RAM) hosts the EVE-NG lab and the Blue LLM, Yassin's runs Red + its LLM, Ganna's runs the GRC LLM and ML.
- Every requirement in the handout is still covered by at least one task (checked automatically against all 90 requirement IDs in docs/requirements.yaml).

## 2. Roles

| Member | Role | Own tasks | Planned hours (P0+P1) |
|---|---|---|---|
| **Yassin Bassam** | Team Leader & Red Team (CNC 418) | 14 | 86 h |
| **Omar Sameh** | Blue Team - detection, AI triage, response (CNC 411) | 10 | 64 h |
| **Hamza Ahmed** | Blue Team - lab, logs, containment (CNC 411) | 10 | 68 h |
| **Ganna Mokhtar** | AI/ML, Data & QA Lead + GRC support | 12 | 68 h |
| **Ahmed Mohammed** | GRC Lead (CNC 419) | 12 | 72 h |

Red is a one-person subsystem, so Yassin's load is higher. To balance it, the Purple scenario runner (G-12) moved to Ganna.

## 3. Simple architecture

- **Red (Yassin):** Python agent: scope guard -> tools (httpx, Playwright, OpenAPI, chat) -> attacks + verifiers -> LLM planner (picks from a code-built list) -> JSON + SARIF reporter. Targets: Juice Shop, crAPI, small RAG chatbot.
- **Blue (Omar + Hamza):** EVE-NG lab (OPNsense + Suricata, FortiGate-VM, Windows AD DC, Ubuntu, Kali) -> Fluent Bit -> normalizer -> rules + ML detector -> LLM triage -> approval gate -> SOAR adapters -> incidents to GRC.
- **GRC (Ahmed + Ganna):** FastAPI + Postgres/pgvector: asset profiles, regulation upload, mapping, risk engine, BIA, optimizer, CISO sign-off, AAR. Streamlit dashboard.
- **Shared:** Ollama local LLMs on three GPU laptops (Yassin: Red; Omar: Blue; Ganna: GRC; models per D-006, still Proposed), one Docker Compose file, JSON contracts in contracts/, run ID on every event.

Data flow: **GRC** publishes asset profiles → **Red** attacks by criticality and sends verified findings → **Blue** detects, explains, contains and sends incidents → **GRC** updates risk. One `exercise_run_id` links everything.

## 4. Timeline

| Week | Dates | Goal | End-of-week checkpoint |
|---|---|---|---|
| W1 | 06 Dec - 12 Dec | Foundations | Contracts frozen; lab and Compose base up; Red targets running; asset register + GRC API stub; LLM client ready. |
| W2 | 13 Dec - 19 Dec | Core engines (part 1) | Red tools + web attacks; logs flowing and normalized; regulation upload; standards KB; attack scripts started. |
| W3 | 20 Dec - 26 Dec | Core engines (part 2) + first link-up | Planner, logic/API/LLM attacks, SARIF; detection, triage, approval gate, SOAR; mapping, risk engine, BIA; first finding reaches Blue and GRC. |
| W4 | 27 Dec - 02 Jan | Integration + evaluation | Purple scenario end to end; confusion matrix; fault tests; dashboards; report drafts. |
| W5 | 03 Jan - 09 Jan | Finish + defend | Videos, final reports, rehearsals with surprise inject, submission. |

### What each person does each week

| Member | W1 | W2 | W3 | W4 | W5 |
|---|---|---|---|---|---|
| Yassin | Y-01, Y-02, Y-03, Y-04, Y-05 | Y-01, Y-05, Y-06, Y-07, Y-09 | Y-01, Y-07, Y-08, Y-09, Y-10, Y-11 | Y-01, Y-11, Y-12, Y-13 | Y-01, Y-13, Y-14 |
| Omar | O-01, O-02 | O-02, O-03 | O-02, O-03, O-04, O-05, O-06 | O-06, O-07, O-08, O-09, O-10 | O-10 |
| Hamza | H-01, H-02, H-03 | H-03, H-04, H-05, H-06 | H-06, H-07, H-08 | H-07, H-09, H-10 | H-10 |
| Ganna | G-01, G-02 | G-03, G-06 | G-03, G-04, G-07 | G-05, G-08, G-09, G-10, G-12 | G-11 |
| Ahmed | A-01, A-02 | A-02, A-03, A-04 | A-04, A-05, A-06, A-07 | A-06, A-08, A-09, A-10, A-11 | A-11, A-12 |

**Priority:** P0 = must do · P1 = needed for full marks · P2 = stretch (not in planned hours).  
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
- All RAM/disk sizes here are planning estimates. Hamza confirms them in H-02 once the lab is built.

## 7. Team-wide items

| Item | Week | Status | Requirements | Note |
|---|---|---|---|---|
| Each member installs their tools (see section 6) | W1 | Not Started | BONUS-2 | Omar: VMware + EVE-NG + images; Ganna: Ollama + models; Yassin: Red Docker images; all: dev tools. |
| Proposal package (backgrounds, contract, proposal) | Before W1 | In Review | ADMIN-01 | Documents are dated 24 Nov 2026; submission to the instructor is not yet confirmed - Yassin to confirm. |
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
