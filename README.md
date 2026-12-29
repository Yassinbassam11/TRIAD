# TRIAD — Integrated AI-Powered Red–Blue–GRC Cybersecurity Platform

> E-JUST · Integrated Cybersecurity Capstone · Fall 2026 · Instructor: Dr. Muhammad Hataba
> CNC 418 Software Security · CNC 411 Fundamentals of Cybersecurity · CNC 419 IT Security and Risk Management

**Status (26 December 2026):** final version for the course submission. Red, Blue and GRC are built and tested; known limits are written in each report.

- **Reports:** [CNC 418 Red](docs/reports/418/Team_TRIAD_CNC418_Report.pdf), [CNC 411 Blue](docs/reports/411/Team_TRIAD_CNC411_Report.pdf), [CNC 419 GRC](docs/reports/419/Team_TRIAD_CNC419_Report.pdf)
- **Design:** [team SRS](docs/srs/Team_TRIAD_SRS.pdf), [Business Model Canvas](docs/srs/Team_TRIAD_Business_Model_Canvas.pdf), [API contract](contracts/openapi.json)
- **Open tasks:** [`pm/PROGRESS.md`](pm/PROGRESS.md)

*Think like attackers. Engineer like defenders. Decide like risk owners.*

## What we are building

Three course systems that also work as one platform:

| System | Course | What it does |
|---|---|---|
| **Red Agent** | CNC 418 | LLM-planned, programmatically verified attack chains across web, business logic, LLM/ML and mobile/API targets; exports JSON + SARIF 2.1.0 |
| **Blue Pipeline** | CNC 411 | Vendor-agnostic telemetry (FortiGate, Cisco, OPNsense, Windows/AD, Linux) → rules + ML with explanations → LLM triage → guarded SOAR containment → MTTD/MTTC/MTTR |
| **GRC Platform** | CNC 419 | Asset criticality, standard-neutral regulation ingestion, cross-framework mapping with conflicts, pluggable risk engine with live updates, BIA, optimizer, CISO sign-off, AARs |
| **Integration** | Bonus | Shared contracts, exercise run IDs, reliable delivery (retry, duplicate check, dead-letter), traceable run, one continuous Purple scenario |

```mermaid
flowchart LR
  GRC["GRC (419)"] -- "asset profiles" --> RED["Red (418)"]
  GRC -- "asset profiles" --> BLUE["Blue (411)"]
  RED -- "tagged attacks" --> LAB["Isolated lab"]
  LAB -- "telemetry" --> BLUE
  RED -- "verified findings (JSON/SARIF)" --> GRC
  RED -- "findings + PoCs" --> BLUE
  BLUE -- "incidents + MTTD/MTTC/MTTR" --> GRC
  BLUE -- "containment" --> LAB
```

Full design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Screenshots

All data is synthetic and every attack ran in the isolated lab.

### One attack, traced across Red, Blue and GRC
![Trace of one exercise run](docs/evidence/int/2026-12-26_web-run_trace-WEB03.png)

### Blue: a person approves containment
![SOC approval queue](docs/reports/411/fig-approval-AD04.png)

### GRC: risk updates from attacks and containment
![Risk register](docs/evidence/ui/2026-12-25_a06-risk-register-updates_local.png)

### GRC: choosing safeguards within a budget
![Optimizer](docs/evidence/ui/2026-12-25_g07-optimizer-tab-200000_local.png)

### GRC: breach notification deadlines
![Breach clocks](docs/evidence/ui/2026-12-25_a08-breach-clocks_local.png)

## Team

| Member | Role | Personal file |
|---|---|---|
| Yassin Bassam | Team Leader & Red Team (CNC 418) | [`pm/team/Yassin.md`](pm/team/Yassin.md) |
| Omar Sameh | Blue Team: detection, AI triage, response (CNC 411) | [`pm/team/Omar.md`](pm/team/Omar.md) |
| Ganna Mokhtar | AI/ML, Data & QA Lead + GRC support | [`pm/team/Ganna.md`](pm/team/Ganna.md) |
| Hamza Ahmed | Blue Team: lab, logs, containment (CNC 411) | [`pm/team/Hamza.md`](pm/team/Hamza.md) |
| Ahmed Mohammed | GRC (CNC 419) | [`pm/team/Ahmed.md`](pm/team/Ahmed.md) |

## Where to find things

| I want to… | Open |
|---|---|
| See project status | [`pm/PROGRESS.md`](pm/PROGRESS.md) |
| See my tasks | `pm/team/<MyName>.md` |
| See all tasks | [`pm/TASKS.md`](pm/TASKS.md) |
| See the final plan | [`docs/PLAN.md`](docs/PLAN.md) |
| See the timeline | [`pm/ROADMAP.md`](pm/ROADMAP.md) |
| Understand requirements and rubric coverage | [`docs/REQUIREMENTS.md`](docs/REQUIREMENTS.md) |
| Understand why we chose X | [`docs/DECISIONS.md`](docs/DECISIONS.md) |
| Read the proposal critique | [`docs/ANALYSIS.md`](docs/ANALYSIS.md) |
| Check API contracts | [`docs/integration/CONTRACTS.md`](docs/integration/CONTRACTS.md) |
| Plan tests and evaluation | [`docs/TESTING.md`](docs/TESTING.md) |
| Set up the lab | [`docs/lab/LAB_SETUP.md`](docs/lab/LAB_SETUP.md) |
| Set up GitHub | [`docs/GITHUB_SETUP.md`](docs/GITHUB_SETUP.md) |
| Prepare reports and videos | [`docs/DELIVERABLES.md`](docs/DELIVERABLES.md) |
| Watch the demo videos | [Drive folder](https://drive.google.com/drive/folders/18Z-SFm-uMvajSr1I6Xc1JVAmx_RTwH7s?usp=sharing) |
| Contribute code | [`CONTRIBUTING.md`](CONTRIBUTING.md) |
| Brief an AI assistant | [`AI_CONTEXT.md`](AI_CONTEXT.md) |

## Getting started (developers)

Prerequisites: Git, Python 3.11+, Docker with Compose v2, GitHub CLI.

```bash
git clone https://github.com/Yassinbassam11/TRIAD.git triad && cd triad
cp .env.example .env                 # fill in lab-only values; never commit .env
pip install pyyaml jsonschema referencing ruff pytest
make check                           # lint + contracts + PM files + tests
docker compose --profile grc up -d   # start one subsystem
```

Profiles: `base`, `grc`, `red`, `blue`, `llm`, `targets`, `mocks`, `all`. Lab VMs are set up separately
([`docs/lab/LAB_SETUP.md`](docs/lab/LAB_SETUP.md)).

## Run the whole platform from a clean clone (D-031)

Everything except the EVE-NG lab VMs runs from `docker-compose.yml` (what runs where: LAB_SETUP.md section 9).

```powershell
git clone https://github.com/Yassinbassam11/TRIAD.git triad
cd triad
python scripts/lab/make_env.py                    # .env with random passwords and API keys; prints only names
docker compose --profile all up -d --build --wait # first run downloads several GB of images
python scripts/lab/llm_models.py                  # pull the models named in .env into the llm service
python scripts/preflight.py                       # isolation checks: must end with 0 failed
```

- **Models on another drive:** set `OLLAMA_MODELS_DIR=D:/triad-models` in `.env` before the first `up`.
- **GPU:** add `-f docker-compose.yml -f docker-compose.gpu.yml` to the `up` command (NVIDIA only). Without it the
  models run on the CPU, slower but the same results.
- **A laptop that cannot run Docker** (Omar's, the EVE host) uses a native Ollama: set `LLM_BASE_URL` to it and run
  `python scripts/lab/llm_models.py --native`.
- **Red, Blue and GRC in one live run:** `python scripts/full_loop.py`. It stops and waits for a person to type `yes`.
- Stop with `docker compose --profile all down` (add `-v` only to delete all data).

## Safety rules (non-negotiable)

1. Offensive actions only against the isolated lab. The Red allowlist is **hard-coded**.
2. Automated containment never touches university or public networks.
3. Synthetic data only. No real or personal data goes to external AI services.
4. High-impact actions (account disable, host isolation, risk acceptance) need recorded human approval.
5. Run `make preflight` before every lab session and demo.

## Repository layout

```
contracts/   shared JSON Schemas + examples         services/red|blue|grc|console
libs/        triad_common shared package        lab/        targets, proxy, collectors
docs/        engineering documentation              tests/      integration, mocks, faults
pm/          project management (generated + manual) scripts/   generator, GitHub setup, validators
```

## Demo videos

Narrated demo videos (3–5 min each) for all three courses: [Drive folder](https://drive.google.com/drive/folders/18Z-SFm-uMvajSr1I6Xc1JVAmx_RTwH7s?usp=sharing)

These are the backup artifact and proof of working execution; they do not replace the live demo at the defense.

## Academic integrity and AI assistance

AI assistants are used for planning, drafting and coding support. Every AI-produced artifact is reviewed, tested and understood by the team member who submits it, and AI assistance is disclosed in each report, as the handout requires.

