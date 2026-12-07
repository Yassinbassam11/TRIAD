# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

TRIAD is a five-student E-JUST capstone: a Red agent (CNC 418), a Blue pipeline (CNC 411) and a GRC platform (CNC 419), each graded separately, plus an optional integration bonus. The repo is early: much of the layout is still READMEs and plans, so check that code exists before relying on a documented module or `make` target.

Start with [AI_CONTEXT.md](AI_CONTEXT.md) (state, team, architecture summary; section 6 has the current state, including the lab) and [CONTRIBUTING.md](CONTRIBUTING.md) (workflow, Definition of Done).

## Rules (non-negotiable)

- Never invent results, metrics, citations, requirements or completed work. If unknown, say so. If a requirement is unclear after [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) and the handout, list it as a question for the instructor.
- Offensive code targets only the isolated lab (see allowlist). SOAR configs use lab addresses only.
- Synthetic data only. No real or personal data to hosted LLMs; local Ollama is the default.
- No copyrighted standard text (ISO, PCI) in the repo (D-015).
- Keep handout field names and endpoint paths exactly. A contract change needs a `contract-change` PR.
- Do not silently change approved decisions in [docs/DECISIONS.md](docs/DECISIONS.md); propose a new one.
- Stay within the task's scope. Write simple English; students must be able to defend every line of code.

## Red allowlist

Hard-coded in code, never read from config, `.env` or LLM output:

`localhost`, `127.0.0.1`, `10.10.10.0/24`, `10.10.20.0/24`, `172.30.0.0/24`

[docs/lab/LAB_SETUP.md](docs/lab/LAB_SETUP.md) lists `127.0.0.0/8` and `::1/128` instead of the two loopback names. Ask before using that wider form. Scope guard task: Y-03 in `pm/tasks/10_yassin_red.yaml`. Old IDs such as `RED-01` are retired; the map is in [docs/PLAN.md](docs/PLAN.md) section 9.

## Commands

```bash
pip install pyyaml jsonschema referencing ruff pytest
ruff check .                              # lint (includes bandit "S" rules), line length 120
python scripts/validate_contracts.py      # schemas + valid/invalid examples
python scripts/pm/generate.py             # regenerate PM files (--check to verify only)
pytest -m "unit or contract" -q           # exit code 5 = no tests collected
pytest path/to/test_file.py::test_name    # single test
make check                                # lint + contracts + generate + tests
docker compose --profile grc up -d        # profiles: grc red blue targets mocks all
```

Pytest markers: `unit`, `contract`, `integration`, `lab` (never in CI), `e2e`, `eval`, `slow`. Mark new tests, or the CI filter skips them.

CI runs from `.github/workflows/ci.yml` on every PR. `pm-generate.yml` is manual only (main is protected), so run `python scripts/pm/generate.py` in your PR.

## Architecture

- Python (3.11+, CI uses 3.12), FastAPI, Pydantic v2, PostgreSQL 16 + pgvector (schemas `red`/`blue`/`grc`/`common`), Streamlit console.
- Red, Blue and GRC are separate services. They talk only through REST contracts with a shared envelope: plain REST with retry, duplicate check (idempotent consumers), dead-letter and stale-context mode. No outbox, no Redis (D-022).
- The AI proposes; deterministic code decides. LLM output is schema-validated, and every finding, detection, mapping and action passes a deterministic check or human approval.
- Validate external input with `triad_common` models. Call LLMs only through `triad_common.llm` with a JSON schema.
- Log decisions with their reasons. No hard-coded secrets, IPs or paths outside config (the Red allowlist is the exception).

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/integration/CONTRACTS.md](docs/integration/CONTRACTS.md), [CONVENTIONS.md](docs/integration/CONVENTIONS.md) (IDs, time, severity, state machines), [docs/TESTING.md](docs/TESTING.md).

## Folder layout

```
contracts/       JSON Schemas + valid/invalid examples
libs/            triad_common shared package
services/        red, blue, grc, console (unit tests in services/<x>/tests/)
tests/           integration tests and mocks
lab/             targets, proxy, collectors
docs/            engineering docs; curated evidence in docs/evidence/
pm/              tasks/*.yaml (source data) and generated views
scripts/         PM generator, GitHub setup, validators
```

## Task tracking

- Task status and evidence are edited in `pm/tasks/*.yaml`, then run `python scripts/pm/generate.py`. `Completed` requires evidence.
- Never edit inside `AUTO:START`/`AUTO:END` blocks (`pm/TASKS.md`, `PROGRESS.md`, `team/*.md`, `docs/REQUIREMENTS.md`) or `pm/backlog.csv`.
- Add a `CHANGELOG.md` line for significant changes.

## Branches, commits, PRs

- Branch: `feature/<area>-<topic>` (areas `418 411 419 int infra ui pm`), or `fix/`, `docs/`, `chore/<topic>`.
- Conventional Commits, present tense: `feat(red): verify blind SQLi with repeated timing tests`.
  Types: `feat fix test docs refactor chore perf`. Scopes: `red blue grc int ui infra pm contracts`.
- PR title `<TASK-ID>: <summary>`; fill the template (including `Closes #<issue>` and AI assistance). Aim for under 400 changed lines.
- Never push to `main`. One approval from another subsystem; `contract-change` needs Red, Blue and GRC owners.
