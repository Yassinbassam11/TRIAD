# Clean-clone run of `main`, 25 December 2026 (H-09 / H-14)

Commit: `1c98b08` (after the merge sweep of 25 Dec). Windows 11, Git Bash, Python 3.14.6 (CI uses 3.12), Docker Desktop.

## Verdict

**FAILED.** `grc-api` crash-loops in Docker, so the GRC service never starts.

| Path | Result |
|---|---|
| 1: REPORT_418 section 7 + README "Getting started" | **FAILED** |
| 2: README "Run the whole platform from a clean clone (D-031)" | **STOPPED BEFORE COMPLETION** (not passed). It had already failed at `up --wait`. Model download not finished, `preflight.py` not run. |

The H-09 / H-14 check "another member rebuilds from the guide" stays **open**. An AI assistant ran these steps on the
team leader's laptop.

## How this differs from a clean machine

- Docker base images and build cache were already on the laptop. Times are not first-install times.
- Playwright browsers of an older version were already in the user profile.
- `docker-compose.yml` sets `name: triad`, so both paths ran with `COMPOSE_PROJECT_NAME=triadclean-a` / `triadclean-b`
  to keep the existing `triad` volumes untouched. Volumes of both clean projects started empty.
- The stopped `triad` containers and networks held the lab subnets and were removed first (`down` without `-v`).
- Each path used its own fresh `git clone` and Python venv.

## Path 1: exact commands

| Command | Result |
|---|---|
| `git clone https://github.com/Yassinbassam11/TRIAD.git triad` | ok |
| `cp .env.example .env` | ok |
| `pip install pyyaml jsonschema referencing ruff pytest` | ok |
| `pip install pyyaml jsonschema referencing ruff pytest httpx playwright` | ok |
| `make check` | **failed**: `make: command not found` |
| set `RED_API_KEY` to a random value; `GRC_BASE_URL` left as in `.env.example` | `change-me` still on 14 lines |
| `docker compose --profile grc up -d` | exit 0, but `grc-api` restarts forever |
| `docker compose --profile targets up -d` | exit 0, targets healthy |
| `pytest services/red -m "unit or contract" -q` | 497 passed, 18 deselected |
| `TRIAD_LAB=1 pytest services/red -m lab` | **7 failed, 3 passed** |
| `python services/red/scripts/export_chain_to_grc.py --run-id <RUN_ID>` | **failed**: the placeholder is a shell syntax error |
| the same without `--run-id` (deviation) | **failed**: `blocked http://grc-api:8000/api/v1/findings: name did not resolve` |

Added by hand, not in the guide: the recipe of `make check`. Ruff, contracts and PM check pass. `pytest` with only the
documented packages: 31 skipped, 25 deselected, **33 errors** (`ModuleNotFoundError`: fastapi, psycopg, openai, numpy,
streamlit, pydantic, cryptography).

## Path 2: exact commands

| Command | Result |
|---|---|
| fresh `git clone`, `cd triad` | ok |
| `python scripts/lab/make_env.py` | ok, `.env` written |
| `docker compose --profile all up -d --build --wait` | **failed**: `container triadclean-b-grc-api-1 is unhealthy` |
| `python scripts/lab/llm_models.py` | **stopped before completion**, no model installed |
| `python scripts/preflight.py` | **not run** |

The raw log shows `[exit 0]` for the `up` command. That is the exit code of the `grep` filter after it, not of Compose.

After the stop: `red-api` had exited with `httpx.ConnectError: Connection refused`. The cause is the crAPI address: the
chain calls `127.0.0.1:8081`, which inside the container is the container itself. Every other service except `grc-api`
was up.

## Failures and causes

1. **`grc-api` crash-loop.** `grc/mapping/conflicts.py` takes `parents[4]` of its own path. In the image the file is
   `/app/grc/mapping/conflicts.py`, which has no fifth parent: `IndexError: 4`. Added on 23 Dec (`d6cf9b0`), so it was
   on `main` before the sweep. A fix is in a separate PR.
2. **`make check`**: GNU Make is not on Windows by default, and the guide does not list it.
3. **README packages are not enough to run the tests.**
4. **Lab test `test_web_lab`**: the guide does not say `playwright install`.
5. **Five chatbot tests and the proxy-log test**: the targets' `ollama` service had no model (`ollama list` is empty).
   The guide does not say to pull `qwen2.5:1.5b`. That this is the cause of all six is likely but **not confirmed**.
6. **Export script**: `.env.example` has `GRC_BASE_URL=http://grc-api:8000`, which works only inside Docker.

## Raw output

Local folder and user names are replaced; ANSI codes removed.

- [Path 1](2026-12-25_path1-raw.txt), [diagnostics](2026-12-25_path1-diagnostics.txt),
  [`make check` by hand](2026-12-25_path1-make-check-by-hand.txt)
- [Path 2 up to the stop](2026-12-25_path2-raw.txt), [state after the stop](2026-12-25_path2-diagnostics.txt)
