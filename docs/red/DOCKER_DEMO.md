# Running Red's demo commands inside Docker

The planner calls the platform's own model server (compose service `llm`, `http://llm:11434/v1`). The
commands run in a small shell container (`red-demo`, `docker-compose.demo.yml`), so nothing runs in the
laptop's Python. Run the `docker` commands from the repo root.

## Once, before the first use

`.env` (containers read it; these values do not need to change again):

```
LLM_BASE_URL=http://llm:11434/v1
LLM_MODEL_PLANNER=qwen3.5:4b
LLM_REASONING_EFFORT=none
```

`RED_API_KEY` must also be set. Then start the services, download the model and build the shell image
(on a laptop without an NVIDIA GPU, leave out `-f docker-compose.gpu.yml`):

```powershell
docker compose -f docker-compose.yml -f docker-compose.gpu.yml --profile llm --profile targets --profile grc up -d --wait
docker exec triad-llm-1 ollama pull qwen3.5:4b
docker compose -f docker-compose.yml -f docker-compose.demo.yml build red-demo
```

## Each time

```powershell
docker compose -f docker-compose.yml -f docker-compose.gpu.yml --profile llm --profile targets --profile grc up -d --wait
docker compose -f docker-compose.yml -f docker-compose.demo.yml run --rm red-demo
```

The second command opens a shell. In it:

```bash
pytest -m integration tests/integration/test_llm_roles.py::test_red_planner_gets_validated_action -v
python services/red/scripts/live_planner_demo.py
python services/red/scripts/export_chain_to_grc.py
```

- The first two call the model. `live_planner_demo.py` sends no attack traffic (its actions are stubs).
- `export_chain_to_grc.py` **runs the real chain** against the lab's crAPI and stores a new finding in GRC.
- The first model call after a few idle minutes waits while the model loads (17 s for the test in one run).
  The very first call after the model is downloaded takes longer (85 s once, on the GPU).

## Why there is a port forwarder

Red's target and GRC addresses are ports on `127.0.0.1`, which compose publishes on the laptop. Inside a
container `127.0.0.1` is the container itself. `lab/red-demo/forward.py` opens the same ports in the shell
container and forwards them to the lab proxy (`172.30.0.10`) and, for port 8003, to `grc-api`. The scope
guard and its allowlist are not changed: it refuses the name `grc-api` (not a lab address), as it did when
this was first tried.

## Not covered

The `red-api` service is not used here. Its image does not install `libs/triad_common/requirements.txt`, and
its container has no forwarder for the `127.0.0.1` addresses.
