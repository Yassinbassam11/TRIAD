# H-14 platform llm service: live check on the services host (2026-12-17)

Branch `feature/infra-compose-llm`, Docker Desktop 29.10.1 on Windows, image `ollama/ollama:0.40.21` (the same pin
as the targets' own model server).

## Compose configuration

- `docker compose --profile all config -q`: OK. Also with `-f docker-compose.gpu.yml`: OK. The CI job `compose` runs
  both.
- `OLLAMA_MODELS_DIR=D:/triad-models docker compose --profile llm config`: the llm volume becomes the host folder
  (`source: D:/triad-models`, `target: /root/.ollama`). Empty: the named volume `llm-models`.

## Service

| Check | Result |
|---|---|
| `docker compose --profile llm up -d --wait llm` | `triad-llm-1 Healthy` (healthcheck `ollama list`), port `127.0.0.1:11435->11434` |
| `python scripts/lab/llm_models.py --only nomic-embed-text` | `success`, `OK: 1 models: nomic-embed-text` |
| From a platform container (`blue-api`): `POST http://llm:11434/v1/embeddings`, the OpenAI-style path the shared client uses with `LLM_BASE_URL=http://llm:11434/v1` | vector of 768 numbers, model `nomic-embed-text` |
| From this laptop: `GET http://127.0.0.1:11435/api/tags` | `['nomic-embed-text:latest']` |
| From the `lab_targets` network (throwaway container): TCP to llm's address 172.31.0.2:11434 | refused (not reachable) |
| Same: does the name `llm` resolve? | no |
| Control: the same TCP test from the `platform` network | reaches llm |

The first attempt at the isolation check was not valid: the `lab_targets` network did not exist on this laptop (the
targets run on Yassin's), so the test container never started. The network was then created by compose
(`up --no-start` of the targets' ollama, removed afterwards) and the test repeated with an image already on the laptop.

## Not checked here

- The chat models (`qwen3.5:4b`, `gemma4:e4b-it-qat`, several GB each) were not pulled; the same script pulls them
  without `--only`.
- GPU: this laptop's GPU was not used; only the compose file with the GPU override was validated.
- A clean clone on another member's laptop (H-14 acceptance) is still to do.
- Ganna's local-host guard in #115 is not merged; it must allow the host `llm`.
