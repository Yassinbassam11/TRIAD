"""Pull the models TRIAD uses into the compose llm service, or into a native Ollama (H-14, D-031).

    python scripts/lab/llm_models.py                    # pull every model named in .env into the llm service
    python scripts/lab/llm_models.py list               # show what the llm service has
    python scripts/lab/llm_models.py --also qwen3-embedding:0.6b   # one more model (repeatable)
    python scripts/lab/llm_models.py --native           # same, into a native Ollama on this laptop
    python scripts/lab/llm_models.py --only nomic-embed-text   # just these models (repeatable), e.g. small disk

The models come from .env (LLM_MODEL_PLANNER, LLM_MODEL_TRIAGE, LLM_MODEL_GRC, EMBEDDING_MODEL), or from
.env.example when there is no .env, so this list never drifts from the settings the services read.
Pulling is slow the first time (several GB); a model that is already there is only checked.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from preflight import read_env_file  # noqa: E402  (scripts/ is not a package)

MODEL_SETTINGS = ("LLM_MODEL_PLANNER", "LLM_MODEL_TRIAGE", "LLM_MODEL_GRC", "EMBEDDING_MODEL")
MODEL_NAME = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[a-z0-9._-]+)?$")   # 'qwen3.5:4b'; nothing a shell could read


def models_from(env: dict[str, str], also: list[str]) -> list[str]:
    """Model names in a stable order, each once. A name that does not look like a model name is refused."""
    names = [env.get(key, "").strip() for key in MODEL_SETTINGS] + [a.strip() for a in also]
    unique = list(dict.fromkeys(n for n in names if n))
    bad = [n for n in unique if not MODEL_NAME.match(n)]
    if bad:
        raise ValueError(f"not a model name: {', '.join(bad)}")
    return unique


def ollama(native: bool) -> list[str]:
    return ["ollama"] if native else ["docker", "compose", "exec", "-T", "llm", "ollama"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", nargs="?", choices=["pull", "list"], default="pull")
    parser.add_argument("--also", action="append", default=[], help="one more model to pull (repeatable)")
    parser.add_argument("--only", action="append", default=[], help="pull only this model (repeatable)")
    parser.add_argument("--native", action="store_true", help="use a native Ollama instead of the llm service")
    args = parser.parse_args(argv)
    env = read_env_file(ROOT / ".env") or read_env_file(ROOT / ".env.example")
    base = ollama(args.native)
    if args.command == "list":
        return subprocess.run([*base, "list"], cwd=ROOT, check=False).returncode  # noqa: S603
    try:
        models = models_from({}, args.only) if args.only else models_from(env, args.also)
    except ValueError as error:
        parser.error(str(error))
    failed = []
    for model in models:
        print(f"--- pull {model}", flush=True)
        if subprocess.run([*base, "pull", model], cwd=ROOT, check=False).returncode != 0:  # noqa: S603
            failed.append(model)
    if failed:
        where = "native Ollama" if args.native else "llm service (docker compose --profile llm up -d --wait)"
        print(f"FAILED: {', '.join(failed)}. Is the {where} running?", file=sys.stderr)
        return 1
    print(f"OK: {len(models)} models: {', '.join(models)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
