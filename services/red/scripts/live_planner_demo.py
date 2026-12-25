"""One real planner step against local Ollama, printed for a person to read.

The LLM call is real (LLMClient.from_env(), no FakeLLM). The attacks are NOT run: the two assets are
made-up hosts, and each action is replaced by a stub that sends no traffic. What this shows is the
model's choice and reason, checked by the same Planner code that guards a real run.

Run from the repo root:  python services/red/scripts/live_planner_demo.py
LLM_* values come from the environment, or from .env when they are not set there.
"""

import dataclasses
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "libs"), str(ROOT / "services" / "red")]

from red.planner.actions import default_actions  # noqa: E402
from red.planner.budget import StepBudget  # noqa: E402
from red.planner.planner import Planner  # noqa: E402

from triad_common.llm import LLMClient, LLMError  # noqa: E402

# Only these are read from .env: the rest of the file (secrets, container paths) is not needed here.
ENV_KEYS = ("LLM_PROVIDER", "LLM_BASE_URL", "LLM_MODEL_PLANNER", "LLM_REASONING_EFFORT", "LLM_TIMEOUT_S",
            "LLM_MAX_ATTEMPTS", "LLM_MAX_TOKENS")

PROFILES = [
    {"asset_id": "AST-LOW", "hostname": "low", "ip_or_url": "http://low", "criticality_tier": 3},
    {"asset_id": "AST-HIGH", "hostname": "high", "ip_or_url": "http://high", "criticality_tier": 1},
]


def load_env_file(path: Path) -> None:
    """Fill the LLM settings from .env. A value already set in the environment wins."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() in ENV_KEYS and value.strip():
            os.environ.setdefault(key.strip(), value.strip())


class Recorder:
    """Passes the call to the real client and keeps the answer, so it can be printed."""

    def __init__(self, client: LLMClient) -> None:
        self.client = client
        self.result = None
        self.wall_s = 0.0

    def complete_json(self, **kwargs):
        start = time.perf_counter()
        self.result = self.client.complete_json(**kwargs)
        self.wall_s = time.perf_counter() - start
        return self.result


class NoHttp:
    """Stands in for HttpTool: the stub actions never send anything."""

    def close(self) -> None:
        pass


def main() -> int:
    load_env_file(ROOT / ".env")
    client = LLMClient.from_env()
    recorder = Recorder(client)
    # Real action names and descriptions (what the model sees), stub run functions.
    actions = {name: dataclasses.replace(spec, run=lambda http, base_url: None)
               for name, spec in default_actions().items()}
    planner = Planner("EXR-20261225-001", recorder, PROFILES, actions=actions,
                      step_budget=StepBudget(1), http_factory=lambda run_id: NoHttp())

    print(f"Real Ollama call: model={client.settings.models['planner']} url={client.settings.base_url}")
    print(f"Targets given: {', '.join(p['asset_id'] + ' (tier ' + str(p['criticality_tier']) + ')' for p in PROFILES)}")
    print(f"Allowed actions: {', '.join(sorted(actions))}")
    try:
        step = planner.step()
    except (LLMError, OSError) as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}")
        return 1

    result = recorder.result
    print(f"\nAnswered by {result.model} in {recorder.wall_s:.2f} s (attempts: {result.attempts})")
    print("Model's raw JSON:")
    print(result.raw.strip())
    print("\nDecision after the code checks:")
    print(json.dumps({"accepted": step.executed, "action": step.action, "target_id": step.target_id,
                      "reasoning": step.reasoning, "refused_because": step.reason}, indent=2))
    print("\nNo attack was run and no traffic was sent to any target (the actions are stubs).")
    return 0 if step.executed else 1


if __name__ == "__main__":
    sys.exit(main())
