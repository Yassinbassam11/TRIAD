"""Real planner run for AI FinOps measurement (2026-12-24, CNC 418 report prep).

See docs/evidence/red/2026-12-24_finops.md for the full write-up. This script makes the
planner's real LLM calls happen -- against the lab's own local Ollama (`llm` service), never a
hosted API (D-005) -- and prints the resulting per-run usage numbers read back from the exact
same `LLM_USAGE_LOG` file/format `libs/triad_common/llm_usage.py` (G-14) already uses for
Blue and GRC (no new log format). It also prints a clearly labelled *paid-API cost estimate*
-- this lab never calls a hosted API, so that number is never a real measurement.

Usage (lab already up; the `llm` service and a model are extra, since Red/Blue/GRC's own
reasoning LLM is a separate service from the chatbot's own `ollama`, see docker-compose.yml):

    docker compose --profile llm up -d llm
    docker exec triad-llm-1 ollama pull qwen2.5:1.5b   # whatever LLM_MODEL_PLANNER names
    docker compose run --rm -e LLM_MODEL_PLANNER=qwen2.5:1.5b red-api \
        python scripts/finops_planner_run.py EXR-20261224-FINOPS1
"""

import json
import sys
from pathlib import Path

if "/app" not in sys.path and Path("/app").is_dir():
    sys.path.insert(0, "/app")

from red.lab import JUICE_SHOP  # noqa: E402
from red.planner.actions import default_actions  # noqa: E402
from red.planner.budget import PayloadDedup, RateLimiter, StepBudget  # noqa: E402
from red.planner.planner import Planner  # noqa: E402
from red.planner.session import SessionStore  # noqa: E402

from triad_common.llm import LLMClient  # noqa: E402
from triad_common.llm_usage import reset_run_tokens  # noqa: E402

# Labelled ESTIMATE only -- this lab's own calls above cost 0 USD (local Ollama, D-005). These
# are a small, cheap hosted model's published per-1M-token list price at the time of writing,
# just to give the report a "what would this have cost on a paid API" comparison point.
ESTIMATED_PAID_USD_PER_1K_INPUT_TOKENS = 0.00015
ESTIMATED_PAID_USD_PER_1K_OUTPUT_TOKENS = 0.0006


def _read_usage_records(path: str, run_id: str) -> list[dict]:
    records = []
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                if record.get("run_id") == run_id:
                    records.append(record)
    except FileNotFoundError:
        pass
    return records


def main() -> None:
    run_id = sys.argv[1] if len(sys.argv) > 1 else "EXR-20261224-FINOPS1"
    # JUICE_SHOP (red.lab) is the host-published address (127.0.0.1:8080), reachable from the
    # host a lab test normally runs from. This script instead runs inside the lab's own
    # Docker network (same as the real red-api service), so it needs Juice Shop's own
    # lab_targets address unless a different one is given.
    target_url = sys.argv[2] if len(sys.argv) > 2 else JUICE_SHOP
    reset_run_tokens()

    profiles = [{"asset_id": "AST-JUICE", "hostname": "juice-shop", "ip_or_url": target_url, "criticality_tier": 1}]
    llm = LLMClient.from_env()
    planner = Planner(
        run_id, llm, profiles, actions=default_actions(),
        session_store=SessionStore(), step_budget=StepBudget(3),
        rate_limiter=RateLimiter(max_per_second=0), dedup=PayloadDedup(),
    )

    print(f"Running planner.run() for real, run_id={run_id}, model={llm.settings.models.get('planner')!r}")
    # max_steps is a hard cap on LLM calls for THIS measurement script, on top of step_budget:
    # StepBudget only advances on an EXECUTED decision (planner.py's own step()), so a small
    # model whose proposals keep getting rejected or deduped can call the LLM far more than
    # 3 times before the budget itself would ever stop it -- observed live while writing this
    # script (qwen2.5:1.5b produced dozens of calls in under a minute). Noted as a finding in
    # docs/evidence/red/2026-12-24_finops.md; not changed here, out of this task's scope.
    results = planner.run(max_steps=3)
    for i, result in enumerate(results, 1):
        print(f"  step {i}: executed={result.executed} action={result.action} target={result.target_id} "
              f"reason={result.reason} finding={'yes' if result.finding else 'no'}")

    usage_path = llm.settings.usage_log
    print(f"\nReading usage records back from LLM_USAGE_LOG={usage_path!r} for run_id={run_id}")
    records = _read_usage_records(usage_path, run_id)
    if not records:
        print("  no records found -- either LLM_USAGE_LOG is unset, or no call completed. See script output above.")
        return

    calls = [r for r in records if r.get("outcome") == "ok"]
    total_prompt = sum(r.get("prompt_tokens") or 0 for r in calls)
    total_output = sum(r.get("output_tokens") or 0 for r in calls)
    total_tokens = total_prompt + total_output
    total_latency = sum(r["latency_s"] for r in calls)
    n = len(calls)

    print(f"\n{len(records)} total attempt(s) logged for this run; {n} succeeded (outcome=ok):")
    for r in records:
        print(f"  {r['time']} attempt={r['attempt']} outcome={r['outcome']} model={r['model']} "
              f"latency_s={r['latency_s']} prompt_tokens={r['prompt_tokens']} output_tokens={r['output_tokens']} "
              f"estimated={r['estimated']}")

    if n == 0:
        print("\nNo successful call to average over.")
        return

    avg_tokens = total_tokens / n
    avg_latency = total_latency / n
    estimated_paid_usd = (
        (total_prompt / 1000) * ESTIMATED_PAID_USD_PER_1K_INPUT_TOKENS
        + (total_output / 1000) * ESTIMATED_PAID_USD_PER_1K_OUTPUT_TOKENS
    )

    print(f"\nAverage tokens per successful call: {avg_tokens:.1f} (prompt {total_prompt / n:.1f} + "
          f"output {total_output / n:.1f})")
    print(f"Average latency per successful call: {avg_latency:.3f} s")
    print("Cost on local Ollama (this lab, D-005): $0.00 (no metering, no API charge)")
    print(f"ESTIMATE ONLY (not a real charge, this lab never calls a hosted API): "
          f"${estimated_paid_usd:.6f} total for {n} call(s), at a small/cheap hosted model's "
          f"published list price (${ESTIMATED_PAID_USD_PER_1K_INPUT_TOKENS}/1K input, "
          f"${ESTIMATED_PAID_USD_PER_1K_OUTPUT_TOKENS}/1K output tokens)")


if __name__ == "__main__":
    main()
