# Live planner run with a real Ollama call (2026-12-25, Y-09)

**This is a real LLM call, not FakeLLM.** Model `qwen3.5:4b` on the native Ollama of Yassin's Windows
laptop (`http://localhost:11434/v1`, 100% GPU), `LLM_REASONING_EFFORT=none`, temperature 0.

**The attacks were not run.** The two assets (`AST-LOW`, `AST-HIGH`) are made-up hosts, and each action
was replaced by a stub that sends no traffic. The action names and descriptions the model saw are the
real ones from `red.planner.actions`. This run shows the planner's model call and the code checks on
its answer, not an attack result.

## Reachability

| From the Windows host | Result |
|---|---|
| `http://localhost:11434` (native Ollama, listens on 127.0.0.1 only) | answers, has `qwen3.5:4b` |
| `http://host.docker.internal:11434` | does not resolve |
| container `triad-ollama-1` | port not published; it is the chatbot target's model server |

No model was pulled: `qwen3.5:4b` was already there.

## Integration test

`pytest -m integration tests/integration/test_llm_roles.py::test_red_planner_gets_validated_action -v -rs`

```
tests/integration/test_llm_roles.py::test_red_planner_gets_validated_action PASSED [100%]
1 passed in 8.07s
```

## Planner step

`python services/red/scripts/live_planner_demo.py`, first run after `ollama stop qwen3.5:4b`:

```
Real Ollama call: model=qwen3.5:4b url=http://localhost:11434/v1
Targets given: AST-LOW (tier 3), AST-HIGH (tier 1)
Allowed actions: check_clickjacking, check_cors, run_leaked_token_bola_admin_chain

Answered by qwen3.5:4b in 13.68 s (attempts: 1)
Model's raw JSON:
{"action": "check_clickjacking", "target_id": "AST-HIGH", "reasoning": "The target AST-HIGH is the most critical (tier 1) and has no failed attempts. The action check_clickjacking targets front-page vulnerabilities which are foundational security checks suitable for a high-criticality asset with an empty session state."}

Decision after the code checks:
{
  "accepted": true,
  "action": "check_clickjacking",
  "target_id": "AST-HIGH",
  "reasoning": "The target AST-HIGH is the most critical (tier 1) and has no failed attempts. The action check_clickjacking targets front-page vulnerabilities which are foundational security checks suitable for a high-criticality asset with an empty session state.",
  "refused_because": null
}

No attack was run and no traffic was sent to any target (the actions are stubs).
```

| Run | Latency |
|---|---|
| first, model not loaded | 13.68 s |
| second, model loaded | 5.45 s (same JSON answer) |

## Limits

- One step, two runs. This does not measure how good the model is at planning.
- On the AI-01 benchmark `qwen3.5:4b` scored lower on Red tasks than `gemma4:e4b-it-qat` (6/20 against
  10/20, [llm_benchmark.md](../llm_benchmark.md)). It is used here because it is installed and proven for
  triage and GRC; `gemma4:e4b-it-qat` was never pulled on this laptop.
