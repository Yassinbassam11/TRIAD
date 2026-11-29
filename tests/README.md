# tests/

| Folder | Content | Task |
|---|---|---|
| `mocks/` | mock GRC server, mock Red/Blue emitters | INT-04 |
| `integration/` | walking skeleton, Purple run checks, fault injection | INT-05, INT-08, QA-05 |
| `llm_bench/` | LLM benchmark items and script | AI-01 |

Markers are defined in `pyproject.toml`. CI runs `pytest -m "unit or contract"`. See `docs/TESTING.md`.
