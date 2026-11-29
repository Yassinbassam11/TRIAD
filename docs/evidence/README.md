# docs/evidence — Curated Evidence for Reports

Naming: `<YYYY-MM-DD>_<scenario>_<run_id>.<ext>`. Every metrics table starts with: script, git commit, dataset/run IDs, date.

```
runs/       Purple traces (trace.json, trace.md, decision logs, screenshots)
detection/  confusion matrices, threshold sweeps, drift.md
grc/        mapping_eval.md, conflict screenshots, BIA tables, optimizer sweeps
red/        eval.md, sample SARIF, chain evidence, allowlist tests
faults/     fault matrix results
llm_benchmark.md
```
Raw artifacts stay in the git-ignored `evidence/` folder; copy only what reports need.
