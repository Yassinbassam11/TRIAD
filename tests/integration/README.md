# tests/integration
- `test_purple_run.py` (G-12) — the Purple runner `scripts/purple_run.py` in standalone mode.
- `test_skeleton.py` (INT-05) — stub flow GRC → Red → Blue → GRC under one run ID.
- `test_gate2_smoke.py` (G-13) — Gate 2 smoke test: API-01 → API-03 → API-04 on GRC plus two 422 cases; in-process by default, or a live service via `TRIAD_SMOKE_GRC_URL`.
- `test_faults.py` (G-09) — duplicate, malformed and late events inside a Purple run; the other rows of the fault matrix (`docs/TESTING.md` §5) are not written yet.
- `test_faults_grc_down.py` (G-09) — GRC stopped, then back, seen from Red's sender.
