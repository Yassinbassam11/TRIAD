# Full loop Red, Blue and GRC with one command (G-12, services host, 2026-12-26)

Live, on Hamza's laptop: a separate Compose project, an empty database, only the shop and its proxy as targets. The lab
stack was not used. This continues the [web run](2026-12-26_web-run_services-host.md) of the same evening.

## 1. The command

```powershell
python scripts/full_loop.py
```

It needs the running stack (README, "Run the whole platform from a clean clone"). It makes a new run ID, stops once to
ask a person for `yes`, and ends with PASS or with the first step that failed.

## 2. One run ID on all five records

EXR-20261226-AI204, approved by a person:

| Record | ID | How it belongs to the run |
|---|---|---|
| Finding (Red) | FND-EXR-20261226-AI204-001 | `exercise_run_id` |
| Alert (Blue) | DET-74d9e4934eb5 | `exercise_run_id` in `blue.detections` |
| Incident (Blue) | INC-EXR-20261226-AI204-01 | `exercise_run_id`, and linked to the finding |
| Containment (Blue) | CON-INC-EXR-20261226-AI204-01, `virtual_patch` | part of this incident |
| Risk update (GRC) | RU-1 and RU-2: 4 to 5, RU-3: 5 to 4 | caused by this finding (RU-1, RU-2) and this incident (RU-3) |

A risk update has no run ID field of its own. GRC's trace of the run links it to the finding or the incident that caused it.
The script checks all five before it says PASS. That check was added after this run and applied to its saved records;
EXR-20261226-AI03 ran with the check built in.

| | EXR-20261226-AI204 | EXR-20261226-AI03 |
|---|---|---|
| Approval | **a person**: Hamza typed `yes`, 22 s after the question | **no person** (`--no-ask`) |
| Red's AI chose | `run_sqli_generic_probe` (nothing proven), then `run_sqli_login_bypass` | the same |
| Finding to GRC / Blue | 202 / 202 | 202 / 202 |
| MTTD / MTTC | 5.0 s / 50.3 s, with the time the person took | 2.0 s / 24.3 s |
| PoC before / after | 200 / 403, normal requests unchanged | 200 / 403, normal requests unchanged |
| Dead letters | 0 | 0 |

## 3. Stand-ins, manual steps and limits

**Stand-ins:** none for Red, Blue or GRC. The shop is Juice Shop, a practice target, with synthetic data.
(`scripts/purple_run.py` is a different script: there Red and Blue are stand-ins.)

**Manual:**
- Starting the stack.
- The approval: a person types `yes` in the terminal. It does not go through the approval queue of the console (O-05).
  `s.analyst` is a synthetic user; the script does not check who sits at the keyboard.
- Removing the patch before the next run: `python scripts/full_loop.py --undo RUN-ID`.

**Limits:**
- With `--no-ask` the trace also says "Human decision", because the patch tool takes the name as given.
- One allowed target, and the AI chose between 5 attacks. This does not measure how good its choices are.
- Not run yet with all targets started (crAPI, DVWA, the chatbot). Then Red works on one target after the other.
- Only SQL injection proven by the boolean oracle can be blocked by a virtual patch (O-07). For another finding Red goes on.
- The lab network, OPNsense and DC01 are not part of this run. Their evidence is in `docs/evidence/blue/`.
- With the model stopped (an earlier local version, EXR-20261226-AITEST02) code chose the attack, Blue used its rule-based
  brief, and the answer `no` left the incident open and the shop unpatched. In the repo the unit tests cover this.

## 4. Live twists tried on the same stack

| Twist | Answer |
|---|---|
| The same event sent again | 202 `duplicate`, nothing changes |
| Broken JSON; finding without proof; unverified finding | 422 with the reason |
| No key; Red's key on Blue's endpoint | 401; 403 |
| GRC's asset list is stale, breaks the contract or is not JSON (sent by a small fake GRC on 127.0.0.1) | refused with the reason, nothing attacked. A normal run after this change: EXR-20261226-TW02, PASS |
| Red pointed at `8.8.8.8`, `example.com`, `2130706433`, `a@127.0.0.1`, `10.10.99.10`, `[::1]` | blocked before anything is sent |
| 7 SQL injection variants on the patched login (`OR 2=2`, `/**/`, `LIKE`, `UNION`, ...) | all 403 |
| Normal login while patched | 401 as before |
| Another page (`/rest/products/search`) | not covered by this patch |
| Two attacks within 60 s | Blue's rule stays quiet after an alert, so the second gave none and the run stopped (EXR-20261226-COST1). The script now waits for the rule; checked in EXR-20261226-COST2: PASS |

**AI use of one run** (EXR-20261226-COST2, `qwen3.5:4b`, local): 2 planner calls and 1 triage call, 1,597 prompt and 444 output
tokens, 11.4 s of model time, no API fee.

## Files

- `2026-12-26_full-loop_output.txt`: the full output of both runs
- `2026-12-26_full-loop_records.json`: assets, finding, alert, incident, patch evidence and trace of both runs
- `2026-12-26_full-loop_trace-AI204.png`, `2026-12-26_full-loop_trace-AI03.png`: the Trace tab of the console
