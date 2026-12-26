# Full loop Red, Blue and GRC with one command (services host, 2026-12-26)

`python scripts/full_loop.py`, live, on Hamza's laptop: a separate Compose project, an empty database, only the shop and
its proxy as targets. The lab stack was not used. This continues the
[web run](2026-12-26_web-run_services-host.md) of the same evening, where Red did not read the assets yet.

| Step | Who decides | Run EXR-20261226-AI204 |
|---|---|---|
| Red reads the assets from GRC (API-01) | code | 8 assets, profile version 1; protected, stopped and non-web assets dropped, the shop is left |
| Red's AI planner chooses the attack | AI, checked by code | first `run_sqli_generic_probe` (nothing proven), then `run_sqli_login_bypass` |
| The attack is proven | oracle `boolean_diff` | finding FND-EXR-20261226-AI204-001 |
| Finding to GRC and Blue | code | 202 / 202, same event ID; risk 4 to 5 |
| Alert and incident | Blue's rules | MTTD 5.0 s, linked to the finding |
| Brief for the analyst | AI (`qwen3.5:4b`, 7.2 s) | `ai_generated`, verdict `likely_attack` |
| Approval | **a person** | Hamza read the brief and typed `yes` (as `s.analyst`), 22 s after the question |
| Virtual patch | code | PoC 200 before, 403 after; normal requests unchanged |
| Containment in GRC | code | risk 5 to 4, MTTC 50.3 s, with the time the person took, trace complete, 0 dead letters |

## Limits

- `s.analyst` is a synthetic console user. The script does not check who sits at the keyboard; it only takes a typed `yes`.
- EXR-20261226-AI02, the second run in the files, used `--no-ask`: **no person approved it**, although its trace also says
  "Human decision". The tool takes the name as given. MTTD 3.9 s, MTTC 24.4 s.
- The AI chose between 5 attacks on one allowed target. This does not measure how good its choices are.
- Not run yet with all targets started (crAPI, DVWA, the chatbot). Then Red works on one target after the other.
- Only SQL injection proven by the boolean oracle can be blocked by a virtual patch (O-07). For another finding Red goes on.
- The lab network, OPNsense and DC01 are not part of this run. Their evidence is in `docs/evidence/blue/`.
- Two runs of the final file, both on an empty database. Two earlier runs with the same steps (EXR-20261226-AITEST01 and AI01) gave the same choices,
  before a small change for several targets.
- With the model stopped (EXR-20261226-AITEST02, earlier local version) code chose the attack, Blue used its rule-based
  brief, and the answer `no` left the incident open and the shop unpatched. In the repo the unit tests cover this.

## Files

- `2026-12-26_full-loop_output.txt`: the full output of both runs
- `2026-12-26_full-loop_records.json`: assets, finding, incident, patch evidence and trace of both runs
- `2026-12-26_full-loop_trace-AI204.png`, `2026-12-26_full-loop_trace-AI02.png`: the Trace tab of the console
