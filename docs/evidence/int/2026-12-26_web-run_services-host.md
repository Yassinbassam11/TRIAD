# Web run with Red's finding in Blue and GRC (services host, 2026-12-26)

Repeat of [2026-12-22_web-run](../blue/2026-12-22_web-run_services-host.md) on `main` (`e7d0951`). New: Red's finding goes
to **both** `blue-incidents` and GRC (`POST /api/v1/findings`), one envelope, same run ID and same event ID.

**Real:** Juice Shop behind the lab proxy (nginx, ModSecurity, CRS in DetectionOnly), Red's blind SQL injection engine
and its sender, the log forwarder, normalizer, detection rules, incident manager, virtual patch tool, GRC and the console.
Run on Hamza's laptop in a separate Compose project with an empty database and new keys; the lab stack was not used.

**Not covered:**
- **The approval by a person.** The script gave the approver name (`s.analyst`) on the command line, as on 22 December.
  The trace shows it as "Human decision", because the tool takes the name as given.
- LLM triage (not started, to save memory), so the incidents have no AI text.
- The lab network. The source of the attack is the Docker gateway, 172.29.0.1.
- Red did not read the asset profile from GRC. Added later that evening:
  [full loop](2026-12-26_full-loop_services-host.md).

## Result

| Run | Finding to GRC / Blue | Alert after the attack (MTTD) | Contained after the alert (MTTC) | PoC before / after | Trace has finding, incident, containment |
|---|---|---|---|---|---|
| EXR-20261226-WEB03 | 202 / 202 | 27.0 s | 9.4 s | 200 / 403 | yes |
| EXR-20261226-WEB04 | 202 / 202 | 4.1 s | 9.8 s | 200 / 403 | yes |

- **Risk of the shop (RSK-SHOP-WEB-001):** in WEB03 the finding raised the inherent and residual likelihood from 4 to 5
  and the containment lowered the residual to 4. In WEB04 the trace shows only 5 to 4: removing the first patch had
  already put the residual back to 5, so the second finding changed nothing.
- **The live trace changes when a patch is removed.** The pictures and records were taken while the patch was in place.
  After the removal Blue reports `monitoring`, so the trace of both runs now has one more line: residual 4 to 5.
- **Why the first alert took 27 s:** the log forwarder sent its first lines 24 s after the attack. The targets had been
  started less than a minute before. The first run on 22 December showed the same (39.8 s). Before a live demo, start the
  targets early and send one harmless request.
- MTTC is a script's time, not a person's.
- 0 lines in Blue's dead letter in both runs.
- Two runs of one attack on one page are an end-to-end check, not a detection rate.

## Files

- `2026-12-26_web-run_output.txt`: the full output of both runs
- `2026-12-26_web-run_records.json`: finding, incident, patch evidence and trace of both runs
- `2026-12-26_web-run_trace-WEB03.png`, `2026-12-26_web-run_trace-WEB04.png`: the Trace tab of the console
