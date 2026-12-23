# O-03: detection rules on real Linux and network logs (23 December 2026)

**Real:** 122,606 events of LNX-APP01 (auth.log, syslog, audit.log) and 13,084 events of OPNsense, 14 to 23 December, copied
from the two hosts, and the run list of the O-02 attack runner. The rules are those of the branch `test/lab-session`
(`40f84ab`). The AD result is in the note of 22 December (#179).

## How

1. Copy the log files from the hosts and make events with Blue's parsers (`blue.normalize`). From OPNsense only the four
   programs it also sends to Blue: filterlog, suricata, unbound, kernel.
2. `python -m blue.detect.replay events.jsonl --runs runs.jsonl`

## Result

| Run | Kind | Detected | Missed | Alerts |
|---|---|---|---|---|
| EXR-20261218-LNX02 | attack | T1548.003, T1053.003 | - | 2 |
| EXR-20261218-NET02 | attack | T1557.002, T1071.004 | - | 3, with NET-CHAIN-001 |
| EXR-20261220-NET01 | attack | T1557.002, T1071.004 | - | 3, with NET-CHAIN-001 |
| EXR-20261222-BLNX01, BLNX02, BLNX03 | benign, 69 min | - | - | 0 |
| EXR-20261219-BNET01, BNET02, BNET03 | benign, 64 min with logs | - | - | 0 |

- **ARP spoofing is seen for real:** OPNsense's kernel wrote `10.10.20.30 moved from ... to ...` 2 to 3 s after the start of both
  runs.
- **Alerts outside these runs**, all on LNX-APP01: the runner's own clean-up after a Linux run, which uses the same sudo
  command as the attack (fixed in the runner, #153); the same attack in EXR-20261220-LNX02 (next point); and one
  LNX-CRON-001 on 18 December 17:00 UTC, when the admin account set up the backup script. The last one is a real false alarm.
- **EXR-20261220-LNX02 is not counted.** Both stages raised alerts, but LNX-APP01's clock was about 16 minutes behind, so
  they do not match the run's time.

## Limits

- Three attack runs. This is not the precision or recall of the system (that is G-05).
- The rules were run on files, not through the live pipeline.
- BNET03 has logs for 18 of its 27 minutes, because the lab froze.
