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

## 12 new attack runs, the same evening

Four runs per scenario, 20:45 to 21:17 UTC, logs copied from all three hosts afterwards and replayed together (9,611 events).

| Runs | Detected in every run | Missed |
|---|---|---|
| EXR-20261223-AD01 to AD04 | T1110.003, T1558.003, and WIN-CHAIN-001 | - |
| EXR-20261223-LNX01 to LNX04 | T1548.003, T1053.003 | - |
| EXR-20261223-NET01 to NET04 | T1557.002, T1071.004, and NET-CHAIN-001 | - |

No alert outside a run. The clean-up of the Linux runs also raised LNX-SUDO-001, now inside the run.

**All runs with usable logs, 18 to 23 December (with the AD result of 22 December):**

| Technique | Attack runs detected |
|---|---|
| T1110.003 password spraying | 7 of 7 |
| T1558.003 Kerberoasting | 5 of 7 (the two misses had AES tickets) |
| T1548.003 sudo abuse | 5 of 5 |
| T1053.003 cron | 5 of 5 |
| T1557.002 ARP spoofing | 6 of 6 |
| T1071.004 DNS tunnelling | 6 of 6 |

Nine benign runs: 0 alerts.

## Limits

- The attacks are repeats of the same scripts, and the rules were written for these attacks. This is not the precision or
  recall of the system (that is G-05), and it says nothing about a changed attack.
- The laptop's clock was 6.5 s behind the lab hosts on 23 December, so no MTTD is taken from these runs.
- The rules were run on files, not through the live pipeline.
- BNET03 has logs for 18 of its 27 minutes, because the lab froze.
