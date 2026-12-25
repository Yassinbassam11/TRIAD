# O-03: detection rules on real DC01 logs (22 December 2026)

**Real:** 11,632 Windows events from DC01 (10,013 Security, 1,619 Sysmon), 18 to 22 December, and the run list of the
O-02 attack runner. **Not covered:** the Linux, network and web rules. Their logs are not on DC01.

## How

1. Export from DC01, all runs in one file: `lab/windows/07_export_events.ps1 -Label runs-dec18-22 -LastMinutes 7200`
2. `python -m blue.detect.replay DC01_..._security.jsonl DC01_..._sysmon.jsonl --runs runs.jsonl`

## Result

| Run | Kind | T1110.003 spraying | T1558.003 Kerberoasting | Alerts |
|---|---|---|---|---|
| EXR-20261218-AD03 | attack | detected | missed | 1 |
| EXR-20261218-AD04 | attack | detected | missed | 1 |
| EXR-20261218-AD05 | attack | detected | detected | 3, with WIN-CHAIN-001 |
| EXR-20261222-BAD02 | benign, 30 min | - | - | 0 |
| EXR-20261222-BAD03 | benign, 20 min | - | - | 0 |
| EXR-20261222-BAD04 | benign, 25 min | - | - | 0 |

- **The two misses are expected.** AD03 and AD04 ran before `svc_sql` was set to RC4 only, so DC01 gave AES tickets.
  WIN-KERB-001 looks for RC4. An attacker who gets AES tickets is not seen by this rule.
- The whole export has 7 alerts. The other two are spraying in AD01 and AD02, attack runs that failed later on.
- No alert outside an attack run. The benign runs have 14 failed logons.

## Limits

- One domain controller, one attack computer, and only one attack run with an RC4 ticket. This is not the precision or
  recall of the system (that is G-05).
- The spraying starts about 0.6 s before the run's start time, because the clocks of the laptop and DC01 differ. The
  replay allows 5 s.
