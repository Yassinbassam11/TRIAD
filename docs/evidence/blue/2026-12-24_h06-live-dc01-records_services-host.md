# H-06: live DC01 records in the normalizer, lab session 24 Dec 2026 (services host)

**Build of the session:** `40f84ab` (`test/lab-session`) **plus this fix** in one service, `blue-normalizer`, from 19:36
local time (17:36 UTC), with one more parser file from 19:57 (17:57 UTC). Every other service runs `40f84ab` unchanged. Reports must name both.

## What was wrong

The Windows parser of `40f84ab` read only the JSON export of `lab/windows/07_export_events.ps1`. The Fluent Bit agent on
DC01 (`winevtlog` input) sends the same values without names (`StringInserts`), with other key names (`EventID`,
`Channel`, `TimeCreated`). So the first live lines were not read, and no rule could have seen DC01.

## The fix

| | |
|---|---|
| Changed files | `services/blue/blue/normalize/windows.py` (live format), `network.py` and `web.py` (H-06 fixes made before the session: BSD syslog, Suricata's own notices, WAF lines with binary bytes); from 19:57 also `linux.py` (program names in brackets, `(systemd):`) |
| Image 19:36 to 19:57 | `sha256:67c53d999bc7eb722a7a17b51b00049aecf5b43817ed989cca5d3989d2fe0dd0` |
| Image from 19:57 | `sha256:b1b2b945b398a316a8a27c1078a78becba4cdbaefc05a58699c261f9807113d9` |
| Image before the fix | `sha256:c74056833ee058b42054cfe0124379de0e5e67769d3522e566859fa14759ce92` (kept as `triad-blue-normalizer:session`) |
| Check | the four files in the running container are the same as on this branch (SHA-256, line endings ignored) |

The field order comes from the real DC01 export in `tests/fixtures/windows`; 4634 and 4776 from the live records. The
order of 4625 (failed logon) comes from Microsoft's description. Confirmed live: one wrong
password for `helpdesk01` from 10.10.30.50 at 17:52:04 UTC became `logon_failure` with that user and source address.

Limit: the agent's `TimeCreated` has whole seconds, so times of live Windows Security events are up to 1 s early.

## Tests

- All 353 records of the export, turned into the live format, give the same events as before.
- The 21 real records that had failed are read by the fixed parser (checked offline, they were not re-imported).
- Blue tests on `40f84ab` + this fix: 394 passed, 16 skipped. Ruff clean.
- All 4,100 real lines received from 17:36:30 to about 17:57 UTC (auditd, syslog, auth, OPNsense, Security, Sysmon) are
  read by the version of 19:57.

## Dead letters of the session, not deleted

| Source | Lines | Received (UTC) | Cause |
|---|---|---|---|
| `windows_security` | 18 | 17:32:07 to 17:32:12 | live format not known before the fix |
| `sysmon` | 3 | 17:32:07 | the same |
| `opnsense` | 331 | from 17:18:42 | JSON copy of Suricata alerts ("eve syslog output"); the plain line of the alert was read. Switched off in OPNsense at about 19:31 local time |
| `opnsense` | 17 | until 17:31:50 | Suricata's own messages at start and stop (13 notices, 4 warnings), read since the fix |

| `linux_auth` | 2 | 17:55 to 17:57 | `(systemd):` line of SOAR's own SSH login, read since 19:57 |

## The DC01 agent was silent from 17:32:12 to 17:49:54 UTC

- Signal: `R-SILENT-01` for DC01 at 17:35:31 UTC, from the silence monitor (H-08).
- Agent log (read by Omar on DC01): every send failed with "could not flush records (http_do=-1)", heartbeats included.
- Most likely cause: the collector (uvicorn) closes an idle connection after 5 s, and the agent on Windows kept using the
  closed one. `blue-api` did not restart and logged no error. The agent on LNX-APP01 did not have the problem.
- Fix: `net.keepalive off` in `lab/collectors/windows/fluent-bit.conf`; Omar set it on DC01 and restarted the agent.
- After it (17:49:54 to 17:56:15 UTC): 110 Security and 8 Sysmon lines and a heartbeat every 60 s; the Security record
  numbers 25451 to 25560 have no gap.
- Lost: Security records 25271 to 25450 (180 records), held in the agent's memory at the restart. No attack ran in that
  time and DC01's own event log still has them. A wrong-password test at 19:46:47 local time is among them.
- The WinRM logons from 10.10.30.50 between 19:17 and 19:55 local time were admin work (file copy, diagnosis), no attack.
