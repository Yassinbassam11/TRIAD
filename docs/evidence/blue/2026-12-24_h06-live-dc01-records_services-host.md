# H-06: live DC01 records in the normalizer, lab session 24 Dec 2026 (services host)

**Build of the session:** `40f84ab` (`test/lab-session`) **plus this fix** in one service, `blue-normalizer`, from 19:36
local time (17:36 UTC). Every other service runs `40f84ab` unchanged. Reports must name both.

## What was wrong

The Windows parser of `40f84ab` read only the JSON export of `lab/windows/07_export_events.ps1`. The Fluent Bit agent on
DC01 (`winevtlog` input) sends the same values without names (`StringInserts`), with other key names (`EventID`,
`Channel`, `TimeCreated`). So the first live lines were not read, and no rule could have seen DC01.

## The fix

| | |
|---|---|
| Changed files | `services/blue/blue/normalize/windows.py` (live format), `network.py` and `web.py` (H-06 fixes made before the session: BSD syslog, Suricata's own notices, WAF lines with binary bytes) |
| Running image | `sha256:67c53d999bc7eb722a7a17b51b00049aecf5b43817ed989cca5d3989d2fe0dd0` |
| Image before the fix | `sha256:c74056833ee058b42054cfe0124379de0e5e67769d3522e566859fa14759ce92` (kept as `triad-blue-normalizer:session`) |
| Check | the three files in the running container are the same as on this branch (SHA-256, line endings ignored) |

The field order comes from the real DC01 export in `tests/fixtures/windows`; 4634 and 4776 from the live records. The
order of 4625 (failed logon) comes from Microsoft's description. TODO(result): confirm 4625 with one live wrong logon.

Limit: the agent's `TimeCreated` has whole seconds, so times of live Windows Security events are up to 1 s early.

## Tests

- All 353 records of the export, turned into the live format, give the same events as before.
- The 21 real records that had failed are read by the fixed parser (checked offline, they were not re-imported).
- Blue tests on `40f84ab` + this fix: 393 passed, 16 skipped. Ruff clean.

## Dead letters of the session, not deleted

| Source | Lines | Received (UTC) | Cause |
|---|---|---|---|
| `windows_security` | 18 | 17:32:07 to 17:32:12 | live format not known before the fix |
| `sysmon` | 3 | 17:32:07 | the same |
| `opnsense` | 331 | from 17:18:42 | JSON copy of Suricata alerts ("eve syslog output"); the plain line of the alert was read. Switched off in OPNsense at about 19:31 local time |
| `opnsense` | 17 | until 17:31:50 | Suricata's own messages at start and stop (13 notices, 4 warnings), read since the fix |

After these 21 lines the DC01 agent sent nothing more. TODO(result): cause and time it came back.
