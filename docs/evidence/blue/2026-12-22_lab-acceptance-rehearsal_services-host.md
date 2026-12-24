# Lab acceptance run, 2026-12-22 15:32 UTC: REHEARSAL on the local Docker stack (no lab, SOAR dry-run)

- Script: `scripts/lab/acceptance.py --rehearse`, commit `968075c`.
- Host: services host (Windows). Result: 6 PASS, 0 FAIL, 4 DRY, 6 SKIP.
- PASS from a y/n question means a person saw it; the detail column says so.
- DRY = the SOAR command only planned the action (rehearsal). It proves the CLI and settings, not the device.

| Step | Test | Expected | Result | Detail |
|---|---|---|---|---|
| L1 | ping OPNsense lab-mgmt | reply | SKIP | no lab in a rehearsal |
| L2 | OPNsense pings the services host | reply | SKIP | no operator answer (rehearsal or skipped) |
| L3 | preflight --exercise | 0 failed, P7 offset < 2 s | PASS | preflight : 17 passed, 0 failed, 3 skipped |
| L4 | OPNsense syslog reaches Postgres | opnsense count grows | PASS | opnsense rows 2 -> 3 in 0.6 s |
| L5 | LNX-APP01 agent line end to end | raw and normalized, host_id LNX-APP01 | PASS | triad-link-test-d223d35ff5c6: raw after 0.6 s, normalized after 0.5 more s, host_id LNX-APP01 |
| L6 | SOAR paths open | 443, 5985, 22 open | SKIP | no lab in a rehearsal |
| L7 | cable out 4 min, line sent meanwhile | line arrives; one pipeline_silent, then resumed (#110) | PASS | line sent during the outage (triad-outage-681998d3fa16) arrived 15.9 s after reconnect; silence events not checked in a rehearsal (needs a 4 min outage) |
| L8 | EVE laptop has no IPv4 on Ethernet | no address | SKIP | no operator answer (rehearsal or skipped) |
| L9 | Fluent Bit stopped on DC01 for 4 min | source_silent DC01 (T1562.006), then resumed (#110) | SKIP | needs DC01 |
| S1 | OPNsense block_ip 10.10.30.50 | ping stops; rollback brings it back | DRY | dry-run only, nothing sent: dry_run: would block_ip 10.10.30.50 with opnsense; nothing sent |
| S2 | FortiGate block_ip 10.10.30.50 (quarantine, ttl 2 min) | attack-runner cut off; rollback restores | DRY | dry-run only, nothing sent: dry_run: would block_ip 10.10.30.50 with fortigate; nothing sent |
| S3 | AD disable_account helpdesk01 | logon fails; rollback, logon works | DRY | dry-run only, nothing sent: dry_run: would disable_account helpdesk01 with ad; nothing sent |
| S4 | Linux isolate_host 10.10.20.30 | only lab-mgmt reaches it; rollback | DRY | dry-run only, nothing sent: dry_run: would isolate_host 10.10.20.30 with linux; nothing sent |
| S5 | block_ip 10.10.20.10 (DC01) with --execute | denied by the guard, nothing sent | PASS | denied: 10.10.20.10 is on the never-block list |
| P1 | Fluent Bit CPU and RAM on DC01 | measured | SKIP | needs DC01 |
| R1 | lines from every device this run parse | 0 dead letters | PASS | linux_syslog: raw 1, normalized 1, dead letters 0; opnsense: raw 2, normalized 2, dead letters 0 |

## Measured numbers

- LNX-APP01 log line to blue.raw_events: 0.6 s
- blue.raw_events to normalized blue.events: 0.5 s
- Outage line delivered after reconnect: 15.9 s

## Extra check: the silence alarms of L7 and L9

The rehearsal skips them, so the real monitor ran with short limits (12 s instead of 3 min, check every 2 s) against
posted heartbeats for DC01 and LNX-APP01. The results were judged by `judge_outage` and `judge_agent_stop` of the script.

| Case | Events | Result |
|---|---|---|
| Both hosts quiet for 24 s (cable out) | pipeline_silent, pipeline_resumed | PASS |
| DC01 quiet for 24 s (agent stopped) | source_silent DC01 (T1562.006), source_resumed DC01 | PASS |

**Bug found here and fixed:** the first try crashed with "not enough values to unpack". Pipeline and resumed events have
no `mitre_hint`, and the script lost that empty last column. In the lab, L7 and L9 would have been reported as FAIL.

## What this rehearsal does not prove

- Anything on the lab devices: L1, L2, L6, L8, L9 and P1 need the lab, and S1-S4 were only planned (DRY).
- The monitor with its real limits, 3 min and 30 s.
- That Docker's ports on 10.10.99.10 answer again after the cable was out. L7 in the lab is the first test of that.

The stack was a separate Compose project with its own database and generated passwords, bound to 127.0.0.2.
