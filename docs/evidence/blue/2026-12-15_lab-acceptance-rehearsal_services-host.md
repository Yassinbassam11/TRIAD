# Lab acceptance run, 2026-12-15 12:33 UTC: REHEARSAL on the local Docker stack (no lab, SOAR dry-run)

- Script: `scripts/lab/acceptance.py --rehearse`, commit `232ed5e` plus the uncommitted review fixes on branch feature/411-lab-acceptance-run (Omar's review of #109).
- Host: services host (Windows). Result: 6 PASS, 0 FAIL, 4 DRY, 6 SKIP.
- PASS from a y/n question means a person saw it; the detail column says so.
- DRY = the SOAR command only planned the action (rehearsal). It proves the CLI and settings, not the device.

| Step | Test | Expected | Result | Detail |
|---|---|---|---|---|
| L1 | ping OPNsense lab-mgmt | reply | SKIP | no lab in a rehearsal |
| L2 | OPNsense pings the services host | reply | SKIP | no operator answer (rehearsal or skipped) |
| L3 | preflight --exercise | 0 failed, P7 offset < 2 s | PASS | preflight : 15 passed, 0 failed, 2 skipped |
| L4 | OPNsense syslog reaches Postgres | opnsense count grows | PASS | opnsense rows 13 -> 14 in 0.5 s |
| L5 | LNX-APP01 agent line end to end | raw and normalized, host_id LNX-APP01 | PASS | triad-link-test-a608517e2f93: raw after 0.5 s, normalized after 3.0 more s, host_id LNX-APP01 |
| L6 | SOAR paths open | 443, 5985, 22 open | SKIP | no lab in a rehearsal |
| L7 | cable out 4 min, line sent meanwhile | line arrives; one pipeline_silent, then resumed (#110) | PASS | line sent during the outage (triad-outage-dd5d50e2211c) arrived 5.7 s after reconnect; silence events not checked in a rehearsal (needs a 4 min outage) |
| L8 | EVE laptop has no IPv4 on Ethernet | no address | SKIP | no operator answer (rehearsal or skipped) |
| L9 | Fluent Bit stopped on DC01 for 4 min | source_silent DC01 (T1562.006), then resumed (#110) | SKIP | needs DC01 |
| S1 | OPNsense block_ip 10.10.30.50 | ping stops; rollback brings it back | DRY | dry-run only, nothing sent: dry_run: would block_ip 10.10.30.50 with opnsense; nothing sent |
| S2 | FortiGate block_ip 10.10.30.50 (quarantine, ttl 2 min) | Kali cut off; rollback restores | DRY | dry-run only, nothing sent: dry_run: would block_ip 10.10.30.50 with fortigate; nothing sent |
| S3 | AD disable_account helpdesk01 | logon fails; rollback, logon works | DRY | dry-run only, nothing sent: dry_run: would disable_account helpdesk01 with ad; nothing sent |
| S4 | Linux isolate_host 10.10.20.30 | only lab-mgmt reaches it; rollback | DRY | dry-run only, nothing sent: dry_run: would isolate_host 10.10.20.30 with linux; nothing sent |
| S5 | block_ip 10.10.20.10 (DC01) with --execute | denied by the guard, nothing sent | PASS | denied: 10.10.20.10 is on the never-block list |
| P1 | Fluent Bit CPU and RAM on DC01 | measured | SKIP | needs DC01 |
| R1 | lines from every device this run parse | 0 dead letters | PASS | linux_syslog: raw 1, normalized 1, dead letters 0; opnsense: raw 2, normalized 2, dead letters 0 |

## Measured numbers

- LNX-APP01 log line to blue.raw_events: 0.5 s
- blue.raw_events to normalized blue.events: 3.0 s
- Outage line delivered after reconnect: 5.7 s

## What this rehearsal proves and what it does not

- **Proven on the local stack:**
  - the script itself;
  - the UDP syslog path (aggregator on 5514, then blue-api, then the normalizer);
  - the agent path (`/ingest/raw`) to a normalized event with host_id LNX-APP01;
  - the SOAR CLI inside blue-api plans all four adapters;
  - the guard denies DC01 before anything is sent (S5).
- **DRY:** S1-S4 only planned the action, with placeholder settings (never credentials). They are counted as DRY,
  not PASS (Omar's review, point 5).
- **L7 here is a stand-in.** blue-api was stopped for 20 s and the aggregator resent the UDP line afterwards. That
  tests the aggregator's retry, not the agents' retry over a pulled cable. In the real cable outage, UDP syslog that
  OPNsense or FortiGate sends during the outage is lost (no buffering on UDP); only the agents resend. That lost
  window is what `pipeline_silent` (#110) reports.
- **Not proven:** anything on the lab devices. L1, L2, L6, L8, L9 and P1 need the lab.
- **Mistake found by the first rehearsal (fixed):** the FortiGate test target was the proxy 10.10.10.20, which the
  guard correctly denies (never-block list). The FortiGate quarantines Kali (#94).
- **Leftover rows:** the SOAR dry-run rows stay in `blue.soar_actions` with `requested_by = acceptance-run`
  (append-only log).
