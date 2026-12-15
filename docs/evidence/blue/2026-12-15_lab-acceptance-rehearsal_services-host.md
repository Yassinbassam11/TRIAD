# Lab acceptance run, 2026-12-15 00:23 UTC: REHEARSAL on the local Docker stack (no lab, SOAR dry-run)

- Script: `scripts/lab/acceptance.py --rehearse`, commit `81bd1e1` plus the uncommitted script of this PR (branch feature/411-lab-acceptance-run).
- Host: services host (Windows). Result: 10 PASS, 0 FAIL, 5 SKIP.
- PASS from a y/n question means a person saw it; the detail column says so.

| Step | Test | Expected | Result | Detail |
|---|---|---|---|---|
| L1 | ping OPNsense lab-mgmt | reply | SKIP | no lab in a rehearsal |
| L2 | OPNsense pings the services host | reply | SKIP | no operator answer (rehearsal or skipped) |
| L3 | preflight --exercise | 0 failed, P7 offset < 2 s | PASS | preflight : 15 passed, 0 failed, 2 skipped |
| L4 | OPNsense syslog reaches Postgres | opnsense count grows | PASS | opnsense rows 10 -> 11 in 3.1 s |
| L5 | LNX-APP01 agent line end to end | raw and normalized, host_id LNX-APP01 | PASS | triad-link-test-a5b54864aefc: raw after 0.5 s, normalized after 0.6 more s, host_id LNX-APP01 |
| L6 | SOAR paths open | 443, 5985, 22 open | SKIP | no lab in a rehearsal |
| L7 | cable out 2 min, line sent meanwhile | line arrives after reconnect | PASS | line sent during the outage (triad-outage-667b7182b9b8) arrived 18.4 s after reconnect |
| L8 | EVE laptop has no IPv4 on Ethernet | no address | SKIP | no operator answer (rehearsal or skipped) |
| S1 | OPNsense block_ip 10.10.30.50 | ping stops; rollback brings it back | PASS | dry-run only: dry_run: would block_ip 10.10.30.50 with opnsense; nothing sent |
| S2 | FortiGate block_ip 10.10.30.50 (quarantine, ttl 2 min) | Kali cut off; rollback restores | PASS | dry-run only: dry_run: would block_ip 10.10.30.50 with fortigate; nothing sent |
| S3 | AD disable_account helpdesk01 | logon fails; rollback, logon works | PASS | dry-run only: dry_run: would disable_account helpdesk01 with ad; nothing sent |
| S4 | Linux isolate_host 10.10.20.30 | only lab-mgmt reaches it; rollback | PASS | dry-run only: dry_run: would isolate_host 10.10.20.30 with linux; nothing sent |
| S5 | block_ip 10.10.20.10 (DC01) with --execute | denied by the guard, nothing sent | PASS | denied: 10.10.20.10 is on the never-block list |
| P1 | Fluent Bit CPU and RAM on DC01 | measured | SKIP | needs DC01 |
| R1 | lines from every device this run parse | 0 dead letters | PASS | linux_syslog: raw 1, normalized 1, dead letters 0; opnsense: raw 2, normalized 2, dead letters 0 |

## Measured numbers

- LNX-APP01 log line to blue.raw_events: 0.5 s
- blue.raw_events to normalized blue.events: 0.6 s
- Outage line delivered after reconnect: 18.4 s

## What this rehearsal proves and what it does not

- Proven on the local stack: the script itself; the UDP syslog path (aggregator 5514 -> blue-api -> normalizer); the
  agent path (`/ingest/raw`) to a normalized event with host_id LNX-APP01; a line sent while blue-api was stopped for
  20 s was delivered after it came back (L7 stand-in for the cable); the SOAR CLI inside blue-api plans all four
  adapters; the guard denies DC01 before anything is sent.
- Not proven: anything on the lab devices. In the rehearsal the SOAR adapters get placeholder settings (never
  credentials) and only plan (`dry_run`); L1, L2, L6, L8, P1 need the lab. The real run is after the cable meeting.
- First rehearsal found one mistake in the script, fixed before this run: the FortiGate test target was the proxy
  10.10.10.20, which the guard correctly denies (never-block list). The FortiGate quarantines Kali (#94).
- The SOAR dry-run rows stay in `blue.soar_actions` with `requested_by = acceptance-run` (append-only log).
