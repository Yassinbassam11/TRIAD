# Lab acceptance run, 2026-12-24 21:48 UTC: lab run

- Script: `scripts/lab/acceptance.py`, commit `40f84ab`.
- Host: services host (Windows). Result: 14 PASS, 1 FAIL, 0 DRY, 1 SKIP.
- PASS from a y/n question means a person saw it; the detail column says so.
- DRY = the SOAR command only planned the action (rehearsal). It proves the CLI and settings, not the device.

| Step | Test | Expected | Result | Detail |
|---|---|---|---|---|
| L1 | ping OPNsense lab-mgmt | reply | PASS | ping 10.10.99.1: reply |
| L2 | OPNsense pings the services host | reply | PASS | Omar answered yes (seen by a person, not measured) |
| L3 | preflight --exercise | 0 failed, P7 offset < 2 s | PASS | preflight --exercise: 26 passed, 0 failed, 1 skipped |
| L4 | OPNsense syslog reaches Postgres | opnsense count grows | PASS | opnsense rows 5790 -> 5818 in 0.6 s |
| L5 | LNX-APP01 agent line end to end | raw and normalized, host_id LNX-APP01 | PASS | triad-link-test-09ac815ce616: raw after 3.4 s, normalized after 0.8 more s, host_id LNX-APP01 |
| L6 | SOAR paths open | 443, 5985, 22 open | PASS | 10.10.99.1:443 open, 10.10.20.10:5985 open, 10.10.20.30:22 open |
| L7 | cable out 4 min, line sent meanwhile | line arrives; one pipeline_silent, then resumed (#110) | PASS | line sent during the outage (triad-outage-118da753c84e) arrived 23.0 s after reconnect; silence events: pipeline_silent PIPELINE, pipeline_resumed PIPELINE (expected one pipeline_silent, then pipeline_resumed, no per-host silence) |
| L8 | EVE laptop has no IPv4 on Ethernet | no address | PASS | Omar answered yes (seen by a person, not measured) |
| L9 | Fluent Bit stopped on DC01 for 4 min | source_silent DC01 (T1562.006), then resumed (#110) | PASS | silence events: source_silent DC01, source_resumed DC01 (expected source_silent DC01 T1562.006, then source_resumed DC01, no pipeline event) |
| S1 | OPNsense block_ip 10.10.30.50 | ping stops; rollback brings it back | PASS | ACT-663b381276a3: contained in 2.8 s; effect seen: True; rollback: rolled_back; back to normal: True (yes/no from a person) |
| S2 | FortiGate block_ip 10.10.30.50 (quarantine, ttl 2 min) | attack-runner cut off; rollback restores | SKIP | adapter fortigate not configured in .env |
| S3 | AD disable_account helpdesk01 | logon fails; rollback, logon works | PASS | ACT-1a57cc8499f1: contained in 5.8 s; effect seen: True; rollback: rolled_back; back to normal: True (yes/no from a person) |
| S4 | Linux isolate_host 10.10.20.30 | only lab-mgmt reaches it; rollback | FAIL | ACT-b0ab392c8f29: contained in 4.4 s; effect seen: True; rollback: rollback_failed; back to normal: True (yes/no from a person); while isolated, lab-mgmt reaches 10.10.20.30:22: True |
| S5 | block_ip 10.10.20.10 (DC01) with --execute | denied by the guard, nothing sent | PASS | denied: 10.10.20.10 is on the never-block list |
| P1 | Fluent Bit CPU and RAM on DC01 | measured | PASS | DC01 Fluent Bit: 0.1% CPU, 12MB RAM (typed by the operator from DC01) |
| R1 | lines from every device this run parse | 0 dead letters | PASS | auditd: raw 6271, normalized 6271, dead letters 0; linux_auth: raw 156, normalized 156, dead letters 0; linux_syslog: raw 3247, normalized 3247, dead letters 0; opnsense: raw 460, normalized 460, dead letters 0; other: raw 59, normalized 4, dead letters 0; sysmon: raw 43, normalized 43, dead letters |

## Measured numbers

- Clock offset DC01 vs services host (P7): 0.120 s
- LNX-APP01 log line to blue.raw_events: 3.4 s
- blue.raw_events to normalized blue.events: 0.8 s
- Outage line delivered after reconnect: 23.0 s
- opnsense block_ip: command to verified on the device: 2.8 s (includes docker exec)
- ad disable_account: command to verified on the device: 5.8 s (includes docker exec)
- linux isolate_host: command to verified on the device: 4.4 s (includes docker exec)
- Fluent Bit on DC01 during an attack run: 0.1% CPU, 12MB RAM
