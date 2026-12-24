# Lab session 24 Dec 2026: official attack runs and live log collection (H-03, H-05, H-06, H-07)

Both laptops, cable link. Attacks by Omar (O-02 attack-runner, 10.10.30.50), services on Hamza's laptop. Times are UTC.

**Build:** `40f84ab` (`test/lab-session`, with Omar's open PRs #179, #180 and #181) plus the fixes in
[h06-live-dc01-records](2026-12-24_h06-live-dc01-records_services-host.md). Detection rules, triage and incidents are Omar's
(O-03, O-04, O-06) and were not on `main` that day.

## Attack runs

| Run | Start, end | Detected (seconds after the rule's first event) | Gate and SOAR |
|---|---|---|---|
| `EXR-20261224-NET02` network | 18:11:09, 18:13:53 | NET-ARP-001 1.8 s, NET-DNS-001 7.5 s, NET-CHAIN-001 (ARP + DNS) | block 10.10.20.50: waits for approval (tier 1) |
| `EXR-20261224-AD01` AD | 18:35:16, 18:37:09 | WIN-SPRAY-001 9.3 s, WIN-KERB-001 2.8 s (RC4 ticket 0x17), WIN-CHAIN-001 | block 10.10.30.50 and disable helpdesk01: both wait for approval |
| `EXR-20261224-LNX01` Linux, dry run | 18:59:49, 19:01:09 | LNX-SUDO-001 7.5 s, LNX-CRON-001 7.4 s | automatic block (tier 3, 0.90), `dry_run` |
| `EXR-20261224-LNX02` Linux, real block | 20:27:16, no end marker | LNX-SUDO-001 4.4 s, LNX-CRON-001 4.6 s | automatic block of 10.10.30.50, `contained` |

`EXR-20261224-NET01` (18:03) was a test run with Wi-Fi on. It is not an official run.

**Real automatic block (LNX02).** Sudo abuse 20:27:18.900, detected 20:27:23.279, gate decision 20:27:25.147, block verified
on OPNsense 20:27:25.829. That is 6.9 s from the attack line to the block, 0.7 s from the decision to the block. The run
has no end marker because the attack-runner could no longer reach the collector.

**Limit found:** the block stops new connections only. The SSH session opened at 20:27:16 lasted until 20:29:04, so the cron
change of 20:28:23 still happened after the block.

## Live log collection

Events between 18:10 and 22:21 (lab hosts only):

| Source | Events | With asset_id |
|---|---|---|
| auditd (LNX-APP01) | 31,323 | 31,323 |
| linux_syslog (LNX-APP01) | 17,644 | 17,644 |
| linux_auth (LNX-APP01) | 794 | 794 |
| windows_security (DC01) | 2,544 | 2,544 |
| sysmon (DC01) | 128 | 128 |
| opnsense | 3,823 | 3,823 |
| suricata (OPNsense) | 17 | 17 |

All 56,273 have an asset. Only 11 markers of our own (7 run markers, 4 pipeline messages) have none: they do not come from a host.

Time from the event to `blue.raw_events`, 18:14 to 19:02 (DC01 event times have whole seconds only):

| Source | Median | 95% within |
|---|---|---|
| auditd | 1.6 s | 5.0 s |
| linux_auth | 0.6 s | 4.9 s |
| linux_syslog | 4.9 s | 4.9 s |
| windows_security | 3.8 s | 6.8 s |
| sysmon | 4.7 s | 6.6 s |
| opnsense | 0.7 s | 1.7 s |
| suricata | 0.6 s | 1.4 s |

Dead letters: 371 before the fixes (17:18 to 17:56), 0 after 18:00.

## Acceptance run

[Full table](2026-12-24_lab-acceptance_services-host.md): 14 PASS, 1 FAIL, 1 SKIP.

- **S4 FAIL:** the isolation worked, the rollback's own check was wrong. Fixed, not repeated yet:
  [cause and fix](2026-12-24_h07-s4-rollback-check_services-host.md).
- **S2 SKIP:** no FortiGate API key yet (H-04).
- **P1:** 0.1% CPU and 12 MB. The script's text says "during an attack run"; this is not confirmed, so read it as the idle value.
- S1 (block and rollback on OPNsense) also passed in three earlier runs that evening (20:02, 20:11, 20:16).

A full database dump of the session is kept on the services host, not in the repository.
