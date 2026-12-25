# Lab session of 25 Dec 2026: attack runs, P1 and containment (services host)

Times are UTC, read from the database on the services host after the session (`blue.raw_events`, `blue.events`,
`blue.detections`, `blue.decisions`, `blue.soar_actions`, `blue.incidents`). Lab checkout `40f84ab`; `blue-soar` and
`blue-normalizer` had the code of PR #211. The same runs were recorded for the CNC 411 video. S4 of this day has its own
note: [2026-12-25_h07-s4-repeat](2026-12-25_h07-s4-repeat_services-host.md). S2 (FortiGate) was not run.

`preflight.py --exercise` at 20:23:28, after the runs: 26 passed, 0 failed, 1 skipped; no route to the internet; clock
offset +0.889 s to DC01.

## Runs

| Run | Start | End | Alerts | MTTD |
|---|---|---|---|---|
| EXR-20261225-AD01 | 17:45:43.865 | 17:47:37.152 | WIN-SPRAY-001, WIN-KERB-001, WIN-CHAIN-001 | 9.6 s |
| EXR-20261225-AD02 | 17:48:17.930 | 17:50:14.013 | the same three | 10.2 s |
| EXR-20261225-NET01 | 17:57:55.392 | 18:00:39.637 | NET-ARP-001, NET-DNS-001, NET-CHAIN-001 | 3.7 s |
| EXR-20261225-AD03 | 18:07:53.086 | 18:09:45.780 | WIN-SPRAY-001, WIN-KERB-001, WIN-CHAIN-001 | 9.1 s |
| EXR-20261225-AD04 | 18:12:22.316 | 18:14:15.051 | the same three | 12.7 s |
| EXR-20261225-LNX05 | 19:51:34.451 | end marker not received | LNX-SUDO-001, LNX-CRON-001 | 6.1 s |

- MTTD is counted from the start marker to the first alert.
- LNX05 has no end marker here, like LNX02 on 24 Dec. In both runs the attacker's address was blocked during the run. The
  runner's own window (Omar's recording) shows that LNX05 finished: end marker 19:53:11.948, status `completed`. Its
  clean-up failed (`reset failed: timed out`), because the block was still active.
- Eight Linux alerts between 19:14:29 and 19:44:26 have no run ID. They are trials, not official runs.

## LNX05: automatic block

| Time | Step |
|---|---|
| 19:51:34.451 | run start marker |
| 19:51:36.987 | sudo starts a root shell on LNX-APP01 (first event of the alert) |
| 19:51:40.527 | alert LNX-SUDO-001, confidence 0.90 |
| 19:51:43.428 | policy gate: automatic, tier 3 (`DEC-77945d39a404`) |
| 19:51:44.250 | block of 10.10.30.50 verified on OPNsense (`ACT-25803f0a8664`) |
| 19:52:42.046 | `appuser`, logged on from 10.10.30.50, changes a cron job, 58 s after the block |
| 20:07:31.443 | rolled back by a person |

- The block was verified **9.8 s after the start of the run**, 7.3 s after the sudo line and 3.7 s after the alert.
- The cron change after the block is the limit already found in LNX02: OPNsense stops new connections and leaves open ones.
- A second LNX-CRON-001 alert at 20:01:45 was stored under this run. It names
  `labadmin`, not the attacker's account: probably the clean-up by hand.

## AD04: a person approves

- The gate held `disable_account helpdesk01` for a person (`DEC-9824f6fd12f9`, 18:14:19).
- Approved at 20:38:04.194, sent at 20:38:08.487, verified on DC01 at 20:38:09.838 (`ACT-4f143dbd62fc`): **5.6 s from the
  approval to the verified change**. Rolled back at 20:39:31; the account was read as enabled afterwards.
- The approval came more than two hours after the alert because the team was recording. The MTTC of the AD incidents of
  this day is that waiting time and **not a response time**.
- For AD01 and AD02 a person also approved the block of 10.10.30.50 (`ACT-9b2b8297e106`, `ACT-342a4efd4ac5`). Both were
  verified and rolled back.

## Never-block list

`block_ip 10.10.20.10` (DC01) was asked at 20:56:34 and refused by the guard: `denied`, "10.10.20.10 is on the
never-block list" (`ACT-98060d0c24a0`). Nothing was sent to a device.

## P1: Fluent Bit on DC01 during an attack

- **0.3% CPU, 13 MB RAM** over 60 s, read by Omar on DC01 and typed by Hamza at 18:13:57, during EXR-20261225-AD04. Idle
  value of 24 Dec: 0.1% and 12 MB.
- One later file of this day holds a typing mistake ("cls") and one is a skip. Neither is a result.

## The link between the laptops

- No device log arrived from 18:37:25 to 19:13:37 and from 19:22:29 to 19:37:28. Both times `R-HEALTH-01` (pipeline
  silent) was raised, at 18:40:48 and 19:25:48.
- In the second gap a person approved an old request of 24 Dec (block 10.10.20.50). OPNsense could not be reached
  (`Connection refused`) and the action was logged as `failed_containment` (`ACT-def43d9f8455`), not as contained.

## State after the session

No active block, both OPNsense lists (`TRIAD_BLOCK`, `TRIAD_ISOLATE`) empty, helpdesk01 enabled,
`SOAR_ALLOW_EXECUTE=false`.
