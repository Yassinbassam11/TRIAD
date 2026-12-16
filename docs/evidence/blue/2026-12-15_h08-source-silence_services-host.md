# H-08 silence monitor: live test on the services host (2026-12-15)

Rules agreed with Omar for his O-03 rules: R-SILENT-01 (`source_silent`, security alert) and R-HEALTH-01
(`pipeline_silent`, pipeline-health notice, kept out of the detection metrics):
- Blue writes `source_silent` and `source_resumed`, or a single `pipeline_silent` / `pipeline_resumed` when everything
  goes quiet at once.
- Contract 1.0.0: source `other`, the type in `event_code`, `mitre_hint` T1562.006 on `source_silent` only.

## Setup

- **Stack:** the compose stack with the blue and grc profiles, built from branch `feature/411-source-silence`.
- **Test settings:** given to `blue-normalizer` by a test-only override file, at the same 3:1 ratio as the real
  settings (60 s heartbeat, 3 min silence).

  | Setting | Live test | Real (`.env.example`) |
  |---|---|---|
  | `SILENCE_HEARTBEAT_HOSTS` | `dc01,lnx-app01` | `dc01,lnx-app01` |
  | `SILENCE_SYSLOG_SOURCES` | `fortigate` | `opnsense,fortigate` |
  | `SILENCE_HEARTBEAT_MINUTES` | 0.5 | 3 |
  | `SILENCE_SYSLOG_MINUTES` | 2 | 15 |
  | `SILENCE_CHECK_SECONDS` | 5 | 30 |

- **Agents:** two real Fluent Bit 4.0.14 containers, built from `lab/collectors/linux/fluent-bit.conf`. Only three
  things were changed, and only in the test copies:
  - the host name (`dc01` and `lnx-app01`);
  - the output host (`blue-api` instead of 10.10.99.10);
  - the heartbeat `Interval_Sec` (10 s instead of 60 s).
- **Firewall:** one synthetic FortiGate syslog line sent to the aggregator on UDP 5515.

## Scenario (UTC) and the events in `blue.events`

| Time | What we did | Event written | host_id | asset_id (tier) | mitre_hint |
|---|---|---|---|---|---|
| 12:11:15 | start both agents, send one FortiGate line | `pipeline_resumed` (left silent by the run before), `source_resumed` | PIPELINE, FGT-LAB | - | - |
| 12:11:57 | stop the DC01 agent (attacker stops Fluent Bit) | 12:12:28 `source_silent` | DC01 | AST-DC01 (1) | T1562.006 |
| 12:12:59 | start the DC01 agent | 12:13:17 `source_resumed` | DC01 | AST-DC01 (1) | - |
| (no traffic) | FortiGate quiet for more than 2 min | 12:13:23 `source_silent` | FGT-LAB | - | T1562.006 |
| 12:13:40 | stop both agents (cable unplugged) | 12:14:12 **one** `pipeline_silent`, no per-host events | PIPELINE | - | - |
| 12:14:41 | start both agents (cable back) | 12:14:54 `pipeline_resumed`; no false `source_silent` afterwards | PIPELINE | - | - |

Other results in the same window:
- 30 heartbeat rows reached `blue.raw_events`.
- 0 heartbeats became events.
- 0 dead letters.
- 7 monitor rows became 7 events, all valid against `normalized_event.schema.json`.

Sample `raw_log`:

```
TRIAD silence monitor at 2026-12-15T12:12:28.902Z: source_silent DC01 (host:dc01) sent nothing for 0.5 min; last row 2026-12-15T12:11:58.167Z
TRIAD silence monitor at 2026-12-15T12:14:12.169Z: pipeline_silent PIPELINE (pipeline) sent nothing for 0.5 min; last row 2026-12-15T12:13:40.976Z
```

## Bug found by this test and fixed before the commit

- **What happened:** the first live run lost every `pipeline_resumed` after the first one. Its text had no time in
  it, so it always got the same `event_id`, and the normalizer dropped the later ones as duplicates.
- **Fix:** the detection time is now in `raw_log`.
- **Tests added:** `test_two_outages_of_the_same_kind_are_two_events_not_duplicates` and
  `test_pipeline_resumed_says_when_the_newest_row_came`.

## Also checked

- **Heartbeat input:** Fluent Bit 4.0.14 supports `dummy` with `Interval_Sec`, and `${host}` is filled in inside
  `Dummy`.
- **Unit tests:** 18 in `services/blue/tests/test_silence.py`.
- **Mutation test:** 6 rules were broken by hand and every change was caught: the per-host suppression, the
  two-host rule, the grace after `pipeline_resumed` (both directions), the hint only on `source_silent`, and
  "watch only after the first row".

## Not tested here

- The Windows agent on DC01. Its heartbeat block is the same as the Linux one, so this is checked at the cable
  meeting.
- The real 60 s / 3 min timing. L7 of the acceptance run (#109) does that by unplugging the cable for 4 minutes.
