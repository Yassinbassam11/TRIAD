# Lab run dataset: batches 1 and 2 (18 to 22 December)

`runs.jsonl` lists the 16 completed O-02 runs and is the source of the labels (G-03). The format is the one of
`services/ml/ml/runs.py`, and `services/ml/tests/test_lab_runs_fixture.py` loads it. Failed and aborted runs are left out.
Times are UTC, from the laptop's clock.

| Runs | Kind | Scenario | Stages (ATT&CK) | Events in `logs/` |
|---|---|---|---|---|
| EXR-20261218-AD03, AD04, AD05 | attack | ad | spray T1110.003, Kerberoast T1558.003 | yes |
| EXR-20261218-LNX02, EXR-20261220-LNX02 | attack | linux | sudo abuse T1548.003, cron T1053.003 | not yet |
| EXR-20261218-NET02, EXR-20261220-NET01 | attack | network | ARP spoof T1557.002, DNS tunnel T1071.004 | not yet |
| EXR-20261219-BNET01, BNET02, BNET03 | benign | network | - | not yet |
| EXR-20261222-BAD02, BAD03, BAD04 | benign | ad | - | yes |
| EXR-20261222-BLNX01, BLNX02, BLNX03 | benign | linux | - | not yet |

## The logs

`logs/<run_id>.jsonl`: one normalized event per line, made with Blue's own parser (`blue.normalize.windows`) from the
export of DC01's Security and Sysmon logs, from 5 s before the start to 5 s after the end of the run.

- **DC01 only.** Events of OPNsense and LNX-APP01 are not in these files.
- `asset_id` and `criticality_tier` are empty: GRC was not running. There are no labels in the events; take them from
  `runs.jsonl`.
- **Clocks:** DC01 is about 0.6 s behind the laptop, so the first spraying events are just before `start_utc`. Allow a
  margin when labelling, or they become false "benign" events.

## Notes for labelling

- **AD05 is the only run with an RC4 ticket** (`svc_sql`, 0x17). AD03 and AD04 ran before `svc_sql` was set to RC4 only,
  so their tickets are AES (0x12): keep them as "roast without downgrade" or drop them.
- The runner writes `completed` for a benign AD run even when every logon fails. BAD02 to BAD04 were checked: they have
  successful logons, and 7, 3 and 4 failed ones inside the run.
- **Stages share a window.** In these runs the second stage starts right after the first, so with 60 s windows the
  Kerberoasting and DNS tunnelling stages can get the first stage's label. The malicious label is right. Runs from
  23 December on have 65 s between stages.
- EXR-20261222-BAD01 used a wrong password and was stopped. It is not in the list.
