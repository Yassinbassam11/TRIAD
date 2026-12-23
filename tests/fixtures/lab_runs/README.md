# Lab run dataset: batches 1 to 3 (18 to 23 December)

`runs.jsonl` lists the 28 completed O-02 runs and is the source of the labels (G-03). The format is the one of
`services/ml/ml/runs.py`, and `services/ml/tests/test_lab_runs_fixture.py` loads it. Failed and aborted runs are left out.
Times are UTC, from the laptop's clock.

| Runs | Kind | Scenario | Stages (ATT&CK) | Events in `logs/` |
|---|---|---|---|---|
| EXR-20261218-AD03, AD04, AD05 | attack | ad | spray T1110.003, Kerberoast T1558.003 | yes |
| EXR-20261218-LNX02 | attack | linux | sudo abuse T1548.003, cron T1053.003 | yes (`.gz`) |
| EXR-20261220-LNX02 | attack | linux | the same | no: wrong clock, see below |
| EXR-20261218-NET02, EXR-20261220-NET01 | attack | network | ARP spoof T1557.002, DNS tunnel T1071.004 | yes (`.gz`) |
| EXR-20261223-AD01 to AD04 | attack | ad | spray, Kerberoast (RC4 ticket in every run) | yes (`.gz`) |
| EXR-20261223-LNX01 to LNX04 | attack | linux | sudo abuse, cron | yes (`.gz`) |
| EXR-20261223-NET01 to NET04 | attack | network | ARP spoof, DNS tunnel | yes (`.gz`) |
| EXR-20261219-BNET01, BNET02, BNET03 | benign | network | - | yes (`.gz`) |
| EXR-20261222-BAD02, BAD03, BAD04 | benign | ad | - | yes |
| EXR-20261222-BLNX01, BLNX02, BLNX03 | benign | linux | - | yes (`.gz`) |

## The logs

`logs/<run_id>.jsonl`: one normalized event per line, made with Blue's own parser (`blue.normalize.windows`) from the
export of DC01's Security and Sysmon logs, from 5 s before the start to 5 s after the end of the run.

- **One host per scenario:** AD runs have DC01, Linux runs LNX-APP01 (auth.log, syslog, audit.log), network runs OPNsense
  (firewall, Suricata, DNS queries and kernel ARP messages, the four programs it also sends to Blue). The Linux and
  OPNsense logs were copied from the hosts on 23 December and made into events with Blue's own parsers.
- `asset_id` and `criticality_tier` are empty: GRC was not running. There are no labels in the events; take them from
  `runs.jsonl`.
- **Clocks:** DC01 is about 0.6 s behind the laptop, so the first spraying events are just before `start_utc`. Allow a
  margin when labelling, or they become false "benign" events.

## Notes for labelling

- **RC4 tickets** (`svc_sql`, 0x17) are in AD05 and in the four AD runs of 23 December. AD03 and AD04 ran before `svc_sql` was set to RC4 only,
  so their tickets are AES (0x12): keep them as "roast without downgrade" or drop them.
- The runner writes `completed` for a benign AD run even when every logon fails. BAD02 to BAD04 were checked: they have
  successful logons, and 7, 3 and 4 failed ones inside the run.
- **Stages share a window.** In these runs the second stage starts right after the first, so with 60 s windows the
  Kerberoasting and DNS tunnelling stages can get the first stage's label. The malicious label is right. Runs from
  23 December on have 65 s between stages.
- EXR-20261222-BAD01 used a wrong password and was stopped. It is not in the list.
- **Linux clean-up is cut off.** After every Linux run the runner restores the lab with the same sudo command as the
  attack, about 2 s after the end, also after a benign run. Each Linux file therefore stops 0.2 s before that logon.
  Do not extend a Linux run past its end when you export again, or a benign run contains an attack.
- **EXR-20261220-LNX02 has no logs on purpose.** After a pause of the lab, LNX-APP01's clock was 1,186 s behind (chrony,
  20:21:59 UTC on its own clock) and was still catching up. The attack is in its log about 16 minutes before the time in
  `runs.jsonl`. The times were not corrected by hand; the attack is run again instead.
- **EXR-20261219-BNET03 has events only until 15:55:40 UTC.** The laptop's disk was full and the lab froze; the runner kept
  going until 16:04. There are no wrong events in it, only fewer.
- **Times of the runs of 23 December are corrected by +6.5 s.** The three hosts agreed with each other, but the laptop that
  runs the attacks was 6.5 s behind them (measured in all 12 runs, on all three hosts, always within about 1 s). In
  `runs.jsonl` start, end and stage times are therefore the laptop's times plus 6.5 s. The logs are not changed.
- **In those 12 runs the clean-up is inside the run** (runner fix in #153). The file ends 1 s after the run.
- **Build one dataset per scenario.** The runs of 23 December are only 30 s apart and change the scenario each time.
  `ml.labels` drops a window that is within 30 s of another attack run, so one build over all runs loses the last stage
  of nearly every run. Every log file here has only its own scenario's host, so building each scenario alone is safe:

| Attack windows | train | test |
|---|---|---|
| all runs in one build | 23 | 9 |
| one build per scenario | 35 (AD 10, Linux 12, network 13) | 24 (AD 8, Linux 10, network 6) |

  Built per scenario, all six stages are in train and in test.
