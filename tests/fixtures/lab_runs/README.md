# Lab run dataset: batches 1 and 2 (18 to 22 December)

`runs.jsonl` lists the 16 completed O-02 runs and is the source of the labels (G-03). The format is the one of
`services/ml/ml/runs.py`, and `services/ml/tests/test_lab_runs_fixture.py` loads it. Failed and aborted runs are left out.
Times are UTC, from the laptop's clock.

| Runs | Kind | Scenario | Stages (ATT&CK) | Events in `logs/` |
|---|---|---|---|---|
| EXR-20261218-AD03, AD04, AD05 | attack | ad | spray T1110.003, Kerberoast T1558.003 | yes |
| EXR-20261218-LNX02 | attack | linux | sudo abuse T1548.003, cron T1053.003 | yes (`.gz`) |
| EXR-20261220-LNX02 | attack | linux | the same | no: wrong clock, see below |
| EXR-20261218-NET02, EXR-20261220-NET01 | attack | network | ARP spoof T1557.002, DNS tunnel T1071.004 | yes (`.gz`) |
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

- **AD05 is the only run with an RC4 ticket** (`svc_sql`, 0x17). AD03 and AD04 ran before `svc_sql` was set to RC4 only,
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
- **Few attack windows.** With these files `ml.build_dataset` gives 15 malicious windows: 10 in train and 5 in test (AD 2,
  network 3, Linux 0). That is too few for a confusion matrix; more attack runs follow.
