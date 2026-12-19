# Lab run dataset — batch 1 (18–19 Dec)

`runs.jsonl` is the run manifest / labels from the first real O-02 attack-runner runs, split by run
(G-03). 8 completed runs. Each line: `run_id`, `kind` (attack|benign), `scenario` (ad|linux|network),
`variant`, `start_utc`/`end_utc`, `attacker_ips`, `target_hosts`, `status`, and `stages`
(each `{name, technique, start_utc, end_utc}`). Times are UTC, same clock as the syslog run markers.

| run_id | kind | scenario | stages (ATT&CK) |
|---|---|---|---|
| EXR-20261218-AD03/04/05 | attack | ad | spray T1110.003 → kerberoast T1558.003 |
| EXR-20261218-LNX02 | attack | linux | sudo abuse T1548.003 → cron T1053.003 |
| EXR-20261218-NET02 | attack | network | ARP spoof T1557.002 → DNS tunnel T1071.004 |
| EXR-20261219-BNET01/02/03 | benign | network | — (18–27 min each) |

## Notes for whoever labels this

- **AD05 is the clean Kerberoasting run** (svc_sql ticket 0x17, the WIN-KERB-001 downgrade signal; svc_web /
  svc_backup stay 0x12 AES decoys). AD03/AD04 ran before `svc_sql` was set RC4-only, so their roast tickets
  are 0x12 — keep them as "roast without downgrade" or drop them.
- **This is the manifest only, not the per-run event logs yet.** DC01/LNX-APP01 and the collector link were
  down after a host disk-full; the normalized event exports (`logs/<run_id>.jsonl`) follow in batch 2.
- Benign so far is **network only**; benign AD/Linux come in batch 2.

## Why batch 1 is partial (storage)

The lab runs on EVE-NG inside VMware on one laptop. Its data disk (D:) filled during the run, VMware froze
the EVE VM, and DC01 + LNX-APP01 hung. The runner, all three scenarios and the laptop↔lab path are proven
and committed (PR #153) — this was a host disk-space limit, not a code or lab-design problem. Batch 2
(more Linux/Network attacks, benign AD/Linux, and the event-log exports) lands once the disk has real
headroom and the nodes are restarted.
