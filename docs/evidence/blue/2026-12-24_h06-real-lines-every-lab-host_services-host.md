# H-06: real lines of every lab host through the normalizer (24 December 2026)

**Real:** 31,738 log lines of DC01, LNX-APP01 and OPNsense, from 27 O-02 runs (18 to 23 December). They are the
`raw_log` fields of the files in #161 (`ead0afe`). **Not covered:** FortiGate (H-04, not built yet), and the Fluent Bit
agents on the hosts: Omar copied the log files, so the lines did not arrive over the network.

## How

Each raw line went through the normalizer worker's own code (`blue.normalize.worker.process`: parser, enrichment, schema
check) with GRC's real register (`data/horusmart/assets.yaml`). No database. Code: branch `docs/411-report-results`.

## Result

| Source | Lines | Events | With `asset_id` and tier | With an `action` |
|---|---|---|---|---|
| Windows Security (DC01) | 1,398 | 1,398 | 1,398 (AST-DC01, tier 1) | 1,398 |
| Sysmon (DC01) | 20 | 20 | 20 | 20 |
| auditd (LNX-APP01) | 26,642 | 26,642 | 26,642 (AST-LNX-APP01, tier 3) | 4,594 |
| auth.log (LNX-APP01) | 420 | 420 | 420 | 47 |
| syslog (LNX-APP01) | 1,932 | 1,932 | 1,932 | 0 |
| OPNsense (filterlog, DNS, ARP, Suricata) | 1,326 | 1,326 | 1,326 (AST-FW-OPNSENSE, tier 1) | 1,316 |

- No line failed the schema, and none was a duplicate. 31,738 lines took 12.7 s on the services host.
- 13 fields (time, addresses, user, action, hint and others) are the same as in Omar's files, made with an older version
  of the parsers. So the changes of 23 December broke nothing for these hosts.
- An empty `action` is normal: the line is recognised but has no rule, for example an auditd `PATH` line.

## Limits

- The files contain only lines that a parser had already accepted. So this does **not** say how many lines of a host the
  parsers do not know. That is counted in the lab (`blue.dead_letter`, acceptance step R1).
