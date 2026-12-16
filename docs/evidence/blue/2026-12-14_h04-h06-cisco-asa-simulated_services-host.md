# H-04 / H-06: Cisco ASA syslog parser, simulated (services host, 14 Dec 2026)

Recorded by Hamza. Branch `feature/411-cisco-asa-parser`. **Simulated:** there is no Cisco device in the lab (D-008),
so the input is the team's sample lines in `tests/fixtures/cisco_asa/asa_syslog.txt`, written in the formats of
Cisco's ASA syslog message guide with lab addresses. Own Compose project `triadasa` (fresh volumes).

## Steps

1. `docker compose --profile grc --profile blue up -d --build --wait`: postgres, grc-api, blue-api, fluent-bit,
   blue-normalizer, console healthy.
2. All 13 sample lines sent as UDP datagrams to 127.0.0.1:5516, and 2 more (changed ports and time, so they are new
   events) over one TCP connection to 5516.
3. fluent-bit: `blue-api:8090, HTTP status=202` (twice). `blue.raw_events`: `cisco_asa.syslog | 15`.
4. normalizer: `read=15 normalized=15 duplicates=0 dead_letter=0 stale_context=False`.

## blue.events

host_id | time (UTC) | event_code | action | src | dst | user | rule_name | asset_id (GRC enrichment)

```
ASA-LAB | 19:21:01 | 302013 | allow           | 10.10.30.50:51234 | 10.10.10.20:80  | -          | -                | AST-WAF-PROXY
ASA-LAB | 19:20:06 | 605004 | logon_failure   | 10.10.30.50:41004 | 10.10.30.2:-    | admin      | -                | -
ASA-LAB | 19:20:01 | 302013 | allow           | 10.10.30.50:51234 | 10.10.10.20:80  | -          | -                | AST-WAF-PROXY
ASA-LAB | 19:20:02 | 302015 | allow           | 10.10.20.10:60000 | 10.10.30.1:53   | -          | -                | AST-DC01
ASA-LAB | 19:20:03 | 106023 | deny            | 10.10.30.50:40000 | 10.10.20.10:445 | -          | OUTSIDE_IN       | AST-DC01
ASA-LAB | 19:20:03 | 106023 | deny            | 10.10.30.50:-     | 10.10.20.10:-   | -          | OUTSIDE_IN       | AST-DC01
ASA-LAB | 19:20:04 | 106001 | deny            | 10.10.30.50:40001 | 10.10.10.20:22  | -          | -                | AST-WAF-PROXY
ASA-LAB | 19:20:05 | 106100 | allow           | 10.10.30.50:40002 | 10.10.10.20:443 | -          | OUTSIDE_IN       | AST-WAF-PROXY
ASA-LAB | 19:20:05 | 106100 | deny            | 10.10.30.50:40003 | 10.10.20.10:161 | -          | OUTSIDE_IN       | AST-DC01
ASA-LAB | 19:20:06 | 605004 | logon_failure   | 10.10.30.50:40004 | 10.10.30.2:-    | admin      | -                | -
ASA-LAB | 19:20:07 | 605005 | logon_success   | 10.10.99.10:40005 | 10.10.10.1:-    | triad-soar | -                | AST-FW-OPNSENSE
ASA-LAB | 19:20:08 | 113015 | logon_failure   | 10.10.30.50:-     | -:-             | jdoe       | Invalid password | -
ASA-LAB | 19:20:09 | 733100 | threat_detected | -:-               | -:-             | -          | Scanning         | -
ASA     | 19:39:01 | 302013 | allow           | 10.10.30.50:51235 | 10.10.10.20:80  | -          | -                | AST-WAF-PROXY
ASA-LAB | 19:20:10 | 302014 | -               | -:-               | -:-             | -          | -                | -
```

- 302015 "outbound": the inside host 10.10.20.10 is the source, although the ASA prints the outside side first.
- The line with no timestamp and no device ID gets the time Fluent Bit received it and the host name `ASA`.
- 302014 (teardown) has no field rule, so only its message ID is kept; nothing is guessed.
- Rows without an asset: 10.10.30.2 / 10.10.30.50 are not GRC assets, and 733100 has no address.

## Not covered

- A real ASA or ASAv: none in the lab. If one is added, replace the sample lines with its real output and re-run.
- Lab path: `lab_link.ps1` (#98) and OPNsense OPT3 open only 5514-5515 today; 5516 is needed only if an ASAv exists.
