# Real OPNsense lines and binary WAF lines (H-06, services host, 2026-12-23)

The database of the services host still held every raw line, so both problems were checked on real lines.

## 1. OPNsense sent the old syslog format

On 20 Dec (first cable session) the RFC5424 box in OPNsense's remote logging was not ticked. It sent BSD syslog
(`<134>Dec 20 21:12:06 OPNsense.internal filterlog[65905]: ...`), and the parser knew only RFC 5424. The lines were
stored in `blue.raw_events` and sent to `blue.dead_letter`. Everything that had passed before was a synthetic line.

| The 314 real lines | filterlog | unbound | suricata | Total |
|---|---|---|---|---|
| Old parser, lines as sent | 0 of 178 | 0 of 133 | 0 of 3 | 0 |
| Old parser, the same text in RFC 5424 form | 178 | 133 | 0 of 3 | 311 |
| New parser, lines as sent | 178 | 133 | 3 of 3 | 314 |

- The 3 Suricata lines are its own notices (engine stop, packet counters), not alerts. They are now plain events.
- The RFC 5424 form was made from the real text by a script. OPNsense itself has not sent it yet: next lab session.
- **Detection:** with the lines in RFC 5424 form, `NET-DNS-001` fires once on Omar's DNS tunnelling run
  EXR-20261220-NET01 (10.10.20.50, 15 long names within 2 s). In the session itself it could not fire.

## 2. ModSecurity line that was not valid JSON

The proxy compresses the shop's home page. ModSecurity wrote the compressed body into its log line and left byte 0x03
unescaped, so the JSON parser refused the line. The parser now accepts such a byte, and the proxy no longer logs response
bodies (`MODSEC_AUDIT_LOG_PARTS` without E).

| Check | Result |
|---|---|
| The 4 lost lines of 22 Dec with the new parser | 4 read (below the attack threshold, so no event) |
| Live, new proxy setting: home page, SQL injection and XSS on the home page | 3 lines, all valid JSON, no response body |
| Result in Blue (parser without the fix, so this tests the proxy setting) | both attacks are `waf_alert`, 0 dead letters |

## 3. AI brief from the real database (O-08)

A copy of the console and `blue-console-api` with the new route ran next to the lab stack. The briefs of
`blue.triage` appear in the alert list and under the alert. One new attack with the model loaded: alert after 1 s, brief
9 s after the alert. With a new `llm` container the first brief took more than 4 minutes, because the driver compiled the GPU
code again; with the cache in the models volume both models answered in 37 s.
