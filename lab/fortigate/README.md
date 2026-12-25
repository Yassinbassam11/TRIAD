# lab/fortigate: FortiGate settings to paste (H-04)

Owner: Hamza, built with Omar on his laptop. Placement and cabling: `docs/lab/LAB_TOPOLOGY.md` section 5 (virtual
wire between `runner-edge` and `lab-attack`, D-034). These files hold only CLI commands, no comments, because a `#`
line pasted into the FortiGate CLI is not a comment. The reasons for each block are below.

| File | When | What |
|---|---|---|
| `1-base.cli` | after the trial activation, port1 on `lab-mgmt` | name, port1 10.10.99.2, aliases for port2/port3, a route to DC01 for NTP, NTP, syslog to 5515 |
| `2-wire.cli` | after the EVE re-linking (LAB_TOPOLOGY §5 steps 1-4) | virtual wire `vwp-attack` (port2 ↔ port3) and two accept-all policies that log every session |
| `3-soar-api.cli` | when SOAR is set up | admin profile `soar-quarantine` and REST API user `soar`, trusted host 10.10.99.10 only |

## How to paste

From the services host over the cable (`ssh admin@10.10.99.2`) or from the EVE console. Paste one file at a time and
read the output: a line the FortiGate does not accept prints `Command fail` or `parse error` and the rest of that
block is skipped. Then check with the `show` line of the block (below).

## Why each block

**1-base**
- `hostname "fortigate"`: the logs carry it as `devname`; the normalizer and the GRC asset register (A-01) use it.
- Time zone: not in the file, because the name list changes between FortiOS builds. Run `config system global`,
  `set timezone ?`, pick the UTC entry, `end`. The logs carry `eventtime`, and the normalizer stores UTC.
- port1 static 10.10.99.2, access `ping https ssh` only on port1. port2 and port3 have no address (a wire has none).
- The static route goes to **10.10.20.10/32 only**, so the FortiGate can reach DC01 for NTP through OPNsense and
  nothing else. OPNsense needs the matching OPT3 rule (10.10.99.2 → 10.10.20.10 UDP 123, LAB_LINK §3 step 5).
- Syslog: UDP 5515 to the services host, `format default` (key=value lines, parsed by
  `services/blue/blue/normalize/network.py`). The filter sends forwarded traffic and leaves out `local-traffic`
  (the FortiGate's own admin and syslog sessions), so the log does not feed itself.
- Check: `show system interface port1`, `show log syslogd setting`, `execute time` (after a few minutes the time is
  DC01's), `diagnose sys ntp status`.

**2-wire**
- `vwp-attack` joins port2 and port3 like a cable: no address changes anywhere, the runner keeps 10.10.30.50 with
  gateway 10.10.30.1 (D-034).
- Both policies accept everything on purpose: the FortiGate is here to see and log (second vendor, SRS M05-01) and
  to block only when SOAR quarantines an address. `logtraffic all` plus `logtraffic-start` writes a line when a
  session starts, so a short attack shows up at once and not only when its session ends.
- Check: `show system virtual-wire-pair`, `show firewall policy`, then from the attack-runner `ping 10.10.20.30` (not 10.10.30.1: OPNsense has no rule that answers it)
  while `diagnose sniffer packet any "host 10.10.30.50" 4 10` runs on the FortiGate: packets appear on port2 and
  port3. On the services host, `fortigate` grows in `/ingest/stats` (LAB_LINK §5 L4 shows the command).

**3-soar-api**
- The driver (`services/blue/blue/soar/firewall.py`) calls only `/api/v2/monitor/user/banned` (list, add, clear).
  The profile gives `authgrp` (users and authentication) read-write and nothing else. **Not checked on the device
  yet:** if the read below returns 403, look up the access group of `monitor/user/banned` in the FortiOS REST API
  reference of this build and give that group instead. Do not fall back to `super_admin`.
- Then: `execute api-user generate-key soar`. The key is shown once: type it into the services host's `.env` as
  `FORTIGATE_API_TOKEN` yourself (never in chat or in git).
- **TLS:** SOAR checks the certificate and never switches the check off. Make the lab certificate on the services
  host (`scripts/lab/make_lab_certs.py`, H-07), import `fortigate-mgmt.crt` and its key in System → Certificates →
  Import → Local Certificate (type Certificate) under the name `triad-mgmt`, then:
  `config system global` / `set admin-server-cert "triad-mgmt"` / `end`.
- Check (read-only, prints no token):

  ```powershell
  docker compose exec blue-soar python -c "from blue.soar.firewall import from_env; print(from_env()['fortigate'].call('GET', '/api/v2/monitor/user/banned'))"
  ```

  It must print a result with an empty `results` list. A TLS error means the certificate or `SOAR_CA_BUNDLE` is
  wrong. A cipher error can come from the trial's low-encryption limit: write it down for the report and do S2 with
  OPNsense only.

## Trial limits (check on the device)

Run `get system status` after the activation and note the licence line. This setup needs 3 ports (port1-3), 2
policies and 1 static route. If the trial does not allow the virtual wire, use the fallback in LAB_TOPOLOGY §5:
FortiGate on `lab-mgmt` only, logs from a test policy, and say so in the report.
