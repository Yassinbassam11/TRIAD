# SOAR containment (H-07)

One action interface (`base.Adapter`: `execute`, `verify`, `rollback`), one runner (`runner.run`), vendor adapters.
The policy gate (O-05) decides whether to act; this package carries the action out safely and logs it.

| Action | Adapter | How |
|---|---|---|
| `block_ip` | `opnsense` | add IP to alias `TRIAD_BLOCK` (`/api/firewall/alias_util/add`) |
| `block_ip` | `fortigate` | quarantine (`/api/v2/monitor/user/banned/add_users`), expires after `ttl_minutes` |
| `isolate_host` | `opnsense` | add IP to alias `TRIAD_ISOLATE` (traffic only to/from lab-mgmt) |
| `disable_account`, Linux `isolate_host` | part 2 | WinRM `Disable-ADAccount`, iptables over SSH |

## Safety, in this order, before anything is sent

1. **Guard** (`base.check`, constants in code, never from `.env` or an LLM): target in 10.10.10/20/30.0/24 only;
   never-block IPs from SRS M07-03 (gateways .1, DC01 10.10.20.10, ModSecurity proxy 10.10.10.20); lab-mgmt
   10.10.99.0/24 (services host, FortiGate mgmt) can never be a target; never-disable accounts (`Administrator`,
   `krbtgt`, `da_admin`); GRC assets with `protected: true` are added. Disabling one user on DC01 is allowed: it does
   not cut DC01 off (M07-03).
2. **Device address** must be in the lab (adapter refuses to start otherwise). TLS checked with `SOAR_CA_BUNDLE`.
3. **Dry-run is the default.** `--execute` is needed to change a device.
4. **Verify** after every change; if the device does not show it, **rollback** and status `failed_containment`.
5. **Log**: every step (guard, plan, execute, verify, rollback) is a row in `blue.soar_actions` with who, why, incident.

## One-time lab setup (with Omar, after H-03)

- OPNsense: aliases `TRIAD_BLOCK` and `TRIAD_ISOLATE` (type Host(s)); floating rules, first in order: block source
  `TRIAD_BLOCK` on all interfaces; block source and destination `TRIAD_ISOLATE` except to/from lab-mgmt. API user
  with only "Firewall: Alias: Edit" and "Diagnostics: Alias"; key and secret into `.env`.
- FortiGate: REST API admin, trusted host 10.10.99.10/32 only, token into `.env` (H-04).
- Export both certificates to one PEM file; path into `SOAR_CA_BUNDLE`.

## Lab acceptance test (H-07)

From Kali 10.10.30.50, run `ping 10.10.20.30` and leave it running, then on the services host:

```bash
python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test"            # dry-run
python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test" --execute  # ping stops
python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test" --rollback # ping back
python -m blue.soar block_ip 10.10.20.10 --adapter opnsense --by hamza --reason "never-block check" --execute  # denied
```

Run from `services/blue` with `PYTHONPATH=.;../../libs` (Windows) or inside the `blue-api` container. Repeat with
`--adapter fortigate` for a DMZ target. Save the output and `SELECT * FROM blue.soar_actions` as evidence.

Not done yet: an expiry job for OPNsense blocks (FortiGate expires by itself) and killing open connections (states)
after a block; both after the first lab test.
