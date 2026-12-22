# SOAR containment (H-07)

One action interface (`base.Adapter`: `execute`, `verify`, `rollback`), one runner (`runner.run`), vendor adapters.
The policy gate (O-05) decides whether to act; this package carries the action out safely and logs it.

| Action | Adapter | How |
|---|---|---|
| `block_ip` | `opnsense` | add IP to alias `TRIAD_BLOCK` (`/api/firewall/alias_util/add`) |
| `block_ip` | `fortigate` | quarantine (`/api/v2/monitor/user/banned/add_users`), expires after `ttl_minutes` |
| `isolate_host` | `opnsense` | add IP to alias `TRIAD_ISOLATE` (traffic only to/from lab-mgmt) |
| `disable_account` | `ad` | WinRM to DC01: `Disable-ADAccount` / `Enable-ADAccount`, verify `(Get-ADUser).Enabled` |
| `isolate_host` | `linux` | SSH to LNX-APP01: chain `TRIAD_ISOLATE` in INPUT and OUTPUT, drops all but loopback and lab-mgmt |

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
- DC01: an account for SOAR in `Account Operators` (can disable normal users, not admins); `WINRM_*` in `.env`.
- LNX-APP01: user `triad-soar` with our SSH public key and one sudoers line (`/etc/sudoers.d/triad-soar`):
  `triad-soar ALL=(root) NOPASSWD: /usr/sbin/iptables`. Add the host key to known_hosts first (`ssh-keyscan`),
  unknown host keys are refused. `LINUX_SSH_*` in `.env`.

## Lab acceptance test (H-07)

From the attack-runner 10.10.30.50 (Omar's laptop, D-034), run `ping 10.10.20.30` and leave it running, then on the services host:

```bash
python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test"            # dry-run
python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test" --execute  # ping stops
python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test" --rollback # ping back
python -m blue.soar block_ip 10.10.20.10 --adapter opnsense --by hamza --reason "never-block check" --execute  # denied
```

Same for `disable_account helpdesk01 --adapter ad` (then `kinit`/logon fails) and `isolate_host 10.10.20.30 --adapter linux`.
For `--rollback` pass `--action-id ACT-...` from the `--execute` output. Run from `services/blue` with `PYTHONPATH=.;../../libs` (Windows) or inside the `blue-api` container. Repeat with
`--adapter fortigate` for a DMZ target. Save the output and `SELECT * FROM blue.soar_actions` as evidence.

## Virtual patch from a Red finding (O-07)

`virtual_patch.py` turns a verified SQL injection finding (CWE-89, `boolean_diff` oracle) into one ModSecurity rule on
the lab proxy. `scripts/lab/virtual_patch.py` installs it and proves it with Red's own PoC:

```bash
python scripts/lab/targets.py up
python scripts/lab/virtual_patch.py apply  data/red-reports/<finding>.json --approved-by s.analyst
python scripts/lab/virtual_patch.py remove data/red-reports/<finding>.json --approved-by s.analyst
```

1. Replay before the patch: the PoC must work, otherwise there is nothing to prove.
2. Install the rule and reload the proxy (`nginx -t` first, so a bad rule never reaches the running proxy).
3. Replay after: both PoC requests must be blocked, and the WAF log must show that this rule did it. Normal use must get
   the same answers as before. The same attack with another path spelling or content type must fail too.
4. If any check fails, the patch is removed again (exit code 1). The evidence file holds every answer, the rule, the
   `deny` events and the contract object `virtual_patch_validation` for the incident (O-06).

- The rule covers only the method, path and field of the PoC. Other traffic stays in DetectionOnly. An injection in
  another field of the same page is a different finding and is not covered.
- The approver is recorded, not checked: the policy gate (O-05) does not handle `virtual_patch` yet.
- BOLA and other logic flaws are refused: the WAF does not know who owns which object.
- A virtual patch is containment. Remove it when the code is fixed; only then can the finding be "remediated".

## Expiry

`python -m blue.soar.expire --every 60` undoes every action whose `expires_at` (`ttl_minutes`: 30 for `block_ip`;
account disable and isolation have none and stay until a human rolls them back) has passed, under the same action ID, logged as `soar-expiry`.

Not done yet: killing open connections (states) after an OPNsense block; decided after the first lab test.
