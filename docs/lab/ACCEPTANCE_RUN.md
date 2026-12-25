# ACCEPTANCE_RUN.md: one command for the cable meeting (H-03, H-05, H-07, H-08)

`scripts/lab/acceptance.py` runs every lab test we need for the report in one go and writes the evidence file. It
fills the `TODO(result)` items of `docs/blue/REPORT_411_HAMZA.md` (sections 2.2, 2.4 and 3.5).

## Before the meeting

**Hamza (services host):**

1. Stack up: `docker compose --profile blue --profile grc up -d --build --wait` (this starts `blue-soar` too; the
   SOAR steps run the CLI inside it, because only blue-soar has the lab files at `/run/soar`).
2. Rehearse: `python scripts/lab/acceptance.py --rehearse` must end with `0 FAIL`.
   With `PLATFORM_BIND_IP=10.10.99.10` in `.env`, Docker cannot start the stack while the cable is out ("The requested
   address is not valid in its context"). At home, run `$env:PLATFORM_BIND_IP = '127.0.0.1'` in the same terminal
   before steps 1 and 2. At the meeting, plug the cable in first, then start the stack from a new terminal.
   With `PREFLIGHT_NTP_SERVER=10.10.20.10` in `.env`, L3 fails at home on the clock check (P7) only: DC01 is the time
   server. Every other step must pass.
3. SOAR files in `lab/soar/secrets/` (git ignores it; `lab/soar/README.md`): the `triad-soar` SSH key pair (give
   Omar only the **public** key), `known_hosts` for LNX-APP01 (an empty file until the meeting, then `ssh-keyscan`, runbook step 5), and `lab-ca.pem`. In
   `.env`: `LINUX_SSH_KEY_PATH=/run/soar/triad-soar_ed25519`, `LINUX_SSH_KNOWN_HOSTS=/run/soar/known_hosts`,
   `SOAR_CA_BUNDLE=/run/soar/lab-ca.pem`. A step whose adapter is missing in `.env` is reported as SKIP, not FAIL.
4. Cable and addresses as in `docs/lab/LAB_LINK.md` sections 3 and 4.
5. L7 and L9 need the silence monitor (#110) and the `SILENCE_*` lines in `.env` (see `.env.example`).

**Omar (EVE laptop), set up once before the meeting.** These are the accounts the adapters expect (see the
docstrings of `services/blue/blue/soar/firewall.py` and `hosts.py`). Without them S1-S4 and L5 are SKIP.

| What | Where | Least privilege | Needed by |
|---|---|---|---|
| Aliases `TRIAD_BLOCK`, `TRIAD_ISOLATE` and their floating rules | OPNsense | rules as in `firewall.py` | S1 |
| API user, key and secret | OPNsense: System > Access > Users | only "Diagnostics: PF Table IP addresses" (the adapter calls nothing but `alias_util`) | S1 |
| Lab web certificate for 10.10.99.1 (`scripts/lab/make_lab_certs.py` on the services host) | OPNsense: System > Trust > Certificates > import, then System > Settings > Administration > SSL certificate | the CA key is never saved, so the lab CA signs nothing else; `SOAR_CA_BUNDLE` holds only the CA certificate | S1 |
| REST API admin and token, trusted host 10.10.99.10 only | FortiGate | may change user quarantine only | S2 |
| WinRM on (default on Server 2022) and a SOAR account | DC01 | member of "Account Operators" (can disable normal users, not admins) and "Remote Management Users"; never Domain Admin. The groups are not enough: SOAR opens a WinRM command shell, so give this account Read and Execute in the WinRM RootSDDL (save the old value first), or it gets "Access is denied" | S3 |
| User `triad-soar` with Hamza's **public** key | LNX-APP01 | one sudoers line: `triad-soar ALL=(root) NOPASSWD: /usr/sbin/iptables` | S4 |
| Fluent Bit agents with the 60 s heartbeat (#110) | DC01, LNX-APP01 | install steps in `lab/collectors/README.md`; Omar installs them, Hamza checks with L5 | L5, L7, L9, P1 |
| `helpdesk01` exists and its password is known | DC01 | normal domain user | S3 |

**Secrets never go through chat.** At the meeting Omar types the OPNsense key and secret, the FortiGate token and the
WinRM password into Hamza's `.env` himself. The SSH private key never leaves Hamza's laptop.

**Also open:** a terminal on Omar's laptop (the attack-runner host, source 10.10.30.50) for S1, S2 and S4.

## During the meeting (about 55 minutes)

```powershell
python scripts/lab/acceptance.py
```

Automatic steps measure by themselves. For the others, Omar does what the prompt says and Hamza types `y`, `n` or `s`
(skip). Re-run one step with `--only S3`, for example.

| Step | What happens | Who acts |
|---|---|---|
| L1, L6 | ping and TCP from the services host to OPNsense, DC01 (5985), LNX-APP01 (22) | script |
| L2, L8 | OPNsense pings the services host; EVE laptop has no IPv4 on Ethernet | Omar, answer y/n |
| L3 | `preflight.py --exercise` (offline check, clock offset) | script |
| L4, L5 | L4: `ping -c1 10.10.99.10` from LNX-APP01 hits the logged LAN -> lab-mgmt block rule (#96), so OPNsense writes a filterlog line (a ping from OPNsense itself is not logged). L5: a `logger` marker from LNX-APP01 must land in `blue.raw_events` and `blue.events`; times measured | Omar makes the line, script waits |
| L7 | cable out **4 minutes**, Omar sends a marker line, cable back: the line must arrive (H-08), and the silence monitor must write **one** `pipeline_silent`, then `pipeline_resumed`, with no per-host event (#110) | both |
| L9 | `Stop-Service fluent-bit` on DC01 for 4 minutes: `source_silent` DC01 with T1562.006, then `source_resumed`, no pipeline event (#110) | Omar on DC01 |
| S1, S2 | OPNsense, then FortiGate, block the attack-runner (10.10.30.50) while it pings DC01; rollback | script runs SOAR, Omar watches the ping |
| S3 | AD disables `helpdesk01`; on DC01 a network logon `net use \\DC01\IPC$ /user:HORUSMART\helpdesk01 *` fails (Kerberos failure 4768 or 4771 on DC01); rollback, it works again. There is no WS01, and a normal user cannot log on to a DC interactively | script, Omar runs `net use` |
| S4 | Linux isolates LNX-APP01; the attack-runner cannot reach it. Lab-mgmt stays open (the adapter keeps `10.10.99.0/24` in both directions, `hosts.py`), so SSH from the services host and the rollback still work; rollback | script, Omar tests from the attack-runner |
| S5 | `block_ip` DC01 with `--execute` must be denied by the guard | script |
| P1 | Fluent Bit CPU and RAM on DC01 during an attack run (the script prints the PowerShell line) | Omar runs it, Hamza types the result |
| R1 | every source seen in this run: raw, normalized, dead letters (must be 0); 2 sample raw lines per source saved | script |

If the run stops after a block (Ctrl+C, an error), the script still sends the rollback for that action before it
stops. Check `blue.soar_actions` afterwards: every `contained` row has a `rolled_back` row with the same action ID.

## Open before the meeting

- **No Kali in EVE-NG** (Dr. Hataba, 2026-12-18). S1, S2 and S4 use the attack-runner on Omar's laptop (10.10.30.50, through the
  host-only adapter and FortiGate port2) as the attacker (D-034). The adapter and EVE Cloud must be built and tested
  before the meeting.
  Running it from the services host (the compose attack-runner) does not count: the source would be 10.10.99.10 (never-block, misses the FortiGate). The 10.10.20.50 ARP leg stays off for every test except the ARP stage; `ping 10.10.20.30` runs with it off, or it never passes the firewalls and leaves no logs.
- L7, L9 and the heartbeat need #110 merged.

## Known limits

- **UDP syslog sent during the cable outage is lost.** OPNsense and FortiGate send syslog over UDP, which has no
  buffering, so their lines from the outage minutes never arrive. Only the Fluent Bit agents on DC01 and LNX-APP01
  keep their lines and resend them (L7 proves this with the marker). This lost window is exactly what
  `pipeline_silent` reports, so the gap is visible in `blue.events` instead of silent.
- **The L7 rehearsal is a stand-in.** It stops blue-api for 20 s and sends UDP syslog to the aggregator on the same
  laptop, so it tests the aggregator's retry, not the agents' retry over a pulled cable. Only the real run proves L7.
- **DRY in a rehearsal** means the SOAR CLI only planned the action. It proves the CLI and the settings, not the
  device.

## Output

- `docs/evidence/blue/<date>_lab-acceptance_services-host.md`: one row per step and the measured numbers.
- `docs/evidence/blue/<date>_lab-acceptance_services-host_lines.txt`: sample raw lines per device (lab data only).
- Every SOAR step is also in `blue.soar_actions` with `requested_by = acceptance-run`.

A PASS that comes from a y/n answer says "seen by a person, not measured" in the evidence. The time for S1 and S2
is from the SOAR command to the device confirming the block. It includes `docker exec`, but not the policy gate or
analyst approval (O-05 is not on `main` yet).
