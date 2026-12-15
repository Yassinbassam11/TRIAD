# ACCEPTANCE_RUN.md: one command for the cable meeting (H-03, H-05, H-07, H-08)

`scripts/lab/acceptance.py` runs every lab test we need for the report in one go and writes the evidence file. It
fills the `TODO(result)` items of `docs/blue/REPORT_411_HAMZA.md` (sections 2.2, 2.4 and 3.4).

## Before the meeting

**Hamza (services host):**

1. Stack up: `docker compose --profile blue --profile grc up -d --build --wait`.
2. Rehearse: `python scripts/lab/acceptance.py --rehearse` must end with `0 FAIL`.
3. Fill in `.env` yourself (never paste it in chat or in a commit): `OPNSENSE_API_KEY` / `_SECRET`,
   `FORTIGATE_API_TOKEN`, `WINRM_USERNAME` / `_PASSWORD`, `LINUX_SSH_USERNAME` / `_KEY_PATH`, `SOAR_CA_BUNDLE`.
   A step whose adapter is missing is reported as SKIP, not FAIL.
4. Cable and addresses as in `docs/lab/LAB_LINK.md` sections 3 and 4.
5. L7 and L9 need the silence monitor (#110) and the `SILENCE_*` lines in `.env` (see `.env.example`).

**Omar (EVE laptop):** all lab VMs running; Fluent Bit agents on DC01 and LNX-APP01; the `helpdesk01` user can log on
to WS01; a Kali terminal open.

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
| L4, L5 | OPNsense line and a `logger` marker from LNX-APP01 must land in `blue.raw_events` and `blue.events`; times measured | Omar makes the line, script waits |
| L7 | cable out **4 minutes**, Omar sends a marker line, cable back: the line must arrive (H-08), and the silence monitor must write **one** `pipeline_silent`, then `pipeline_resumed`, with no per-host event (#110) | both |
| L9 | `Stop-Service fluent-bit` on DC01 for 4 minutes: `source_silent` DC01 with T1562.006, then `source_resumed`, no pipeline event (#110) | Omar on DC01 |
| S1, S2 | OPNsense, then FortiGate, block Kali (10.10.30.50) while Kali pings DC01; rollback | script runs SOAR, Omar watches the ping |
| S3 | AD disables `helpdesk01`; logon on WS01 fails; rollback | script, Omar logs on |
| S4 | Linux isolates LNX-APP01; Kali cannot reach it, lab-mgmt still can; rollback | script, Omar tests from Kali |
| S5 | `block_ip` DC01 with `--execute` must be denied by the guard | script |
| P1 | Fluent Bit CPU and RAM on DC01 during an attack run (the script prints the PowerShell line) | Omar runs it, Hamza types the result |
| R1 | every source seen in this run: raw, normalized, dead letters (must be 0); 2 sample raw lines per source saved | script |

## Output

- `docs/evidence/blue/<date>_lab-acceptance_services-host.md`: one row per step and the measured numbers.
- `docs/evidence/blue/<date>_lab-acceptance_services-host_lines.txt`: sample raw lines per device (lab data only).
- Every SOAR step is also in `blue.soar_actions` with `requested_by = acceptance-run`.

A PASS that comes from a y/n answer says "seen by a person, not measured" in the evidence. The time for S1 and S2
is from the SOAR command to the device confirming the block. It includes `docker exec`, but not the policy gate or
analyst approval (O-05 is not on `main` yet).
