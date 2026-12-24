# O-02 attack runner (CNC 411, Omar)

Three multi-stage attacks against the isolated lab, plus benign runs, with one record per run in
`data/datasets/runs.jsonl` (git-ignored) and syslog run markers for the collector. Data for G-03 (Ganna).

| Scenario | Stages (ATT&CK) | From | Target | Logs it should leave |
|---|---|---|---|---|
| `network` | ARP spoofing T1557.002 → DNS tunnelling T1071.004 | 10.10.20.50 | LNX-APP01, OPNsense | OPNsense `arp: … moved from … to …`, Unbound query log, Suricata |
| `ad` | password spraying T1110.003 → Kerberoasting T1558.003 | 10.10.30.50 | DC01 | 4625 / 4624, 4768, 4769 with 0x17 |
| `linux` | sudo abuse T1548.003 → cron persistence T1053.003 | 10.10.30.50 | LNX-APP01 | auth.log sudo, auditd `exec` `cron` `privesc`, syslog CRON |

Only lab addresses: `config.py` refuses any target outside 10.10.10.0/24 and 10.10.20.0/24 (hard-coded).
No passwords in files: the runner asks once at start-up (getpass) and keeps them in memory.

## Where it runs (Dr. Hataba, 17 Dec: no Kali VM; attacks from Docker or the host)

On the host (Omar's laptop, Python 3.12) through two VMware host-only adapters into EVE-NG:

- leg 1, 10.10.30.50 → EVE Cloud → lab-attack (later FortiGate port2). Windows route:
  `route -p add 10.10.0.0 mask 255.255.0.0 10.10.30.1` (no default gateway on this adapter).
- leg 2, 10.10.20.50 → EVE Cloud → lab-internal. Used only by the `network` scenario: the runner **adds** the
  10.10.20.50 address for a network run and **removes** it afterwards (`internal_adapter` names the adapter), so
  AD and Linux traffic always crosses OPNsense from 10.10.30.50. The adapter stays enabled throughout — do NOT
  toggle the NIC driver (Enable/Disable-NetAdapter) while EVE-NG is running, it deadlocks Windows NetCfg/PnP.
  Run the runner from an **elevated** shell (IP change + Npcap).

  **One-time host setup (after a reboot):** VMnet2 enabled, no 10.10.20.x address —
  `Remove-NetIPAddress -InterfaceAlias "VMware Network Adapter VMnet2" -IPAddress 10.10.20.50 -Confirm:$false -EA SilentlyContinue`.

Decision on this placement still needed (proposal sent to Yassin on 18 Dec). The same code can become the compose
`attack-runner` service later (H-14, Hamza).

## Target settings on LNX-APP01 (O-02)

| Setting | Value |
|---|---|
| Low-privilege user | `appuser` (not in `sudo`), SSH password login |
| sudo misconfiguration | `/etc/sudoers.d/appuser`: `appuser ALL=(root) NOPASSWD: /usr/bin/find` |
| cron misconfiguration | `/etc/cron.d/horusmart-backup`: root runs `/opt/horusmart/backup.sh` every minute; script mode 0777 |
| clean copy for reset | `/root/backup.sh.orig` |
| extra audit rule | `/etc/audit/rules.d/triad-o02.rules`: `-w /opt/horusmart/backup.sh -p wa -k cron` |

AD needs nothing new: `helpdesk01` (seasonal password), `svc_sql` / `svc_web` / `svc_backup` (SPN, RC4 allowed)
and lockout off come from `lab/windows/02_dc_populate.ps1`.

## Use

```powershell
cd lab\attack_runner
py -3.12 -m venv .venv; .venv\Scripts\pip install -r requirements.txt
copy config.example.yaml config.yaml          # change only what differs
.venv\Scripts\python -m attack_runner --config config.yaml check
.venv\Scripts\python -m attack_runner --config config.yaml run --scenario ad --kind attack
.venv\Scripts\python -m attack_runner --config config.yaml loop --plan plan.example.yaml
```

Every run: start marker → stages (each timed) → reset (attack runs only) → end marker → `runs.jsonl` line → 30 s gap.
Between two stages the runner waits 65 s, because G-03 labels windows of 60 s and a shorter gap hides the second stage.
A failed run is recorded as `aborted` and the reason is shown on the console; G-03 keeps only `completed` runs.
The lines have the format of `services/ml/ml/runs.py`. Lines written before 23 December have the old format.
A **slow spraying** run (under the rule threshold, for the ML drift test) uses `config.slow-spray.example.yaml`:
`variant: slow-spray` keeps it out of training, `spray_delay: 40` keeps it under 5 accounts in 120 s. It takes ~30 min.

Run IDs: `EXR-<date>-NET01`, `-AD01`, `-LNX01` (attack) and `-BNET01` … (benign), never reused (CONVENTIONS.md).

## Needed from others

- **H-06 (Hamza):** parser rule for the marker line on UDP 5514. The runner sends RFC 5424
  `<133>1 <time> attack-runner triad-runner - - - triad_run start EXR-… <time>`.
- **H-05 / H-06 (Hamza):** ARP signal (the `TODO(Omar)` in REPORT_411_HAMZA.md): OPNsense logs
  `arp: 10.10.20.30 moved from <mac> to <mac> on vtnet1` in its system log. The remote syslog target sends only
  filterlog, suricata and unbound today, so the system/kernel log must be added and parsed.
- **G-03 (Ganna):** a curated copy of runs + exported events goes to `tests/fixtures/lab_runs/` (separate PR).

## Known limits

- During ARP spoofing the laptop does not forward packets, so LNX-APP01 loses its route for about 60 s.
- Windows Defender flags impacket and scapy tools; an exclusion for this folder is the operator's decision.
- Kerberoasting stops at the ticket request; cracking is offline and leaves no log.
