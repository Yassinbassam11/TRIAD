# LAB_SESSION_RUNBOOK.md: the next lab session, step by step (H-03, H-04, H-05, H-07, H-10)

> Owner: Hamza, with Omar (EVE host). For the session after the 20 Dec link test
> ([evidence](../evidence/lab/H-03/), PR #162). Goal: everything still open in the lab done in one sitting, so the
> reports get their measured numbers and the video gets its lab parts. Each step names who acts and the check that
> says it is done. If a step fails, write down what was seen, skip it, and go on: a skipped step is a line in the
> report, a stuck session is nothing.

Open after 20 Dec: L5 and L7 (no agents yet), L9, S1-S5, P1, the FortiGate, the DC01 check after its hard stop,
and the video's lab parts.

## 0. Before the session (each alone, no cable needed)

**Hamza (services host):**

| # | What | Check |
|---|---|---|
| H0.1 | Download the Fluent Bit Windows zip and the Ubuntu `noble` `.deb`, same version; note both SHA256 (`lab/collectors/README.md`) | two files in `E:\hatabaProjects\lab-images\fluent-bit\` |
| H0.2 | `python scripts/lab/make_lab_certs.py` (lab CA + web certificates for 10.10.99.1 and 10.10.99.2) | `lab/soar/secrets/` has `lab-ca.pem`, two `.crt`, two `.key`; `.env` has `SOAR_CA_BUNDLE=/run/soar/lab-ca.pem` |
| H0.3 | Give Omar the files for the DC01 data CD: `lab/collectors/windows/install_fluent_bit.ps1`, `fluent-bit.conf`, the zip | Omar has them (USB or the cable, not chat) |
| H0.4 | Windows must not hold our ports (it can take new ones at every restart): `netsh interface ipv4 show excludedportrange protocol=tcp`. If 5432, 8002, 8003, 8090 or 5514-5516 is inside a range: LAB_SETUP §10.10 | none of them inside a range, checked after the last restart |
| H0.5 | An empty `lab/soar/secrets/known_hosts` if there is none yet: with `LINUX_SSH_KNOWN_HOSTS` set and no file, `blue-soar` does not start. Empty = every host key is refused | the file exists; the real key comes in step 5 |
| H0.6 | Without the cable, first `$env:PLATFORM_BIND_IP = '127.0.0.1'` in the same terminal (`docs/lab/ACCEPTANCE_RUN.md`). Stack up and rehearse: `docker compose --profile blue --profile grc up -d --build --wait`, then `python scripts/lab/acceptance.py --rehearse` | ends with `0 FAIL`; only L3 may fail without the cable, and only on the clock check (P7), because DC01 is the time server |
| H0.7 | Laptop charged and on its charger for the whole session (on battery it may go to sleep), Ethernet cable; Wi-Fi off only when the session starts | — |

**Omar (EVE laptop):**

| # | What | Check |
|---|---|---|
| O0.1 | DC01 after the hard stop of 20 Dec: boot it, Event Viewer → System for disk or NTDS errors, `dcdiag /q` | `dcdiag /q` prints nothing (no errors) |
| O0.2 | DC01 data CD with the three files from H0.3 (`lab/windows/README.md` §0.1) | drive D: shows them |
| O0.3 | SOAR accounts table in `docs/lab/ACCEPTANCE_RUN.md` (aliases, OPNsense API user, DC01 account, `triad-soar` on LNX-APP01, `helpdesk01`) | each row done or written down as not done |
| O0.4 | FortiGate image in EVE (`fortinet-FGT-v7.4.14`, zip in `lab-images`), node added but **not linked yet**; FortiCloud account ready for the trial | node boots to the login prompt |
| O0.5 | Attack-runner ready (O-02, #153): the three scenarios and the run markers | a dry run prints the run ID |

## 1. Link up (15 min, both)

Same as 20 Dec (`docs/lab/LAB_LINK.md`). Wi-Fi and VPN off on both laptops.

| # | What | Who | Check |
|---|---|---|---|
| 1.1 | Cable in; Hamza `.\lab\services-host\lab_link.ps1 -Check` (as admin) | Hamza | no missing item |
| 1.2 | Clocks: `w32tm /resync` on the services host after DC01 is up | Hamza | `python scripts/preflight.py --exercise` P7 below 2 s |
| 1.3 | EVE lab started: OPNsense, DC01, LNX-APP01 | Omar | each reaches its gateway |
| 1.4 | `python scripts/lab/acceptance.py --only L1`, then `--only L6` | Hamza | PASS |

## 2. OPNsense changes (10 min, Omar types, Hamza checks)

| # | What | Check |
|---|---|---|
| 2.1 | Remote logging: tick **RFC5424** and add the `kernel` application (ARP signal, LAB_TOPOLOGY §3 step 5, #163) | new OPNsense lines are in `blue.events`, not in `blue.dead_letter`; `arp_change` events appear after the ARP stage (step 6) |
| 2.2 | Import `opnsense-mgmt.crt` + `.key` (System → Trust → Certificates), choose it as the web GUI certificate (System → Settings → Administration) | the browser on the services host shows issuer "TRIAD lab CA" at `https://10.10.99.1` |
| 2.3 | OPT3 rule: 10.10.99.2 → 10.10.20.10 UDP 123 (FortiGate NTP), if not there yet (LAB_LINK §3 step 5) | rule listed |

## 3. Fluent Bit agents (20 min) → L5

| # | What | Who | Check |
|---|---|---|---|
| 3.1 | DC01, Administrator PowerShell: `Copy-Item D:\* C:\TRIAD\`, `cd C:\TRIAD`, `.\install_fluent_bit.ps1`; Hamza types the token | Omar, Hamza | ends with `PASS` |
| 3.2 | LNX-APP01: from the services host `scp lab/collectors/linux/install_fluent_bit.sh lab/collectors/linux/fluent-bit.conf <deb> <user>@10.10.20.30:`, then on LNX-APP01 `sudo bash install_fluent_bit.sh install <deb>`; Hamza types the token | Omar, Hamza | ends with `PASS` |
| 3.3 | `python scripts/lab/acceptance.py --only L5` | Hamza | PASS; `/ingest/stats` shows `windows_security`, `sysmon`, `linux_syslog`, `linux_auth`, `auditd` growing |

If apt reports a missing dependency on LNX-APP01: `lab/collectors/README.md` says how (setup-nat once).

## 4. FortiGate (40 min) → S2, second vendor

Full steps: `docs/lab/LAB_TOPOLOGY.md` §5 and `lab/fortigate/README.md` (#165).

| # | What | Check |
|---|---|---|
| 4.1 | Trial activation with port1 on `setup-nat`; `get system status` | licence line written down; then port1 → `lab-mgmt`, `setup-nat` link deleted |
| 4.2 | Paste `lab/fortigate/1-base.cli` (from the services host: `ssh admin@10.10.99.2`); time zone UTC by hand | `diagnose log test` → `fortigate` grows in `/ingest/stats` |
| 4.3 | Re-link with OPNsense and FortiGate stopped: Cloud1 network → `runner-edge`, new bridge `lab-attack`, OPNsense vtnet2 onto it, port2 → `runner-edge`, port3 → `lab-attack` | EVE shell: `brctl show pnet1` lists `eth1` and port2 only |
| 4.4 | Paste `lab/fortigate/2-wire.cli` | from the attack-runner `ping 10.10.20.30` works (10.10.30.1 never answers a ping, OPNsense has no rule for it); Forward Traffic log shows it |
| 4.5 | Paste `lab/fortigate/3-soar-api.cli`; `execute api-user generate-key soar`; Omar or Hamza types the key into `.env` as `FORTIGATE_API_TOKEN`; import `fortigate-mgmt` as `triad-mgmt`, `set admin-server-cert "triad-mgmt"` | the read-only API check in `lab/fortigate/README.md` prints an empty `results` list |

If the trial refuses the virtual wire (4.4), use the fallback in LAB_TOPOLOGY §5 and keep going; S2 is then SKIP.

## 5. Acceptance run (55 min) → L7, L9, S1-S5, P1, R1

First the host key of LNX-APP01 (S4), on the services host in PowerShell, from the repository folder:

```powershell
ssh-keyscan -t ed25519 10.10.20.30 | Out-File -Encoding ascii lab\soar\secrets\known_hosts
ssh-keygen -lf lab\soar\secrets\known_hosts
```

Compare the fingerprint with the one on LNX-APP01's console (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). Do not
use `>`: Windows PowerShell then writes UTF-16, which `blue-soar` cannot read.

Then `docker compose up -d --force-recreate blue-soar`, so it reads the new file and the new `.env` lines, and:

```powershell
python scripts/lab/acceptance.py
```

The step table and who does what: `docs/lab/ACCEPTANCE_RUN.md`. `SOAR_ALLOW_EXECUTE=true` only for this run and the
recording (step 7), `false` again right after. Check afterwards: every `contained` row in `blue.soar_actions` has a
`rolled_back` row with the same action ID.

## 6. Attack runs with markers (30 min, Omar) → G-03, detection, ARP signal

Omar runs the three O-02 scenarios from the attack-runner (leg 2, 10.10.20.50, up only for the ARP stage, D-034).
Each run starts and ends with a `triad_run` marker (#163).

| Check (Hamza) | Where |
|---|---|
| `run_marker` events with `run_start` / `run_end` for every run ID | `blue.events` |
| `arp_change` (T1557.002) during the ARP stage | `blue.events` |
| FortiGate and OPNsense lines for the same run | R1 sample lines file |

## 7. Record the video's lab parts (20 min)

`docs/blue/DEMO_411_HAMZA.md` Part A (topology and logs) and Part B (containment and safety), checklist at its top.
Record the screen only; no token, key or password on screen (`.env` stays closed).

## 8. Close (10 min)

| # | What | Who |
|---|---|---|
| 8.1 | `SOAR_ALLOW_EXECUTE=false` in `.env`, `docker compose up -d --force-recreate blue-soar` | Hamza |
| 8.2 | Remove the OPT3 ICMP test rule (LAB_LINK §3 step 5) | Omar |
| 8.3 | Delete `opnsense-mgmt.key` and `fortigate-mgmt.key` from `lab/soar/secrets/` (imported now) | Hamza |
| 8.4 | Shut down the EVE nodes cleanly (not a hard stop), then save a new `clean-baseline` copy | Omar |
| 8.5 | Commit the evidence files (`docs/evidence/blue/<date>_lab-acceptance_*`, the FortiGate licence line, agent P1 numbers) in one PR | Hamza |

## 9. After the session (Hamza)

- Fill every `TODO(result)` in `docs/blue/REPORT_411_HAMZA.md` from the evidence files.
- Move H-03, H-04, H-05, H-07 and H-10 to their new status in `pm/tasks/30_hamza_blue.yaml` (with the evidence lines),
  then `python scripts/pm/generate.py`.
- Cut the video (DEMO_411_HAMZA.md).

## Time

About 3 h 30 min with both of us. If time runs short, the order of importance is: 3 (agents), 5 (acceptance run),
4 (FortiGate), 6, 7. Steps 4 and 6 can move to a second short session; 3 and 5 should not.
