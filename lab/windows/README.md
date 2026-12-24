# lab/windows — Windows AD domain kit for H-03 (Windows part done by Omar)

Builds the Windows part of the HorusMart enterprise from `docs/lab/LAB_SETUP.md` §5:
domain `horusmart.lab`, `DC01` (Windows Server evaluation) and the optional client `WS01`, Sysmon, and the audit
policy that produces the events Blue detects (list: `docs/lab/EVENT_SOURCES.md`).

> Status: **partly tested** (2026-12-06, EVE-NG on Omar's laptop): `01_dc_prepare.ps1` both stages ran; DC01 is the DC of `horusmart.lab`.
> Scripts 02–07 are **not run yet**. Fix anything that fails and commit the fix.
> No password is stored in these scripts. They prompt at runtime (repo rule: credentials only in `.env`, never in git).

## 0. Before you start

| Item | Value |
|---|---|
| ISOs | Windows Server 2022 or 2025 **evaluation** (required) + Windows 10/11 Enterprise **evaluation** (optional client), from the Microsoft Evaluation Center. Tell Hamza the exact versions |
| DC01 node | QEMU node in EVE-NG on Omar's laptop · 2 vCPU · 4 GB RAM · 1 NIC on **lab-internal** (10.10.20.0/24) |
| WS01 node (optional) | Only if 30+ GB disk is still free after the base lab (H-03). 2 vCPU · 4 GB RAM · 1 NIC on **lab-internal**. Windows 11 needs TPM 2.0 + Secure Boot; check that the EVE-NG node supports it before choosing 11 over 10 |
| Host | Omar's laptop: EVE-NG Community in VMware Workstation (D-022) |
| Files to copy into each VM (no internet inside) | this folder + `Sysmon64.exe` + `sysmonconfig.xml` → `C:\TRIAD\` (how: section 0.1) |
| PowerShell | Run as Administrator. If blocked: `Set-ExecutionPolicy -Scope Process Bypass` |

Install Windows from the ISO **without** a network adapter connected to the internet, then attach the host-only adapter.

### 0.1 Getting the files into DC01 (EVE-NG, tested 2026-12-06)

The DC has no internet, so the files go in as a small data CD:

1. On Windows, put the 8 files of this folder + `Sysmon64.exe` (Sysinternals zip; check
   `Get-AuthenticodeSignature` says Valid) + `sysmonconfig.xml` (SwiftOnSecurity `sysmonconfig-export.xml`) in one folder.
2. `scp -r <folder> root@<EVE-IP>:/root/TRIAD-files`
3. On EVE, after the Windows image is installed and committed (`docs/lab/EVE_IMAGES.md` §3):
   `mkisofs -J -R -V TRIAD -o /opt/unetlab/addons/qemu/winserver-2022/cdrom.iso /root/TRIAD-files`
   then `/opt/unetlab/wrappers/unl_wrapper -a fixpermissions`. EVE 6.2 has `mkisofs` already.
4. Every node from that image now has the files on drive **D:**. Inside DC01: `Copy-Item D:\* C:\TRIAD\`.
   The CD is not bootable, so the node still boots from its disk.

### 0.2 Things that went wrong the first time

- **Run the scripts inside the DC01 console, never on the host.** Check `hostname` first: on the host, script 01
  would change the host's IP and name and reboot it.
- **DC01 needs a connected NIC.** Script 01 looks for an adapter that is *Up*. Connect DC01's first interface to an
  EVE **bridge** network (`lab-internal`, not a Cloud) before running it.
- **Clocks.** The EVE VM came up 2 h fast (local time read as UTC) and DC01 followed it. Check `date -u` on EVE and
  `Get-Date` on DC01 (time zone UTC) against real UTC before any run: Kerberos breaks above 5 min skew and dataset
  labels need < 2 s (LAB_SETUP check P7). If NTP is blocked: `date -u -s "<UTC time>"` + `hwclock --systohc --utc`
  on EVE, `Set-Date "<UTC time>"` on DC01.
- **Shut DC01 down from inside Windows**, not with Stop in EVE (that pulls the power from a DC).
- **No WS01:** the 06 client actions can be done on DC01 itself (`runas` with a wrong password, `klist get …`,
  `notepad`), or from Kali.

## 1. Order of steps

| # | Where | Command | Result |
|---|---|---|---|
| 1 | DC VM | `.\01_dc_prepare.ps1 -Stage Network` | IP 10.10.20.10, UTC, renamed DC01, reboot |
| 2 | DC01 | `.\01_dc_prepare.ps1 -Stage Promote` | AD DS + DNS, forest `horusmart.lab`, reboot |
| 3 | DC01 (as HORUSMART\Administrator) | `.\02_dc_populate.ps1` | OUs, 10 staff, 3 SPN accounts (`svc_sql` weak + RC4-only, 2 strong AES decoys), `helpdesk01`, `da_admin` |
| 4 | DC01 | `.\03_dc_audit_gpo.ps1` | GPO `TRIAD-Audit` (cmd line in 4688, force subcategories, 256 MB log) + auditpol on DC |
| 5 | DC01 | GPMC, Part C below | Advanced audit subcategories inside the GPO (reaches WS01) |
| 6 | Client VM | `.\05_client_join.ps1` | IP 10.10.20.21, UTC, renamed WS01, joined, reboot |
| 7 | DC01 + WS01 | `.\04_sysmon_install.ps1` | Sysmon64 running with the community config |
| 8 | WS01 then DC01 | client actions in `06_verify.ps1` header, then `.\06_verify.ps1` on DC01 | PASS/FAIL per check |
| 9 | EVE-NG | save a `clean-baseline` copy of both nodes | LAB_SETUP rule 6 |
| 10 | DC01 + WS01 | `.\07_export_events.ps1 -Label h03-verify` | JSONL fixtures → `tests/fixtures/windows/` for Hamza (parsers) and Ganna (dataset) |

## How the team uses this lab without logging into it

1. **Live:** Fluent Bit (H-05, Hamza) ships Security + Sysmon events to `blue-api` over lab-mgmt. Nobody needs RDP.
2. **Offline:** `07_export_events.ps1` fixtures let parsers and the dataset start before the network is wired.
3. **Rebuild:** these scripts recreate the domain on any host. Prefer this to passing VM images around.
4. **Evidence:** verify output + screenshots in `docs/evidence/lab/H-03/`.

Omar's laptop (the EVE-NG host) must be present at every integration session and at the demo.

## 2. Part C: advanced audit inside the GPO (GUI, ~3 minutes)

GPMC → Forest → Domains → horusmart.lab → right-click **TRIAD-Audit** → Edit →
Computer Configuration → Policies → Windows Settings → Security Settings → **Advanced Audit Policy Configuration** → Audit Policies:

| Category | Subcategory | Success | Failure |
|---|---|---|---|
| Account Logon | Kerberos Service Ticket Operations | ✔ | ✔ |
| Account Logon | Kerberos Authentication Service | ✔ | ✔ |
| Account Logon | Credential Validation | ✔ | ✔ |
| Logon/Logoff | Logon | ✔ | ✔ |
| Logon/Logoff | Special Logon | ✔ | |
| Account Management | User Account Management | ✔ | ✔ |
| Account Management | Security Group Management | ✔ | |
| Detailed Tracking | Process Creation | ✔ | |

Then on WS01: `gpupdate /force` and `auditpol /get /category:*` to confirm. Screenshot this screen for the 411 report.

## 3. What `06_verify.ps1` proves

| Criterion (pm/tasks) | Proof |
|---|---|
| Failed domain logon creates 4625 or 4771 on the DC | `06_verify.ps1` line 1 PASS |
| Requesting a service ticket creates 4769 | `06_verify.ps1` line 2 PASS (+ shows `TicketEncryptionType`) |
| Sysmon Operational shows process creation (Event ID 1) | `06_verify.ps1` line 3 PASS |
| Baseline saved | `clean-baseline` copy of DC01 (and WS01 if built) |

Save the `06_verify.ps1` output and the GPMC screenshot under `docs/evidence/lab/H-03/`.

## 4. Known traps

- **No WS01 (low disk):** skip steps 6 and the WS01 parts of 7–10. Do the `06_verify.ps1` client actions from Kali instead (one failed domain logon and one service-ticket request), which is what the O-02 Windows scenario does anyway. Run `06_verify.ps1` on DC01 as usual.
- **Lockout policy:** keep the domain lockout threshold at 0, or the spraying scenario (O-02) locks out staff and pollutes the dataset. `02` prints the current value.
- **RC4 (2026 change):** after the CVE-2026-20833 hardening the KDC issues an AES ticket whenever the account has an AES key, **even when the tool requests RC4 only** -- the classic RC4 downgrade no longer works against an AES-capable account (confirmed against this DC on 18 Dec: an RC4-only request to a `0x1C` account still returned `0x12`). So the Kerberoasting target is a genuine **legacy RC4-only account**: the script sets `svc_sql` to `0x04` (RC4 only), so roasting it yields `0x17` -- the signal `WIN-KERB-001` detects -- while `svc_web`/`svc_backup` stay `0x1C` and roast to `0x12` (AES decoys). State this in the 411 report as "a legacy service still allows RC4", a realistic misconfiguration; the AES decoys mean a real multi-SPN roast mixes one `0x17` among `0x12`s.
- **Non-English Windows:** `auditpol` subcategory names are localized. Install the English (US) edition, or switch to the GUID form.
- **Rejected password in 02:** if the domain rejects a password (7+ characters, 3 of upper/lower/digit/symbol, no part of the account name), `02` removes the half-created account and stops. Choose a valid password and run it again; existing users are skipped and keep their passwords.
- **No WS01, client actions on DC01 itself:** this works for `06_verify.ps1` (failed logon shows as 4771 only, no 4625/4776). For an NTLM failed-logon sample, use Kali in O-02.
- **Getting exports out of DC01** (no network to the host, on purpose): shut DC01 down from Windows, then on EVE:
  `modprobe nbd max_part=8; qemu-nbd -r -c /dev/nbd0 /opt/unetlab/tmp/0/<lab-id>/<node-id>/hda.qcow2; mount -o ro /dev/nbd0p2 /mnt/dc01`,
  copy `/mnt/dc01/TRIAD/export/*.jsonl` to `/root/`, then `umount /mnt/dc01; qemu-nbd -d /dev/nbd0` **before** starting DC01 again.
  On the host: `cd <target folder>; scp 'root@<EVE-IP>:/root/dc01-export/*.jsonl' .` (a target ending in `\"` breaks on Windows).
- **Time:** both VMs are set to UTC. Blue's MTTD maths assume it (CONVENTIONS §2).
- **Never-block list:** `da_admin` and `DC01` must be on the policy-gate never-block list (O-05).
