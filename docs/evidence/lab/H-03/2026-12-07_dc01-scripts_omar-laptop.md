# H-03 progress: DC01 scripts 02–07 and clean baseline (Omar's laptop), 7 Dec 2026

Recorded by Omar. Follows `docs/evidence/infra/2026-12-06_h03-eve-dc01_omar-laptop.md`. No passwords are recorded here.

## Clocks (checked before the run)

| Host | Reading | Real UTC |
|---|---|---|
| EVE-NG (`date -u`) | 10:28:54 UTC | ~10:29 UTC |
| DC01 (`Get-Date`, zone `UTC`) | 10:43:20 | ~10:43 UTC |

## Scripts on DC01 (`lab/windows`)

| Step | Result |
|---|---|
| `02_dc_populate.ps1` | 5 OUs; 10 staff users, `svc_sql` / `svc_web` / `svc_backup` (SPN + `msDS-SupportedEncryptionTypes` 0x1C), `helpdesk01`, `da_admin`; "Lockout threshold = 0" |
| `03_dc_audit_gpo.ps1` | GPO `TRIAD-Audit` linked to `DC=horusmart,DC=lab`; 8 advanced audit subcategories on. Part C (GPMC) skipped: no WS01 |
| `04_sysmon_install.ps1` | Sysmon v15.22, SwiftOnSecurity `sysmonconfig-export.xml` (schema 4.50), service `Sysmon64` Running |
| Client actions | done on DC01 itself (no WS01): failed `net use \\DC01\IPC$` as `helpdesk01` with a wrong password, `klist get MSSQLSvc/lnx-app01.horusmart.lab:1433`, `notepad` |
| `06_verify.ps1` | **4 × PASS**: failed logon (4771), service ticket (4769, `TicketEncryptionType = 0x12`), Sysmon Event ID 1, 4688 with command line. Screenshot: `2026-12-07_06-verify_dc01.png` |
| `07_export_events.ps1 -Label h03-verify` | 335 Security + 18 Sysmon events → `tests/fixtures/windows/` |

## Fixtures (`tests/fixtures/windows/`)

| File | Events by ID |
|---|---|
| `DC01_h03-verify_security.jsonl` | 4624 ×111, 4672 ×111, 4688 ×26, 4720 ×18, 4722 ×17, 4738 ×41, 4728 ×1, 4768 ×3, 4769 ×6, 4771 ×1 |
| `DC01_h03-verify_sysmon.jsonl` | 1 ×7, 22 ×11 |

- Synthetic lab data only. The only password-like text is the deliberately wrong test password in the `net use`
  command line (4688 / Sysmon 1).
- 4720 appears 18 times, not 15: the 30-minute window also holds accounts from an earlier failed run of script 02
  that were deleted before the clean run (see below; 4726 is not in the export list).
- The failed logon on the DC itself produced only 4771 (Kerberos). There is **no 4625 / 4776 (NTLM) sample yet**;
  the O-02 runs from Kali should add one.

## Problems and fixes

- **Rejected passwords left broken accounts.** When the domain rejected a password (complexity), `New-ADUser` left a
  disabled account without a password, and the next run printed "skip … (exists)". Fixed by deleting all users in
  `OU=HorusMart` and running 02 again. `02_dc_populate.ps1` now removes a half-created account and stops with a clear
  message (this PR).
- **Getting files out of DC01** (no network to the host, on purpose): shut DC01 down, then on EVE
  `qemu-nbd -r -c /dev/nbd0 <node overlay>/hda.qcow2`, `mount -o ro /dev/nbd0p2 /mnt/dc01`, copy
  `TRIAD/export/*.jsonl`, `umount` + `qemu-nbd -d /dev/nbd0`, then `scp` to the laptop. Steps in `lab/windows/README.md`.
- The EVE HTML5 console clipboard did not work; commands were typed.

## Baseline

- `clean-baseline`: copy of the whole EVE VM folder while off → `D:\VMs\EVE-CE_backup_2026-12-07_h03`
  (33.0 GB, robocopy 17 files, 0 failed). Player has no snapshots.

## Still open for H-03

- Other images (OPNsense, Ubuntu, Kali, FortiGate) — with Hamza. DC01 as NTP source for the lab (P7).
