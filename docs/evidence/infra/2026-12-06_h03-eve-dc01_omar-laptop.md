# H-03 progress: EVE-NG host and DC01 (Omar's laptop), 5–6 Dec 2026

Recorded by Omar. Facts below were checked on screen during setup; no passwords are recorded here.

## EVE-NG host

| Item | Value |
|---|---|
| Host | Omar's laptop, Windows 11 Pro, 40 GB RAM, 112 GB free on D: before the lab |
| Hypervisor | VMware Workstation 17 Player 17.6.3 (Pro download waiting for Broadcom account approval) |
| EVE-NG | Community 6.2.0-4, installed from `eve-ce-prod-6.2.0-4-full.iso` (not the OVA) |
| EVE VM | 8 vCPU, 16 GB RAM, 100 GB thin disk, "Virtualize Intel VT-x/EPT" on, NAT |
| EVE address | `192.168.253.128` on VMware NAT (only reachable from Omar's laptop) |
| Checks | web UI login (HTML5 console) works; a VPCS node started and its console answered; EVE reaches the internet |

## Host changes needed (lab mode)

- Hyper-V / VBS had to be fully off, or VMware reports "Virtualized Intel VT-x/EPT is not supported":
  `bcdedit /set hypervisorlaunchtype off`, `bcdedit /set vsmlaunchtype off`, Hyper-V, Virtual Machine Platform and
  Windows Hypervisor Platform features disabled, Memory Integrity off, DeviceGuard VBS registry values 0, reboot.
  `msinfo32` then shows "Virtualization-based security: Not enabled".
- Docker Desktop stays installed but cannot start in this mode (WSL2 needs the hypervisor).
- The VMware **VMnet8** host adapter had `192.168.1.15` while the NAT network is `192.168.253.0/24`, so the host
  could not reach EVE. Fixed with a static `192.168.253.1/24` on VMnet8.
- The EVE VM clock was 2 h fast (local time read as UTC). Corrected by hand; DC01 corrected with `Set-Date`.
  See `lab/windows/README.md` §0.2.

## Windows image and DC01

| Step | Result |
|---|---|
| Image folder | `/opt/unetlab/addons/qemu/winserver-2022/` |
| Install | Windows Server 2022 Standard Evaluation (Desktop Experience) on `hda.qcow2` (60 GB thin), no extra drivers |
| Commit | `qemu-img commit hda.qcow2` → image `hda.qcow2` ≈ 10 GB; installer ISO removed |
| Files into the VM | data CD built on EVE with `mkisofs` (lab/windows §0.1) |
| DC01 node | lab `TRIAD-Blue`, 2 vCPU, 4 GB RAM, e0 → bridge network `lab-internal` (no cloud, no internet) |
| `01_dc_prepare.ps1 -Stage Network` | ran; renamed DC01, IP 10.10.20.10, time zone UTC, reboot |
| `01_dc_prepare.ps1 -Stage Promote` | "Operation completed successfully … Success"; forest `horusmart.lab` |

## Not done yet

- `02_dc_populate.ps1`, `03_dc_audit_gpo.ps1`, `04_sysmon_install.ps1`, `06_verify.ps1` (PASS/FAIL), `07_export_events.ps1`.
- Other images (OPNsense, Ubuntu, Kali, FortiGate) — to upload with Hamza.
- `clean-baseline` copy (Player has no snapshots: copy the VM folder while it is off).
- Lab time source: make DC01 the NTP source for Kali and Ubuntu (check P7).
