# H-03 progress: OPNsense and LNX-APP01 built (Omar's laptop), 14 Dec 2026

Recorded by Omar. Follows `2026-12-07_dc01-scripts_omar-laptop.md`. Lab `TRIAD-Blue`, EVE-NG CE 6.2.0-4.
No passwords are recorded here. Times are UTC.

## Images loaded into EVE (from Hamza's USB disk)

| Folder | Content | Check |
|---|---|---|
| `linux-kali-2026.3` | `virtioa.qcow2` (16.6 GB, ready disk) | size matches the USB copy |
| `linux-ubuntu-24.04.5` | `cdrom.iso` (3891 MB) + 30G disk from `add_images.sh` | size matches |
| `opnsense-26.7` | `cdrom.iso` (2004 MB) + 20G disk from `add_images.sh` | size matches |
| `fortinet-FGT-v7.4.14` | `virtioa.qcow2` (108 527 616 bytes) | identical (SHA-256) to `fortios.qcow2` from FortiCloud `FGT_VM64_KVM-v7.4.14.M-build2949-FORTINET.out.kvm.zip`, whose SHA-512 matched the value on the download page |

After each install the ISO was moved to EVE `/root/`, so the nodes boot from their own disk.

## Networks

`lab-attack`, `lab-dmz`, `lab-mgmt` added as bridges next to `lab-internal`. `setup-nat` (Management/Cloud0) was used
for installs and is now connected to nothing; it is kept for the FortiGate trial activation (H-04) and must be deleted
before any exercise.

## OPNsense (1 vCPU, 3 GB)

- Installed 26.7 (UFS), updated to **26.7.11p1** while WAN was linked. Config backup taken before the update.
- Interfaces: WAN vtnet0 (unlinked), LAN vtnet1 10.10.20.1/24, OPT1 vtnet2 10.10.30.1/24, OPT2 vtnet3 10.10.10.1/24,
  OPT3 vtnet4 10.10.99.1/24.
- Pings from the console: 8.8.8.8 (via WAN, before unlinking) 3/3; DC01 10.10.20.10 3/3, about 1 ms.
- Rules as enforced (`pfctl -sr`, after Apply):

| Interface | Rule | Log |
|---|---|---|
| OPT1 (lab-attack) | pass → LAN net; pass → OPT2 net | yes |
| OPT1, LAN, OPT2 | pass TCP/UDP → `collector` port `collector_ports` (5514, 5515, 8090) | no |
| LAN | block → OPT3 net (lab-mgmt), placed above "Default allow LAN to any" | yes |
| OPT3 | none (default deny) | default block is logged |

- Suricata: IDS (PCAP live), LAN + OPT1, all ET Open rulesets downloaded 17:35, syslog alerts + eve syslog output on.
  Memory with 2 GB: 90 %; with 3 GB: about 60-66 %, also after reboots (Suricata status after reboot not checked
  directly).
- Unbound: Log Queries on.
- NTP: server 10.10.20.10 only, iburst. Status "Active Peer", reach 377, delay about 1 ms.
- Remote syslog: UDP 10.10.99.10:5514, applications filterlog, suricata, unbound. The collector does not exist yet.

## DC01 change

ntpd first showed DC01 as "Not Considered" (reach 377, root dispersion too high). Fixed on DC01 with
`LocalClockDispersion = 0` and `w32tm /config /reliable:yes /update`; `w32tm /query /status` then showed stratum 1,
root dispersion 0. Now in `lab/windows/01_dc_prepare.ps1`.

## LNX-APP01 (1 vCPU, 1.5 GB)

- Ubuntu Server 24.04.5 (standard kernel, LVM: `/` 14 GB, `/boot` 2 GB, 14 GB free in the VG), OpenSSH, no snaps,
  hostname `lnx-app01`, admin user `labadmin`. SSH host key checked against the console before the first login.
- `setup_lnx_app01.sh packages` (on NAT) → shut down → e0 moved to `lab-internal` → `configure` → `verify`:

| Check | Result |
|---|---|
| host / IP | `lnx-app01`, `ens3 10.10.20.30/24` |
| time | UTC; chrony `^* 10.10.20.10`, offset about 7 µs |
| auditd | active, 7 rules loaded |
| logs | `audit.log`, `auth.log`, `syslog` written |
| gateway / DC01 | 10.10.20.1 and 10.10.20.10 answer, < 2 ms |
| P3 isolation | `FAIL` while OPNsense WAN was linked; **`PASS: no internet`** after WAN was unlinked and OPNsense restarted |

## Open

- Kali node not built: on hold until the instructor answers about Kali inside EVE (issue #95).
- No collector at 10.10.99.10 and no link from EVE to the services host yet (H-05), so remote logs go nowhere.
- O-02 Linux target settings (low-privilege user, misconfiguration) not applied yet.
- `clean-baseline` copy not taken: the only backup (7 Dec) is older than this work, and C: has about 21 GB free.
