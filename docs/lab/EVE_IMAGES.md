# EVE-NG images (H-03)

> Owner: Hamza, with Omar (EVE host). Image list and sizes: `TRIAD_Final_Plan.md` section 6.3. Lab rules and IP
> plan: [LAB_SETUP.md](LAB_SETUP.md).

EVE-NG runs in VMware on Omar's laptop. Its web page is on VMware's NAT network, so only Omar's laptop can reach it.
Copy the image folders to Omar's laptop (USB disk), then upload them from there.

## 1. Image folders

EVE finds an image by its folder name (exact lowercase prefix) and disk file name.

| EVE folder | Files to upload | Source | Disk EVE uses |
|---|---|---|---|
| `opnsense-26.7` | `cdrom.iso` | OPNsense 26.7 DVD ISO (checksum checked) | `virtioa.qcow2`, created by `add_images.sh` |
| `linux-ubuntu-24.04.5` | `cdrom.iso` | Ubuntu Server 24.04.5 live server ISO (checksum checked) | `virtioa.qcow2`, created by `add_images.sh` |
| `linux-kali-2026.3` | `virtioa.qcow2` | Kali 2026.3 QEMU image (checksum checked), ready to boot | itself |
| `winserver-2022` | `cdrom.iso` | Omar's Windows Server 2022 Evaluation ISO | `hda.qcow2`, created by `add_images.sh` |
| `fortinet-FGT-v<ver>` | `virtioa.qcow2` | FortiGate-VM **KVM** build from support.fortinet.com (FortiCloud account) | itself (H-04) |

FortiGate: EVE needs the KVM build (`FGT_VM64_KVM`, file `fortios.qcow2` renamed to `virtioa.qcow2`). The VMware
build (`FGT_VM64`, `.ovf` + `.vmdk`) is made for VMware/ESXi; keep it only as a fallback.

## 2. Upload (from Omar's laptop)

1. WinSCP → SFTP to the EVE address, user `root` (Omar types the password).
2. Copy each folder from section 1 into `/opt/unetlab/addons/qemu/`.
3. Copy `lab/eve/add_images.sh` to `/root/`, then in the EVE shell:

   ```bash
   bash /root/add_images.sh
   ```

   It creates the empty install disks and runs `fixpermissions`.

## 3. Install from an ISO (OPNsense, Ubuntu, Windows Server)

1. In a test lab, add the node, start it and install from the CD as usual.
2. Shut the VM down from inside, then save the installed disk as the image. Find the node's folder (lab UUID in the
   lab's properties, node ID on the node):

   ```bash
   cd /opt/unetlab/tmp/0/<lab-uuid>/<node-id>/
   /opt/qemu/bin/qemu-img commit virtioa.qcow2     # hda.qcow2 for Windows
   rm /opt/unetlab/addons/qemu/<folder>/cdrom.iso  # new nodes then boot from the installed disk
   ```

3. Delete the test node, then build the real lab from the image.

Windows Server: with the disk named `hda.qcow2` (IDE), Setup finds the disk without extra drivers (tested
2026-12-06, Server 2022). EVE's how-to uses `virtioa`, which needs the VirtIO drivers. Choose
**Standard Evaluation (Desktop Experience)**. Getting files into a Windows node: `lab/windows/README.md` §0.1.

## 4. Before any exercise

- No lab node is connected to a NAT or bridged cloud (LAB_SETUP.md rule 1). Only the FortiGate is connected once, to
  activate its trial, and then disconnected.
- Snapshot each VM as `clean-baseline` (rule 6).
