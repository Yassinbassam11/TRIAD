#!/bin/bash
# Run on the EVE-NG VM as root, after the image folders are uploaded to /opt/unetlab/addons/qemu/ (H-03).
# Owner: Hamza. Steps and folder names: docs/lab/EVE_IMAGES.md
#
# For each TRIAD image folder that has only an installer (cdrom.iso), create the empty disk EVE will install
# onto, then fix the file permissions EVE needs. Folders that already have their disk are left as they are.
set -eu

QEMU_DIR=/opt/unetlab/addons/qemu
QEMU_IMG=/opt/qemu/bin/qemu-img

# folder prefix -> disk file name and size (thin disks: they only use what the VM writes)
declare -A DISK=( [opnsense]=virtioa.qcow2 [linux-ubuntu]=virtioa.qcow2 [winserver]=hda.qcow2 )
declare -A SIZE=( [opnsense]=20G [linux-ubuntu]=30G [winserver]=60G )

for prefix in "${!DISK[@]}"; do
    for folder in "$QEMU_DIR"/"$prefix"-*/; do
        [ -d "$folder" ] || continue
        disk="$folder${DISK[$prefix]}"
        if [ -e "$disk" ]; then
            echo "keep    $disk"
        elif [ -e "${folder}cdrom.iso" ]; then
            "$QEMU_IMG" create -f qcow2 "$disk" "${SIZE[$prefix]}"
            echo "created $disk (${SIZE[$prefix]})"
        else
            echo "SKIP    $folder has no cdrom.iso and no disk"
        fi
    done
done

/opt/unetlab/wrappers/unl_wrapper -a fixpermissions
echo "Done. Images in $QEMU_DIR:"
ls -l "$QEMU_DIR"
