#!/bin/bash
# Set up the Ubuntu lab server LNX-APP01 (H-03). Owner: Hamza. Run inside the VM as root.
# Lab plan: docs/lab/LAB_TOPOLOGY.md and docs/lab/LAB_SETUP.md sections 4 and 6.
#
#   sudo bash setup_lnx_app01.sh packages    # 1. only while the VM is on EVE's temporary NAT cloud
#   sudo bash setup_lnx_app01.sh configure   # 2. offline: auditd rules, UTC, time from DC01, lab IP
#   sudo bash setup_lnx_app01.sh verify      # 3. prints what Blue needs; run again after each reboot
#
# The script only adds logging and lab settings. It stores no password.
set -eu

HOSTNAME_LAB=lnx-app01
LAB_IP=10.10.20.30/24
GATEWAY=10.10.20.1      # OPNsense on lab-internal
DNS_SERVER=10.10.20.10  # DC01 (horusmart.lab)
TIME_SERVER=10.10.20.10 # DC01 is the lab time source (preflight P7)
RULES_FILE=/etc/audit/rules.d/triad.rules

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root: sudo bash $0 $*" >&2
    exit 1
fi
if ! grep -q 'VERSION_ID="24.04"' /etc/os-release; then
    echo "This script is for Ubuntu Server 24.04 (the LNX-APP01 image)." >&2
    exit 1
fi

packages() {
    apt-get update
    apt-get install -y auditd audispd-plugins chrony openssh-server
    echo "Packages installed. Now disconnect the NAT cloud in EVE, then run: sudo bash $0 configure"
}

write_audit_rules() {
    # Same rules as docs/lab/LAB_SETUP.md section 6. Keep both in sync.
    cat > "$RULES_FILE" <<'RULES'
## TRIAD lab rules (H-03, SRS M05-03)
-a always,exit -F arch=b64 -S execve -k exec
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /var/spool/cron/ -p wa -k cron
-a always,exit -F arch=b64 -S setuid -S setgid -k privesc
-w /etc/systemd/system/ -p wa -k systemd
-w /usr/lib/systemd/system/ -p wa -k systemd
-a always,exit -F arch=b64 -S connect -F a2=16 -k outbound
-a always,exit -F arch=b64 -S connect -F a2=28 -k outbound
RULES
    augenrules --load
}

write_network() {
    # One static address on lab-internal. The installer's netplan files move to /root/netplan-backup,
    # and cloud-init must not write a DHCP config again at the next boot.
    local nic
    nic=$(ip -o link show | awk -F': ' '$2 != "lo" {print $2; exit}')
    mkdir -p /root/netplan-backup
    mv /etc/netplan/*.yaml /root/netplan-backup/ 2>/dev/null || true
    if [ -d /etc/cloud/cloud.cfg.d ]; then
        echo "network: {config: disabled}" > /etc/cloud/cloud.cfg.d/99-triad-no-network.cfg
    fi
    cat > /etc/netplan/01-triad.yaml <<NETPLAN
network:
  version: 2
  ethernets:
    $nic:
      dhcp4: false
      addresses: [$LAB_IP]
      routes:
        - to: default
          via: $GATEWAY
      nameservers:
        addresses: [$DNS_SERVER]
        search: [horusmart.lab]
NETPLAN
    chmod 600 /etc/netplan/01-triad.yaml
    netplan apply
}

configure() {
    command -v auditctl >/dev/null || { echo "auditd missing: run '$0 packages' first (needs NAT)." >&2; exit 1; }
    hostnamectl set-hostname "$HOSTNAME_LAB"
    timedatectl set-timezone UTC          # all lab logs in UTC (CONVENTIONS.md)
    write_audit_rules
    # Time from DC01 only; no internet pools.
    sed -i 's/^\(pool\|server\) /# &/' /etc/chrony/chrony.conf
    echo "server $TIME_SERVER iburst" > /etc/chrony/conf.d/triad.conf
    systemctl enable --now auditd chrony ssh
    systemctl restart chrony
    write_network
    echo "Configured. Check with: sudo bash $0 verify"
}

verify() {
    echo "== host";     hostnamectl --static; ip -4 -o addr show scope global | awk '{print $2, $4}'
    echo "== time";     timedatectl show -p Timezone --value; chronyc -n sources | tail -n +3
    echo "== auditd";   systemctl is-active auditd; auditctl -l | grep -c -- '-k ' | sed 's/^/rules loaded: /'
    echo "== logs";     ls -l /var/log/auth.log /var/log/syslog /var/log/audit/audit.log
    echo "== isolation (P3: must fail)"
    if ping -c 1 -W 2 8.8.8.8 >/dev/null 2>&1; then echo "FAIL: 8.8.8.8 reachable"; else echo "PASS: no internet"; fi
}

case "${1:-}" in
    packages)  packages ;;
    configure) configure ;;
    verify)    verify ;;
    *) echo "usage: sudo bash $0 packages|configure|verify" >&2; exit 2 ;;
esac
