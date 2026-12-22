#!/usr/bin/env bash
# Fluent Bit agent on LNX-APP01 (H-05). Owner: Hamza.
#
# Copy three files into one folder on LNX-APP01, from the services host over the cable (SSH to 10.10.20.30 is open
# from 10.10.99.10, LAB_LINK.md section 3):
#   scp install_fluent_bit.sh fluent-bit.conf fluent-bit_<version>_amd64.deb <user>@10.10.20.30:
# Then on LNX-APP01:
#   sudo bash install_fluent_bit.sh install fluent-bit_<version>_amd64.deb   # offline, from the .deb
#   sudo bash install_fluent_bit.sh install                                   # only on setup-nat: from packages.fluentbit.io
#   sudo bash install_fluent_bit.sh verify
#
# The ingest token is asked for (nothing is shown) and kept in /etc/default/fluent-bit, readable by root only.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
CONF=/etc/fluent-bit/fluent-bit.conf
ENV_FILE=/etc/default/fluent-bit
DROPIN=/etc/systemd/system/fluent-bit.service.d/triad.conf
BIN=/opt/fluent-bit/bin/fluent-bit
COLLECTOR=10.10.99.10
PORT=8090

need_root() { [ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }; }

install_package() {
    if [ -n "${1:-}" ]; then
        apt-get install -y "$(realpath "$1")"   # a path, so apt does not look it up as a package name
    else
        echo "No .deb given: installing from packages.fluentbit.io (needs internet, setup-nat only)."
        install -d -m 0755 /usr/share/keyrings
        curl -fsSL https://packages.fluentbit.io/fluentbit.key | gpg --dearmor -o /usr/share/keyrings/fluentbit-keyring.gpg
        codename=$(. /etc/os-release && echo "$VERSION_CODENAME")
        echo "deb [signed-by=/usr/share/keyrings/fluentbit-keyring.gpg] https://packages.fluentbit.io/ubuntu/$codename $codename main" \
            > /etc/apt/sources.list.d/fluent-bit.list
        apt-get update
        apt-get install -y fluent-bit
    fi
}

ask_token() {
    local token
    read -rsp "INGEST_TOKEN (from the services host's .env, not shown): " token; echo
    [ -n "$token" ] || { echo "empty token" >&2; exit 1; }
    ( umask 077; printf 'INGEST_TOKEN=%s\n' "$token" > "$ENV_FILE" )
}

do_install() {
    need_root
    [ -f "$HERE/fluent-bit.conf" ] || { echo "fluent-bit.conf must be next to this script" >&2; exit 1; }
    command -v auditctl >/dev/null || echo "WARN: auditd missing, audit.log will be empty (setup_lnx_app01.sh packages)"
    [ -x "$BIN" ] || install_package "${1:-}"
    [ -f "$CONF" ] && [ ! -f "$CONF.package" ] && cp "$CONF" "$CONF.package"
    install -m 0644 "$HERE/fluent-bit.conf" "$CONF"
    install -d -m 0750 /var/lib/fluent-bit        # tail read positions (DB lines in the config)
    ask_token
    # Our own start line and token file, whatever the package's unit file has; restart if it ever stops (H-08).
    install -d "$(dirname "$DROPIN")"
    cat > "$DROPIN" <<EOF
[Service]
EnvironmentFile=$ENV_FILE
ExecStart=
ExecStart=$BIN -c $CONF
Restart=always
RestartSec=5
EOF
    "$BIN" -c "$CONF" --dry-run >/dev/null || { echo "config check failed" >&2; exit 1; }
    systemctl daemon-reload
    systemctl enable --now fluent-bit
    systemctl restart fluent-bit
    do_verify
}

do_verify() {
    local fail=0
    echo "== service";   systemctl is-active fluent-bit || fail=1
    echo "== token";     [ -s "$ENV_FILE" ] && stat -c '%a %U %n' "$ENV_FILE" || { echo "missing $ENV_FILE"; fail=1; }
    echo "== inputs";    ls -l /var/log/auth.log /var/log/syslog /var/log/audit/audit.log || fail=1
    echo "== collector"
    if timeout 3 bash -c "exec 3<>/dev/tcp/$COLLECTOR/$PORT" 2>/dev/null; then
        echo "TCP $COLLECTOR:$PORT open"
    else
        echo "TCP $COLLECTOR:$PORT closed: OPNsense LAN rule, lab_link.ps1 -Apply or blue-api down"; fail=1
    fi
    echo "== last agent lines (errors would show here)"
    journalctl -u fluent-bit -n 8 --no-pager -o cat || true
    marker="triad-agent-check $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    logger "$marker"
    echo "== sent: '$marker'. On the services host /ingest/stats must show linux_syslog growing (LAB_LINK.md L5)."
    [ "$fail" -eq 0 ] && echo "PASS" || { echo "FAIL"; exit 1; }
}

case "${1:-}" in
    install) do_install "${2:-}" ;;
    verify)  do_verify ;;
    *) echo "usage: sudo bash $0 install [fluent-bit_<version>_amd64.deb] | verify" >&2; exit 2 ;;
esac
