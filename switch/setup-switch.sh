#!/usr/bin/env bash
# setup-switch.sh - turn an Ubuntu VM into an 802.1Q "managed switch" for the lab.
#
# One trunk port (tagged VLANs 10,20,30,40) to pfSense, four access ports (one untagged VLAN each),
# and a management IP for the switch itself on VLAN 10, just like a real managed switch.
#
# Usage (on sw01, as root):
#   sudo ./setup-switch.sh --install      # write config, install systemd unit, apply now
#   sudo ./setup-switch.sh --apply        # (re)build the bridge from /etc/lab-switch.conf
#   sudo ./setup-switch.sh --show         # print VLAN membership (screenshot this)
#
# Interface names depend on the VirtualBox NIC slot. Check them with `ip -br link` and compare
# MAC addresses with `New-LabVMs.ps1 -Stage Status` before running --install.
set -euo pipefail

CONF=/etc/lab-switch.conf
UNIT=/etc/systemd/system/lab-switch.service
SELF=/usr/local/sbin/lab-switch

default_conf() {
cat <<'EOF'
# /etc/lab-switch.conf - port map for the lab switch
BRIDGE=switch
TRUNK_PORT=enp0s3          # VirtualBox NIC1 -> lab-trunk -> pfSense em1
TRUNK_VLANS="10 20 30 40"
# access ports: "<interface>:<vlan>"
ACCESS_PORTS="enp0s8:10 enp0s9:20 enp0s10:30 enp0s16:40"
# switch management interface (SVI) on the MGMT VLAN
MGMT_VLAN=10
MGMT_IP=10.10.10.2/24
MGMT_GW=10.10.10.1
EOF
}

need_root() { [[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }; }

apply() {
    # shellcheck source=/dev/null
    source "$CONF"
    local ports=("$TRUNK_PORT") entry
    for entry in $ACCESS_PORTS; do ports+=("${entry%%:*}"); done
    for p in "${ports[@]}"; do
        ip link show "$p" >/dev/null 2>&1 || { echo "Interface $p not found. Edit $CONF." >&2; exit 1; }
    done

    # Start clean so --apply is idempotent.
    ip link del "$BRIDGE" 2>/dev/null || true

    # VLAN-aware bridge. Untagged frames get VLAN 1 by default; we remove VLAN 1 from every
    # port so nothing ever lands in the "default VLAN" (a classic VLAN-hopping precaution).
    ip link add name "$BRIDGE" type bridge vlan_filtering 1 stp_state 0 vlan_default_pvid 0
    ip link set "$BRIDGE" up

    # Trunk port: tagged member of every lab VLAN, no native/untagged VLAN.
    ip link set "$TRUNK_PORT" master "$BRIDGE"
    ip link set "$TRUNK_PORT" up
    for v in $TRUNK_VLANS; do
        bridge vlan add dev "$TRUNK_PORT" vid "$v"
    done

    # Access ports: exactly one VLAN, untagged on egress, PVID for ingress.
    for entry in $ACCESS_PORTS; do
        port=${entry%%:*}; vlan=${entry##*:}
        ip link set "$port" master "$BRIDGE"
        ip link set "$port" up
        bridge vlan add dev "$port" vid "$vlan" pvid untagged
    done

    # Switch management interface: the bridge itself joins MGMT VLAN (tagged, "self").
    bridge vlan add dev "$BRIDGE" vid "$MGMT_VLAN" self
    ip link add link "$BRIDGE" name "$BRIDGE.$MGMT_VLAN" type vlan id "$MGMT_VLAN"
    ip addr add "$MGMT_IP" dev "$BRIDGE.$MGMT_VLAN"
    ip link set "$BRIDGE.$MGMT_VLAN" up
    ip route replace default via "$MGMT_GW"
    echo "[+] Switch '$BRIDGE' is up."
    show
}

show() {
    # shellcheck source=/dev/null
    source "$CONF"
    echo "=== Port VLAN membership (PVID = access VLAN, Egress Untagged = access port) ==="
    bridge vlan show
    echo
    echo "=== Links ==="
    ip -br link show master "$BRIDGE"
    ip -br addr show dev "$BRIDGE.$MGMT_VLAN" 2>/dev/null || true
}

do_install() {
    need_root
    [[ -f $CONF ]] || { default_conf > "$CONF"; echo "[+] Wrote $CONF (edit interface names if needed)"; }
    install -m 0755 "$0" "$SELF"

    # The cloned base image has a DHCP netplan config for NIC1. On a switch that port is a
    # trunk and must have no IP, so retire the netplan files (backed up, not deleted).
    mkdir -p /root/netplan-backup
    shopt -s nullglob
    for f in /etc/netplan/*.yaml; do mv "$f" /root/netplan-backup/; echo "[i] moved $f to /root/netplan-backup/"; done
    shopt -u nullglob
    # Stop cloud-init from regenerating a netplan config on the next boot.
    mkdir -p /etc/cloud/cloud.cfg.d
    echo 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
    netplan apply 2>/dev/null || true

    # DNS for the switch itself (systemd-resolved): use pfSense on MGMT.
    mkdir -p /etc/systemd/resolved.conf.d
    printf '[Resolve]\nDNS=10.10.10.1\n' > /etc/systemd/resolved.conf.d/lab.conf
    systemctl restart systemd-resolved || true

    cat > "$UNIT" <<EOF
[Unit]
Description=Lab 802.1Q switch (VLAN-aware Linux bridge)
After=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$SELF --apply

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable lab-switch.service
    apply
}

case "${1:-}" in
    --install) do_install ;;
    --apply)   need_root; apply ;;
    --show)    show ;;
    *) sed -n '2,15p' "$0"; exit 1 ;;
esac
