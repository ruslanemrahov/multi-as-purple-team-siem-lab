#!/usr/bin/env bash
# ==============================================================================
# Kali-Operator: OOB SSH management WITHOUT changing lab egress.
# Target Node: Kali-Operator (eth0: 198.51.100.10 lab, eth1: Cloud0 OOB DHCP)
#
# Goal (confirmed with operator):
#   * ALL egress / traceroute stays on the LAB path:
#       eth0 -> 198.51.100.1 (SafeHaven) -> BGP core -> R-IXP-East -> Cloud0 NAT
#   * Additionally reachable for management over SSH on eth1's OOB DHCP IP.
#
# Why this is a dedicated script (NOT configure_linux_network.sh):
#   configure_linux_network.sh puts the DEFAULT route on the OOB NIC for dual-homed
#   nodes (fast apt/Zeek downloads). Kali-Operator needs the OPPOSITE: default on the
#   LAB NIC. Running that script here would flip egress to OOB.
#
# Reboot landmine this fixes:
#   lab-network-setup.service runs configure_linux_network.sh at boot. Once eth1 is
#   NM-managed and gets a DHCP lease at boot, that script's dual-homed branch deletes
#   the eth0 default and routes egress out OOB. We override the service to run the
#   correct egress-on-eth0 logic instead.
#
# Management return path: operator connects from the 192.168.50.0/24 OOB segment
#   (tunnel sources are SNAT'd into that subnet), so sshd replies use eth1's connected
#   route. No policy-routing table is required; eth1 carries NO default (never-default).
# ==============================================================================
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

UNMANAGED="/etc/NetworkManager/conf.d/99-lab-unmanaged.conf"

# 1) Let NetworkManager manage eth1 (an older configure_linux_network.sh marked
#    eth0;eth1;eth2 all unmanaged). Keep eth0 unmanaged (static, set at boot below).
if [ -f "$UNMANAGED" ]; then
  sed -i 's/interface-name:eth1;//' "$UNMANAGED"
  systemctl reload NetworkManager
  sleep 3
fi
nmcli dev connect eth1 2>/dev/null || true
sleep 2

# 2) eth1 = OOB management only: DHCP, NEVER a default route, never hijack DNS.
ETH1_CON="$(nmcli -t -f NAME,DEVICE con show | awk -F: '$2=="eth1"{print $1; exit}')"
[ -n "$ETH1_CON" ] && nmcli con mod "$ETH1_CON" ipv4.never-default yes ipv4.ignore-auto-dns yes

# 3) Correct boot-time egress script: default stays on lab (eth0).
cat > /usr/local/sbin/op-lab-egress.sh <<'EOF'
#!/usr/bin/env bash
# Kali-Operator: egress stays on lab (eth0 -> 198.51.100.1 -> BGP -> Cloud0 NAT).
# eth1 is NetworkManager-managed (DHCP OOB mgmt, never-default). Idempotent.
set +e
ip link set eth0 up
ip addr replace 198.51.100.10/24 dev eth0
ip route replace default via 198.51.100.1 dev eth0 metric 0
for i in all eth0 eth1; do sysctl -w net.ipv4.conf.$i.rp_filter=2 >/dev/null 2>&1; done
EOF
chmod +x /usr/local/sbin/op-lab-egress.sh

# 4) Make lab-network-setup.service run the correct logic at boot (no OOB flip).
if systemctl list-unit-files | grep -q '^lab-network-setup.service'; then
  mkdir -p /etc/systemd/system/lab-network-setup.service.d
  cat > /etc/systemd/system/lab-network-setup.service.d/override.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/local/sbin/op-lab-egress.sh
EOF
  systemctl daemon-reload
fi

# 5) NetworkManager dispatcher: re-assert lab egress on every NM link/DHCP event
cat > /etc/NetworkManager/dispatcher.d/50-op-lab-egress <<'EOF'
#!/bin/sh
/usr/local/sbin/op-lab-egress.sh
exit 0
EOF
chmod 755 /etc/NetworkManager/dispatcher.d/50-op-lab-egress

# 6) cosmetic: resolve own hostname for sudo
grep -q "$(hostname)" /etc/hosts || echo "127.0.1.1 $(hostname)" >> /etc/hosts

# 7) apply egress now + enable sshd
/usr/local/sbin/op-lab-egress.sh
systemctl enable --now ssh 2>/dev/null || true

echo "[OK] Kali-Operator: egress on lab (eth0), SSH management on eth1 OOB DHCP IP."
echo "--- egress path ---"; ip route get 8.8.8.8 | head -1
echo "--- eth1 OOB mgmt IP ---"; ip -4 -o addr show eth1 | awk '{print $4}'
