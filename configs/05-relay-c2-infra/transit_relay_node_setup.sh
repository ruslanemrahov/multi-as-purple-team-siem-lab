#!/usr/bin/env bash
# ==============================================================================
# Multi-Hop Transit Relay Node Setup (Declarative Netplan + SOCKS5 + WireGuard)
# Supported Nodes:
#   - ORB-Router-T1A   (203.0.113.10/24, gw 203.0.113.1, optional wg0 10.99.0.31)
#   - ORB-Router-T1B   (203.0.113.11/24, gw 203.0.113.1)
#   - ORB-Router-T2A   (192.0.2.10/24,   gw 192.0.2.1)
#   - ORB-Router-T2B   (192.0.2.11/24,   gw 192.0.2.1)
#   - ORB-Home-Exit1   (198.18.17.10/24, gw 198.18.17.1)
#   - ORB-Home-Exit2   (198.18.17.11/24, gw 198.18.17.1)
#
# Usage:
#   sudo bash transit_relay_node_setup.sh <NODE_NAME> [PATH_TO_WG0_CONF]
# ==============================================================================
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)"; exit 1; }

NODE_NAME="${1:-}"
WG_CONF="${2:-}"

declare -A RELAY_IP=(
  ["ORB-Router-T1A"]="203.0.113.10/24"
  ["ORB-Router-T1B"]="203.0.113.11/24"
  ["ORB-Router-T2A"]="192.0.2.10/24"
  ["ORB-Router-T2B"]="192.0.2.11/24"
  ["ORB-Home-Exit1"]="198.18.17.10/24"
  ["ORB-Home-Exit2"]="198.18.17.11/24"
)

declare -A RELAY_GW=(
  ["ORB-Router-T1A"]="203.0.113.1"
  ["ORB-Router-T1B"]="203.0.113.1"
  ["ORB-Router-T2A"]="192.0.2.1"
  ["ORB-Router-T2B"]="192.0.2.1"
  ["ORB-Home-Exit1"]="198.18.17.1"
  ["ORB-Home-Exit2"]="198.18.17.1"
)

if [[ -z "${NODE_NAME}" || -z "${RELAY_IP[${NODE_NAME}]:-}" ]]; then
  echo "Usage: sudo bash $0 <ORB-Router-T1A|ORB-Router-T2A|ORB-Home-Exit1|...> [wg0.conf]"
  exit 1
fi

LAB_CIDR="${RELAY_IP[${NODE_NAME}]}"
LAB_GW="${RELAY_GW[${NODE_NAME}]}"

# 1. Hostname, /etc/hosts, APT mirror, and bootstrap DNS
hostnamectl set-hostname "${NODE_NAME}" 2>/dev/null || true
grep -q "${NODE_NAME}" /etc/hosts 2>/dev/null || echo "127.0.1.1 ${NODE_NAME}" >> /etc/hosts
if [[ -f /etc/apt/sources.list ]]; then
  sed -i 's/lv\.archive\.ubuntu\.com/archive.ubuntu.com/g' /etc/apt/sources.list
fi
if ! getent hosts archive.ubuntu.com >/dev/null 2>&1; then
  rm -f /etc/resolv.conf
  printf "nameserver 8.8.8.8\nnameserver 1.1.1.1\n" > /etc/resolv.conf
fi

# 2. Declarative Netplan (single-NIC transit node; survives reboot & networkd reloads)
IF0="$(ip -br l | awk '$1!="lo" && $1!~"^wg"{print $1; exit}')"
rm -f /etc/netplan/00-installer-config.yaml /etc/netplan/50-cloud-init.yaml /etc/netplan/99-lab-manual.yaml
cat > /etc/netplan/01-transit-relay.yaml <<EOF
network:
  version: 2
  ethernets:
    ${IF0}:
      dhcp4: false
      addresses: [${LAB_CIDR}]
      routes:
        - to: default
          via: ${LAB_GW}
      nameservers:
        addresses: [8.8.8.8, 1.1.1.1]
EOF
chmod 600 /etc/netplan/01-transit-relay.yaml
netplan apply 2>/dev/null || true
ethtool -K "${IF0}" tx off rx off tso off gso off gro off 2>/dev/null || true

# 3. Install lightweight SOCKS5 daemon (microsocks) + optional WireGuard
# Prevent Ubuntu background unattended-upgrades / apt-daily.service (--download-only) from holding lock
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
systemctl stop apt-daily.service apt-daily-upgrade.service 2>/dev/null || true
pkill -f "unattended-upgrade --download-only" 2>/dev/null || true
while fuser /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock >/dev/null 2>&1; do
  echo "[*] Waiting 3s for background Ubuntu unattended-upgrades to release dpkg lock..."
  sleep 3
done

PKGS=(microsocks)
if [[ -n "${WG_CONF}" ]]; then
  PKGS+=(wireguard wireguard-tools)
fi
apt-get -o DPkg::Lock::Timeout=180 update
DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y "${PKGS[@]}"

# 4. Optional WireGuard peer activation (e.g., ORB-Router-T1A -> 10.99.0.31/24)
if [[ -n "${WG_CONF}" ]]; then
  if [[ ! -f "${WG_CONF}" ]]; then
    echo "[ERROR] WireGuard config file not found: ${WG_CONF}" >&2
    exit 1
  fi
  mkdir -p /etc/wireguard
  install -m 600 "${WG_CONF}" /etc/wireguard/wg0.conf
  systemctl enable --now wg-quick@wg0
fi

# 5. Persistent systemd SOCKS5 relay service on TCP/1080
cat > /etc/systemd/system/transit-socks5.service <<'EOF'
[Unit]
Description=Lightweight Transit SOCKS5 Relay (TCP/1080)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/microsocks -i 0.0.0.0 -p 1080
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now transit-socks5.service
systemctl restart transit-socks5.service

echo "---------------------------------------------------------------"
echo "[OK] ${NODE_NAME} configured persistently"
echo "     Interface: ${IF0} = ${LAB_CIDR} (gw ${LAB_GW})"
if [[ -n "${WG_CONF}" ]]; then
  echo "     WireGuard: $(ip -4 -br addr show wg0 2>/dev/null | awk '{print $3}')"
fi
echo "     SOCKS5:    0.0.0.0:1080 ($(systemctl is-active transit-socks5.service))"
echo "---------------------------------------------------------------"
