#!/usr/bin/env bash
# ==============================================================================
# Authoritative Lab Zone (.apt) DNS Server Setup (198.18.18.12)
# - Prevents Ubuntu 22.04 systemd-resolved port 53 conflict
# - Configures explicit listen-address & bind-dynamic so dnsmasq 2.91+ answers
#   DNS queries from all routed subnets (disables --local-service drop) and
#   survives ens3's IP appearing/returning after dnsmasq has already started
# ==============================================================================
set -euo pipefail

hostnamectl set-hostname FastFlux-DNS 2>/dev/null || true
grep -q "FastFlux-DNS" /etc/hosts 2>/dev/null || echo "127.0.1.1 FastFlux-DNS" >> /etc/hosts
if [[ -f /etc/apt/sources.list ]]; then
  sed -i 's/lv\.archive\.ubuntu\.com/archive.ubuntu.com/g' /etc/apt/sources.list 2>/dev/null || true
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/../02-network-and-pki/configure_linux_network.sh" ]]; then
  bash "${SCRIPT_DIR}/../02-network-and-pki/configure_linux_network.sh" "198.18.18.12/24" "198.18.18.1"
fi

# Free UDP/TCP port 53 before installing dnsmasq
systemctl disable --now systemd-resolved 2>/dev/null || true
rm -f /etc/resolv.conf
cat > /etc/resolv.conf << 'EOF'
nameserver 8.8.8.8
nameserver 1.1.1.1
EOF

systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
export DEBIAN_FRONTEND=noninteractive
apt-get -o DPkg::Lock::Timeout=180 update
apt-get -o DPkg::Lock::Timeout=180 install -y dnsmasq

# bind-dynamic (NOT bind-interfaces): binds to 198.18.18.12 as it appears/returns,
# so dnsmasq no longer fails at boot if networkd brings ens3's IP up a moment later
# (the FortiGate-side race that left `dig` dead even after the IP came back). The
# explicit listen-address still disables dnsmasq's --local-service remote-subnet drop.
cat > /etc/dnsmasq.d/lab-zones.conf << 'EOF'
no-resolv
listen-address=127.0.0.1,198.18.18.12
bind-dynamic
server=8.8.8.8
server=1.1.1.1
local-ttl=30
address=/cdn.edge-telemetry.apt/198.18.18.10
address=/notes.cloud-sync.apt/198.18.16.11
address=/portal.corp-docs.apt/198.18.18.13
address=/vpn.victim-corp.apt/100.64.17.2
EOF

systemctl enable --now dnsmasq
systemctl restart dnsmasq
echo "[OK] Authoritative .apt DNS server listening on 198.18.18.12:53 for all routed lab subnets."
