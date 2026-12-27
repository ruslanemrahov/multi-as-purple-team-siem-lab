#!/usr/bin/env bash
# ==============================================================================
# Zone 3B (AS65303): Standby L7 TLS/JA3 Reverse-Proxy Node Setup (Tier2-Standby-B)
# Target Node: Tier2-Standby-B (198.18.16.10/24, gw 198.18.16.1, wg0: 10.99.0.22)
# - Configures declarative Netplan (survives reboot & networkd reloads)
# - Installs WireGuard & runtime libs and brings up wg0 (tier2b-wg0.conf)
# - Installs pre-built nginx 1.31.9 (JA3/JA4 + PROXY protocol) binary & TLS certs
# - Activates tier2_ja3_redirector.sh in enforce + proxy mode
#
# Usage:
#   sudo bash tier2_standby_deploy.sh <WG0_CONF> <NGINX_BIN> <FULLCHAIN_PEM> <PRIVKEY_PEM> <REDIRECTOR_SH>
# ==============================================================================
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)"; exit 1; }

WG_CONF="${1:-}"
NGINX_BIN="${2:-}"
CERT_SRC="${3:-}"
KEY_SRC="${4:-}"
REDIR_SH="${5:-}"

for f in "${WG_CONF}" "${NGINX_BIN}" "${CERT_SRC}" "${KEY_SRC}" "${REDIR_SH}"; do
  if [[ -z "${f}" || ! -f "${f}" ]]; then
    echo "[ERROR] Missing required file: ${f:-<empty>}" >&2
    echo "Usage: sudo bash $0 <tier2b-wg0.conf> <nginx-bin> <fullchain.pem> <privkey.pem> <tier2_ja3_redirector.sh>" >&2
    exit 1
  fi
done

NODE_NAME="Tier2-Standby-B"
LAB_CIDR="198.18.16.10/24"
LAB_GW="198.18.16.1"

# 1. Hostname, /etc/hosts, APT mirror, DNS bootstrap
hostnamectl set-hostname "${NODE_NAME}" 2>/dev/null || true
grep -q "${NODE_NAME}" /etc/hosts 2>/dev/null || echo "127.0.1.1 ${NODE_NAME}" >> /etc/hosts
[[ -f /etc/apt/sources.list ]] && sed -i 's/lv\.archive\.ubuntu\.com/archive.ubuntu.com/g' /etc/apt/sources.list
if ! getent hosts archive.ubuntu.com >/dev/null 2>&1; then
  rm -f /etc/resolv.conf
  printf "nameserver 8.8.8.8\nnameserver 1.1.1.1\n" > /etc/resolv.conf
fi

# 2. Declarative Netplan
IF0="$(ip -br l | awk '$1!="lo" && $1!~"^wg"{print $1; exit}')"
rm -f /etc/netplan/00-installer-config.yaml /etc/netplan/50-cloud-init.yaml /etc/netplan/99-lab-manual.yaml
cat > /etc/netplan/01-tier2b.yaml <<EOF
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
chmod 600 /etc/netplan/01-tier2b.yaml
netplan apply 2>/dev/null || true

# 3. Install WireGuard and Nginx runtime libraries
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
while fuser /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock >/dev/null 2>&1; do
  echo "[*] Waiting 3s for background dpkg lock..."
  sleep 3
done
apt-get -o DPkg::Lock::Timeout=180 update
DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y wireguard wireguard-tools libpcre3 zlib1g

# 4. Activate WireGuard wg0 (10.99.0.22/24 -> Hub 198.51.100.12:51820)
mkdir -p /etc/wireguard
install -m 600 "${WG_CONF}" /etc/wireguard/wg0.conf
systemctl enable --now wg-quick@wg0

# 5. Install pre-built custom nginx 1.31.9 binary, TLS certs & Windows JA3 allowlist
mkdir -p /etc/nginx/certs /etc/nginx/conf.d /var/log/nginx
install -m 755 "${NGINX_BIN}" /usr/sbin/nginx
install -m 644 "${CERT_SRC}"  /etc/nginx/certs/c2.crt
install -m 600 "${KEY_SRC}"   /etc/nginx/certs/c2.key

cat > /etc/nginx/ja3-allowlist.conf <<'EOF'
"925c7b6a3db2a8808ac065e0ce3b8ffb" 1;
EOF

# 6. Apply L7 JA3 redirector configuration in enforce + proxy mode
bash "${REDIR_SH}" enforce proxy
echo "[OK] ${NODE_NAME} (${LAB_CIDR}, wg0=$(ip -4 -br addr show wg0 | awk '{print $3}')) READY."
