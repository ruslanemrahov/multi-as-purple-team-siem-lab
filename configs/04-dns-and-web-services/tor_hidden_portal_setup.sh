#!/usr/bin/env bash
# ==============================================================================
# Zone 3B (AS65303): Isolated Tor v3 Hidden Service Portal (Tor-Onion-Portal)
# Target Node: Tor-Onion-Portal (198.18.16.12/24, gw 198.18.16.1)
# - Configures declarative Netplan (survives reboot & networkd reloads)
# - Installs Nginx bound strictly to 127.0.0.1:8080 (zero public HTTP port exposed)
# - Configures local Tor v3 HiddenServicePort 80 -> 127.0.0.1:8080 and prints the
#   generated v3 .onion hostname
# ==============================================================================
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)"; exit 1; }

NODE_NAME="Tor-Onion-Portal"
LAB_CIDR="198.18.16.12/24"
LAB_GW="198.18.16.1"

# 1. Hostname, /etc/hosts, APT mirror, and DNS bootstrap
hostnamectl set-hostname "${NODE_NAME}" 2>/dev/null || true
grep -q "${NODE_NAME}" /etc/hosts 2>/dev/null || echo "127.0.1.1 ${NODE_NAME}" >> /etc/hosts
[[ -f /etc/apt/sources.list ]] && sed -i 's/lv\.archive\.ubuntu\.com/archive.ubuntu.com/g' /etc/apt/sources.list
if ! getent hosts archive.ubuntu.com >/dev/null 2>&1; then
  rm -f /etc/resolv.conf
  printf "nameserver 8.8.8.8\nnameserver 1.1.1.1\n" > /etc/resolv.conf
fi

# 2. Declarative Netplan
IF0="$(ip -br l | awk '$1!="lo"{print $1; exit}')"
rm -f /etc/netplan/00-installer-config.yaml /etc/netplan/50-cloud-init.yaml /etc/netplan/99-lab-manual.yaml
cat > /etc/netplan/01-tor-portal.yaml <<EOF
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
chmod 600 /etc/netplan/01-tor-portal.yaml
netplan apply 2>/dev/null || true

# 3. Install Nginx and Tor
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
while fuser /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock >/dev/null 2>&1; do
  echo "[*] Waiting 3s for background dpkg lock..."
  sleep 3
done
apt-get -o DPkg::Lock::Timeout=180 update
DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y nginx tor

# 4. Bind Nginx strictly to 127.0.0.1:8080 (isolated origin)
mkdir -p /var/www/onion-portal
cat > /var/www/onion-portal/index.html <<'EOF'
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Isolated Onion Service</title></head>
<body>
  <h1>Tor-Onion-Portal (AS65303)</h1>
  <p>Localhost-bound Hidden Service Verification Endpoint (127.0.0.1:8080)</p>
</body>
</html>
EOF

cat > /etc/nginx/sites-available/default <<'EOF'
server {
    listen 127.0.0.1:8080 default_server;
    server_name _;
    server_tokens off;
    root /var/www/onion-portal;
    index index.html;
}
EOF

nginx -t
systemctl enable --now nginx
systemctl restart nginx

# 5. Configure Tor v3 Hidden Service -> 127.0.0.1:8080
if ! grep -q "/var/lib/tor/lab_portal/" /etc/tor/torrc; then
  cat >> /etc/tor/torrc <<'EOF'

# Lab v3 Onion Hidden Service (localhost-only origin)
HiddenServiceDir /var/lib/tor/lab_portal/
HiddenServiceVersion 3
HiddenServicePort 80 127.0.0.1:8080
EOF
fi

systemctl enable --now tor
systemctl restart tor

# Wait up to 10s for Tor to generate the v3 .onion keypair
for _ in {1..10}; do
  [[ -f /var/lib/tor/lab_portal/hostname ]] && break
  sleep 1
done

ONION_ADDR="$(cat /var/lib/tor/lab_portal/hostname 2>/dev/null || echo 'generating...')"
echo "---------------------------------------------------------------"
echo "[OK] ${NODE_NAME} configured persistently (${IF0} = ${LAB_CIDR})"
echo "     Origin HTTP: 127.0.0.1:8080 (not exposed on ${LAB_CIDR})"
echo "     v3 .onion:   http://${ONION_ADDR}/"
echo "---------------------------------------------------------------"
