#!/usr/bin/env bash
# =============================================================================
# Tier1-L4Proxy-1  —  L4 SNI-passthrough C2 redirector  (front line)
# Node: Tier1-L4Proxy-1 (eth0/ens3: 198.18.18.10, gw 198.18.18.1, Frontline-VPS)
#
# Role (matches guide Flow B, front hop):
#   implant ──TLS──▶ [Tier1 :443]
#     ├ ssl_preread ON  → reads ONLY the SNI from the TLS ClientHello
#     ├ does NOT terminate TLS (NO private key here → client JA3 stays intact)
#     └ proxy_pass the whole TCP stream to Tier2 (198.18.14.10:443) over the lab
#       "internet" (BGP core). WG is NOT used on Tier1 — only Tier2→Sliver uses wg0.
#
# PROXY protocol (second arg) — MUST match Tier2's mode:
#   plain  = proxy_pass without proxy_protocol   (use while Tier2 is 'plain')
#   proxy  = proxy_protocol on                   (flip Tier2 to proxy_protocol
#            simultaneously: tier2_ja3_redirector.sh <learn|enforce> proxy, which
#            adds set_real_ip_from 198.18.18.10). If Tier1 sends PROXY to a plain
#            Tier2 (or vice-versa) the TLS stream corrupts — keep the two in sync.
#
# Usage on Tier1 (as root):
#   sudo bash tier1_l4_passthrough.sh plain     # first bring-up / test
#   sudo bash tier1_l4_passthrough.sh proxy     # once Tier2 is in proxy mode
# =============================================================================
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }

PP="${1:-plain}"                       # plain | proxy
NODE_NAME="${2:-Tier1-L4Proxy-1}"      # Tier1-L4Proxy-1 (.10) | Tier1-L4Proxy-2 (.11)
case "$PP" in plain|proxy) ;; *) echo "arg1: plain|proxy"; exit 1;; esac
case "$NODE_NAME" in
  Tier1-L4Proxy-1) LAB_IP="198.18.18.10" ;;
  Tier1-L4Proxy-2) LAB_IP="198.18.18.11" ;;
  *) echo "arg2: Tier1-L4Proxy-1|Tier1-L4Proxy-2"; exit 1 ;;
esac

LAB_CIDR="${LAB_IP}/24"; LAB_GW="198.18.18.1"
TIER2="198.18.14.10:443"               # upstream = Tier2 long-haul redirector
C2_SNI="cdn.edge-telemetry.apt"        # canonical C2 domain (FastFlux + Tier2 cert)

# -------- 0. Hostname, Ubuntu mirror & DNS bootstrap -------------------------
hostnamectl set-hostname "${NODE_NAME}" 2>/dev/null || true
grep -q "${NODE_NAME}" /etc/hosts || echo "127.0.1.1 ${NODE_NAME}" >> /etc/hosts
if [ -f /etc/apt/sources.list ]; then
  sed -i 's/lv\.archive\.ubuntu\.com/archive.ubuntu.com/g' /etc/apt/sources.list
fi
if ! getent hosts archive.ubuntu.com >/dev/null 2>&1; then
  rm -f /etc/resolv.conf
  printf "nameserver 8.8.8.8\nnameserver 1.1.1.1\n" > /etc/resolv.conf
fi

# -------- 1. Persistent network (declarative netplan; survives reboot) -------
# Single-homed node: lab IP + default via lab gateway, DNS 8.8.8.8. Imperative-only
# config is wiped by any netplan/networkd reload (see configs/02 netplan lesson).
IF0="$(ip -o -4 route show to default 2>/dev/null | awk '{print $5; exit}')"
IF0="${IF0:-$(ip -br l | awk '$1!="lo"{print $1; exit}')}"
cat > /etc/netplan/01-tier1.yaml <<EOF
network:
  version: 2
  ethernets:
    ${IF0}:
      dhcp4: no
      addresses: [${LAB_CIDR}]
      routes:
        - to: default
          via: ${LAB_GW}
      nameservers:
        addresses: [8.8.8.8]
EOF
chmod 600 /etc/netplan/01-tier1.yaml
netplan apply 2>/dev/null || true

# -------- 2. nginx with stream + ssl_preread (Ubuntu loads stream dynamically)
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
if ! command -v nginx >/dev/null 2>&1 || [ ! -f /usr/lib/nginx/modules/ngx_stream_module.so ]; then
  apt-get -o DPkg::Lock::Timeout=180 update
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y nginx-full libnginx-mod-stream
fi

# -------- 3. L4 stream config -------------------------------------------------
PP_LINE=""
[ "$PP" = "proxy" ] && PP_LINE="proxy_protocol on;"

cat > /etc/nginx/nginx.conf <<EOF
include /etc/nginx/modules-enabled/*.conf;
user  www-data;
worker_processes  auto;
error_log  /var/log/nginx/error.log warn;
pid        /run/nginx.pid;
events { worker_connections 1024; }

# Tier1 is pure L4 — no http{} block. Stream passthrough only.
stream {
    log_format l4 '\$remote_addr [\$time_iso8601] sni="\$ssl_preread_server_name" '
                  '-> \$upstream_addr \$protocol \$status \$bytes_sent/\$bytes_received';
    access_log /var/log/nginx/stream.log l4;

    # Route by SNI (read without decrypting). Known C2 SNI → Tier2; everything
    # else also → Tier2 for now (swap 'default' to a decoy/DROP later if wanted).
    map \$ssl_preread_server_name \$c2_upstream {
        ${C2_SNI}   ${TIER2};
        default     ${TIER2};
    }

    server {
        listen 443;
        ssl_preread on;            # read SNI from ClientHello, do NOT terminate TLS
        proxy_pass  \$c2_upstream;  # forward the raw TCP stream to Tier2
        ${PP_LINE}                 # prepend PROXY protocol header (real client IP) when 'proxy'
        proxy_connect_timeout 10s;
        proxy_timeout 300s;
    }
}
EOF

mkdir -p /var/log/nginx
nginx -t
systemctl enable --now nginx
systemctl restart nginx

echo "---------------------------------------------------------------"
echo "[+] Tier1 L4 passthrough LIVE"
echo "    listen:          0.0.0.0:443 (ssl_preread, no TLS termination)"
echo "    proxy_protocol:  $PP   (must match Tier2 mode)"
echo "    upstream (Tier2):$TIER2"
echo "    C2 SNI:          $C2_SNI"
echo "    stream log:      /var/log/nginx/stream.log"
echo "---------------------------------------------------------------"
