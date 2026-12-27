#!/usr/bin/env bash
# ==============================================================================
# Zone 1 (AS65301): Operator Workstation Multi-Hop Proxy & Split-Route VPN Helper
# Target Node: Kali-Operator (eth0: 198.51.100.10, wg0: 10.99.0.10, eth1: OOB DHCP)
# Configures ProxyChains multi-hop SOCKS5 path across the 3 transit relay routers
# and provides a safe split-route SSL-VPN wrapper that never drops OOB eth1 SSH.
# ==============================================================================
set -euo pipefail

# Ensure required client tools exist on the workstation
MISSING_PKGS=()
command -v wg-quick >/dev/null 2>&1     || MISSING_PKGS+=(wireguard-tools)
command -v proxychains4 >/dev/null 2>&1 || MISSING_PKGS+=(proxychains4)
command -v openfortivpn >/dev/null 2>&1 || MISSING_PKGS+=(openfortivpn)
command -v socat >/dev/null 2>&1        || MISSING_PKGS+=(socat)
if [[ "${#MISSING_PKGS[@]}" -gt 0 ]]; then
  apt-get -o DPkg::Lock::Timeout=180 update
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y "${MISSING_PKGS[@]}"
fi

WG_CONF="${1:-}"
if [[ -n "${WG_CONF}" && -f "${WG_CONF}" ]]; then
  mkdir -p /etc/wireguard
  cp -f "${WG_CONF}" /etc/wireguard/wg0.conf
  chmod 600 /etc/wireguard/wg0.conf
  systemctl enable --now wg-quick@wg0 2>/dev/null || wg-quick up wg0
fi

# Configure ProxyChains4 for multi-hop relay testing:
# Kali-Operator (10.99.0.10) -> ORB-T1A (10.99.0.31:1080) -> ORB-T2A (192.0.2.10:1080) -> ORB-Home-Exit1 (198.18.17.10:1080)
if [[ -f /etc/proxychains4.conf ]]; then
  cp -f /etc/proxychains4.conf /etc/proxychains4.conf.bak
fi
cat > /etc/proxychains4.conf << 'EOF'
strict_chain
proxy_dns
remote_dns_subnet 224
tcp_read_time_out 15000
tcp_connect_time_out 8000

[ProxyList]
socks5 10.99.0.31 1080
socks5 192.0.2.10 1080
socks5 198.18.17.10 1080
EOF

# Prepare persistent OpenSSL SECLEVEL=0 + TLSv1 config for FortiGate-VM Eval TLS 1.0 compatibility
if [[ -f /etc/ssl/openssl.cnf ]]; then
  cp -f /etc/ssl/openssl.cnf /etc/ssl/openssl-fortivpn.cnf
  sed -i 's/MinProtocol = .*/MinProtocol = TLSv1/g; s/SECLEVEL=[0-9]/SECLEVEL=0/g' /etc/ssl/openssl-fortivpn.cnf
  if ! grep -q "SECLEVEL=" /etc/ssl/openssl-fortivpn.cnf; then
    cat >> /etc/ssl/openssl-fortivpn.cnf << 'SSLEOF'

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
MinProtocol = TLSv1
CipherString = DEFAULT:@SECLEVEL=0
SSLEOF
  fi
fi

# Automatic pppd hook: fires the exact moment ppp0 authenticates and comes UP (zero race conditions)
mkdir -p /etc/ppp/ip-up.d
cat > /etc/ppp/ip-up.d/99-labvpn-splitroute << 'PPPEOF'
#!/usr/bin/env bash
IFACE="${PPP_IFACE:-${1:-}}"
PARAM="${PPP_IPPARAM:-${6:-}}"
if [[ "${PARAM}" == "labvpn" && -n "${IFACE}" ]]; then
  ip link set dev "${IFACE}" mtu 1300
  ip route replace 10.10.20.0/24 dev "${IFACE}"
  logger -t labvpn "Configured split-tunnel route 10.10.20.0/24 via ${IFACE} (MTU 1300)"
fi
PPPEOF
chmod +x /etc/ppp/ip-up.d/99-labvpn-splitroute

# Safe foreground split-route FortiGate SSL-VPN launcher (interactive stdin preserved; auto-detects cert pin)
cat > /usr/local/bin/start_split_sslvpn.sh << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
TARGET_GW="${1:-127.0.0.1:10443}"
VPN_USER="${2:-vpn.contractor}"
REMOTE_FGT="${3:-100.64.17.2:443}"

export OPENSSL_CONF="/etc/ssl/openssl-fortivpn.cnf"

# Auto-start local TCP relay through ProxyChains if using default 127.0.0.1:10443
if [[ "${TARGET_GW}" == "127.0.0.1:10443" ]] && ! ss -tln | grep -q '127\.0\.0\.1:10443'; then
  echo "[*] Starting background local relay 127.0.0.1:10443 -> ${REMOTE_FGT} ..."
  setsid proxychains4 -q socat TCP-LISTEN:10443,bind=127.0.0.1,reuseaddr,fork "TCP:${REMOTE_FGT}" </dev/null >/var/log/vpn-relay.log 2>&1 &
  sleep 1
fi

echo "[*] Probing server certificate SHA256 digest on ${TARGET_GW} ..."
CERT_PIN="$(echo | openssl s_client -connect "${TARGET_GW}" 2>/dev/null \
  | openssl x509 -outform DER 2>/dev/null | sha256sum | awk '{print $1}' || true)"

EXTRA_ARGS=()
EMPTY_SHA256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
if [[ -n "${CERT_PIN}" && "${#CERT_PIN}" -eq 64 && "${CERT_PIN}" != "${EMPTY_SHA256}" ]]; then
  echo "[+] Detected server certificate pin: ${CERT_PIN}"
  EXTRA_ARGS+=(--trusted-cert "${CERT_PIN}")
fi

echo "[*] Starting openfortivpn in foreground (--min-tls=1.0 for FortiGate-VM Eval; ppp-up hook adds 10.10.20.0/24 MTU 1300)..."
exec openfortivpn "${TARGET_GW}" -u "${VPN_USER}" --min-tls=1.0 --cipher-list="DEFAULT:@SECLEVEL=0" --no-routes --no-dns --pppd-ipparam="labvpn" "${EXTRA_ARGS[@]}"
EOF
chmod +x /usr/local/bin/start_split_sslvpn.sh

echo "[OK] Workstation multi-hop proxychains4.conf, ppp-up hook & /usr/local/bin/start_split_sslvpn.sh ready."
