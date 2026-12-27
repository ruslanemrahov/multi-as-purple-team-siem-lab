#!/usr/bin/env bash
# ==============================================================================
# Persistent Linux Network & Routing Setup for Lab Nodes
# Automatically detects eth0/eth1/eth2 or ens3/ens4/ens5 by kernel PCI ifindex!
# Usage:
#   sudo bash configure_linux_network.sh <NODE_NAME>
#   OR:
#   sudo bash configure_linux_network.sh <LAB_IP/24> <LAB_GW>
# ==============================================================================
set -euo pipefail

declare -A NODE_IP=(
  ["Kali-Operator"]="198.51.100.10/24"
  ["Kali-TeamServer"]="198.51.100.11/24"
  ["BPH-WireGuard-Hub"]="198.51.100.12/24"
  ["ORB-Router-T1A"]="203.0.113.10/24"
  ["ORB-Router-T1B"]="203.0.113.11/24"
  ["Tier2-LongHaul-A"]="198.18.14.10/24"
  ["ORB-Router-T2A"]="192.0.2.10/24"
  ["ORB-Router-T2B"]="192.0.2.11/24"
  ["Tier2-Standby-B"]="198.18.16.10/24"
  ["DeadDrop-Web"]="198.18.16.11/24"
  ["Tor-Onion-Portal"]="198.18.16.12/24"
  ["ORB-Home-Exit1"]="198.18.17.10/24"
  ["ORB-Home-Exit2"]="198.18.17.11/24"
  ["Tier1-L4Proxy-1"]="198.18.18.10/24"
  ["Tier1-L4Proxy-2"]="198.18.18.11/24"
  ["FastFlux-DNS"]="198.18.18.12/24"
  ["Phish-Staging"]="198.18.18.13/24"
  ["Zeek-Wazuh-SOC"]="10.10.20.12/24"
)

declare -A NODE_GW=(
  ["Kali-Operator"]="198.51.100.1"
  ["Kali-TeamServer"]="198.51.100.1"
  ["BPH-WireGuard-Hub"]="198.51.100.1"
  ["ORB-Router-T1A"]="203.0.113.1"
  ["ORB-Router-T1B"]="203.0.113.1"
  ["Tier2-LongHaul-A"]="198.18.14.1"
  ["ORB-Router-T2A"]="192.0.2.1"
  ["ORB-Router-T2B"]="192.0.2.1"
  ["Tier2-Standby-B"]="198.18.16.1"
  ["DeadDrop-Web"]="198.18.16.1"
  ["Tor-Onion-Portal"]="198.18.16.1"
  ["ORB-Home-Exit1"]="198.18.17.1"
  ["ORB-Home-Exit2"]="198.18.17.1"
  ["Tier1-L4Proxy-1"]="198.18.18.1"
  ["Tier1-L4Proxy-2"]="198.18.18.1"
  ["FastFlux-DNS"]="198.18.18.1"
  ["Phish-Staging"]="198.18.18.1"
  ["Zeek-Wazuh-SOC"]="10.10.20.1"
)

if [[ $# -eq 1 && -n "${NODE_IP[$1]:-}" ]]; then
  HOST_ROLE="$1"
  LAB_IP="${NODE_IP[$1]}"
  LAB_GW="${NODE_GW[$1]}"
  hostnamectl set-hostname "${HOST_ROLE}" 2>/dev/null || true
  grep -q "${HOST_ROLE}" /etc/hosts 2>/dev/null || echo "127.0.1.1 ${HOST_ROLE}" >> /etc/hosts
elif [[ $# -ge 2 ]]; then
  HOST_ROLE="$(hostname)"
  LAB_IP="$1"
  LAB_GW="$2"
else
  echo "Usage: sudo bash $0 <NODE_NAME> | <LAB_IP/24> <LAB_GW>"
  echo "Known nodes: ${!NODE_IP[*]}"
  exit 1
fi

# Auto-detect QEMU PCI NICs in exact slot order (supports eth0/1/2 AND ens3/4/5)
mapfile -t PHYS_NICS < <(
  for p in /sys/class/net/*; do
    n="$(basename "$p")"
    [[ -e "$p/device" ]] && echo "$(cat "$p/ifindex"):$n"
  done | sort -n | cut -d: -f2
)
IF0="${PHYS_NICS[0]:-eth0}"
IF1="${PHYS_NICS[1]:-}"
IF2="${PHYS_NICS[2]:-}"
echo "[*] Detected NIC mapping: Lab=${IF0} OOB=${IF1:-none} SPAN=${IF2:-none}"

LAB_SUBNET="$(python3 -c "import ipaddress; print(ipaddress.ip_interface('${LAB_IP}').network)")"
LAB_PREFIXES=("100.64.0.0/10" "198.51.100.0/24" "203.0.113.0/24" "192.0.2.0/24" "198.18.0.0/15")
if [[ "${LAB_SUBNET}" == "10.10.20.0/24" ]]; then
  LAB_PREFIXES+=("10.212.134.0/24")
fi

# Neutralize NetworkManager / netplan interference on static/capture lab interfaces
# Keep IF1 (OOB) managed by DHCP so 192.168.50.x dynamic lease never drops
if [[ -d /etc/NetworkManager/conf.d ]]; then
  UNMANAGED_LIST="interface-name:${IF0};interface-name:wg*;interface-name:ppp*"
  [[ -n "${IF2}" ]] && UNMANAGED_LIST="${UNMANAGED_LIST};interface-name:${IF2}"
  cat > /etc/NetworkManager/conf.d/99-lab-unmanaged.conf << EOF
[main]
dns=none
rc-manager=unmanaged

[keyfile]
unmanaged-devices=${UNMANAGED_LIST}
EOF
  if [[ -n "${IF1}" ]]; then
    mkdir -p /etc/NetworkManager/dispatcher.d
    cat > /etc/NetworkManager/dispatcher.d/99-lab-oob-pbr << NMHOOK
#!/usr/bin/env bash
IFACE="\${1:-}"
ACTION="\${2:-}"
if [[ "\${IFACE}" == "${IF1}" && ( "\${ACTION}" == "up" || "\${ACTION}" == "dhcp4-change" ) ]]; then
  OOB_IP="\$(ip -4 -o addr show dev ${IF1} | awk '{print \$4}' | cut -d/ -f1 | head -n1)"
  OOB_GW="\$(echo "\${DHCP4_ROUTERS:-192.168.50.1}" | awk '{print \$1}')"
  if [[ -n "\${OOB_IP}" ]]; then
    ip route replace 192.168.50.0/24 dev ${IF1} scope link src "\${OOB_IP}" table 200
    ip route replace default via "\${OOB_GW:-192.168.50.1}" dev ${IF1} table 200
    while ip rule show | grep -q "lookup 200"; do ip rule del lookup 200 || break; done
    ip rule add from "\${OOB_IP}/32" table 200 priority 100
  fi
fi
NMHOOK
    chmod 755 /etc/NetworkManager/dispatcher.d/99-lab-oob-pbr
  fi
  systemctl reload NetworkManager 2>/dev/null || true
  if command -v nmcli >/dev/null 2>&1; then
    nmcli dev set "${IF0}" managed no 2>/dev/null || true
    [[ -n "${IF2}" ]] && nmcli dev set "${IF2}" managed no 2>/dev/null || true
    if [[ -n "${IF1}" ]]; then
      nmcli dev set "${IF1}" managed yes 2>/dev/null || true
      nmcli dev connect "${IF1}" 2>/dev/null || true
    fi
  fi
fi

if compgen -G "/etc/netplan/*.yaml" >/dev/null 2>&1; then
  mkdir -p /etc/netplan/disabled-by-lab
  for f in /etc/netplan/*.yaml; do
    [[ "$(basename "${f}")" == "99-lab-manual.yaml" ]] && continue
    mv -f "${f}" /etc/netplan/disabled-by-lab/ 2>/dev/null || true
  done
  {
    echo "network:"
    echo "  version: 2"
    echo "  renderer: networkd"
    echo "  ethernets:"
    echo "    ${IF0}:"
    echo "      dhcp4: false"
    echo "      dhcp6: false"
    echo "      optional: true"
    # FIX (2026-12-22): declare the lab IP + routes HERE so systemd-networkd OWNS
    # them. Previously the address/routes were applied only imperatively (ip addr /
    # ip route) while netplan declared ${IF0} address-less. Any later `netplan apply`
    # / networkd reload (even a DHCP event on the OOB NIC) silently flushed the IP
    # and all lab routes, and the restore service runs ONLY at boot -> with no reboot,
    # nothing brought them back (root cause of the Zeek/FastFlux "dig timed out").
    echo "      addresses: [${LAB_IP}]"
    echo "      routes:"
    if [[ -n "${IF1}" ]]; then
      # Dual-homed node: lab subnets via ${IF0}; default stays on the OOB NIC (${IF1}).
      for pfx in "${LAB_PREFIXES[@]}"; do
        [[ "${pfx}" == "${LAB_SUBNET}" ]] && continue
        echo "        - {to: ${pfx}, via: ${LAB_GW}}"
      done
    else
      # Single-NIC in-band node: default route via the lab gateway.
      echo "        - {to: 0.0.0.0/0, via: ${LAB_GW}}"
    fi
    if [[ -n "${IF1}" ]]; then
      echo "    ${IF1}:"
      echo "      dhcp4: true"
      echo "      dhcp6: false"
      echo "      optional: true"
      echo "      dhcp4-overrides:"
      echo "        route-metric: 600"
      echo "        use-dns: false"
    fi
    if [[ -n "${IF2}" ]]; then
      echo "    ${IF2}:"
      echo "      dhcp4: false"
      echo "      dhcp6: false"
      echo "      optional: true"
    fi
  } > /etc/netplan/99-lab-manual.yaml
  # netplan refuses world-readable configs with a warning; 0600 silences it.
  chmod 600 /etc/netplan/99-lab-manual.yaml
  netplan apply 2>/dev/null || true
fi

ip link set "${IF0}" up
if command -v ethtool >/dev/null 2>&1; then
  ethtool -K "${IF0}" tx off tso off gso off gro off 2>/dev/null || true
fi
# netplan/networkd already owns ${LAB_IP} (declared above). Keep an idempotent
# imperative fallback for non-netplan images; `replace` never aborts under `set -e`.
ip addr replace "${LAB_IP}" dev "${IF0}" 2>/dev/null || true

HAS_OOB=0
if [[ -n "${IF1}" ]] && ip link show "${IF1}" >/dev/null 2>&1; then
  ip link set "${IF1}" up
  for _ in 1 2 3 4 5; do
    ip -4 addr show "${IF1}" | grep -q "192.168.50." && break
    sleep 1
  done
  if ! ip -4 addr show "${IF1}" | grep -q "192.168.50."; then
    if command -v dhclient >/dev/null 2>&1; then
      timeout 12 dhclient -1 -v "${IF1}" 2>/dev/null || dhclient "${IF1}" 2>/dev/null || true
    elif command -v dhcpcd >/dev/null 2>&1; then
      dhcpcd -4 "${IF1}" 2>/dev/null || true
    fi
  fi
  if ip -4 addr show "${IF1}" | grep -q "192.168.50."; then
    HAS_OOB=1
  fi
fi

add_lab_route() {
  local cidr="$1"
  if [[ "${cidr}" == "${LAB_SUBNET}" ]]; then
    return 0
  fi
  ip route replace "${cidr}" via "${LAB_GW}" dev "${IF0}"
}

if [[ "${HAS_OOB}" -eq 1 ]]; then
  echo "[+] Dual-homed OOB interface detected on ${IF1} (dynamic DHCP 192.168.50.0/24)"
  # Route all simulated lab networks via IF0, while keeping default (0.0.0.0/0) on IF1 OOB
  # so heavy apt-get / Zeek / Wazuh package downloads run at full host LAN speed instead of FortiGate Eval / IOL rate limits!
  ip route del default via "${LAB_GW}" dev "${IF0}" 2>/dev/null || true
  for pfx in "${LAB_PREFIXES[@]}"; do
    add_lab_route "${pfx}"
  done

  mkdir -p /etc/dhcp/dhclient-exit-hooks.d
  cat > /etc/dhcp/dhclient-exit-hooks.d/99-lab-oob-pbr << HOOKEOF
if [ "\$interface" = "${IF1}" ]; then
  case "\$reason" in
    BOUND|RENEW|REBIND|REBOOT)
      if [ -n "\$new_ip_address" ]; then
        oob_gw="\$(echo "\$new_routers" | awk '{print \$1}')"
        ip route replace 192.168.50.0/24 dev ${IF1} scope link src "\$new_ip_address" table 200
        [ -n "\$oob_gw" ] && ip route replace default via "\$oob_gw" dev ${IF1} table 200
        while ip rule show | grep -q "lookup 200"; do ip rule del lookup 200 || break; done
        ip rule add from "\${new_ip_address}/32" table 200 priority 100
      fi
      ;;
  esac
fi
HOOKEOF
  chmod +x /etc/dhcp/dhclient-exit-hooks.d/99-lab-oob-pbr

  OOB_IP="$(ip -4 -o addr show dev "${IF1}" | awk '{print $4}' | cut -d/ -f1 | head -n1)"
  OOB_GW="$(ip -4 route show dev "${IF1}" | awk '/default/ {print $3; exit}')"
  [[ -z "${OOB_GW}" && -n "${OOB_IP}" ]] && OOB_GW="192.168.50.1"
  if [[ -n "${OOB_IP}" && -n "${OOB_GW}" ]]; then
    ip route replace 192.168.50.0/24 dev "${IF1}" scope link src "${OOB_IP}" table 200
    ip route replace default via "${OOB_GW}" dev "${IF1}" table 200
    while ip rule show | grep -q "lookup 200"; do ip rule del lookup 200 || break; done
    ip rule add from "${OOB_IP}/32" table 200 priority 100
    ip route replace "${MGMT_SUBNET:-192.168.250.0/24}" via "${OOB_GW}" dev "${IF1}"
  fi

  sysctl -w net.ipv4.ip_forward=0 >/dev/null
  sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null
  sysctl -w net.ipv4.conf.default.rp_filter=2 >/dev/null
  sysctl -w "net.ipv4.conf.${IF0}.rp_filter=2" >/dev/null
  sysctl -w "net.ipv4.conf.${IF1}.rp_filter=2" >/dev/null
  cat > /etc/sysctl.d/99-lab-network.conf << EOF
net.ipv4.ip_forward = 0
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.${IF0}.rp_filter = 2
net.ipv4.conf.${IF1}.rp_filter = 2
EOF
else
  echo "[+] Single-NIC In-Band node: default route -> ${LAB_GW} (BGP -> R-IXP-East NAT)"
  ip route replace default via "${LAB_GW}" dev "${IF0}"
  sysctl -w net.ipv4.ip_forward=1 >/dev/null
  cat > /etc/sysctl.d/99-lab-network.conf << 'EOF'
net.ipv4.ip_forward = 1
EOF
fi
sysctl --system >/dev/null 2>&1 || true

# Configure passive SPAN capture port IF2 if present (Zeek-Wazuh-SOC)
if [[ -n "${IF2}" ]] && ip link show "${IF2}" >/dev/null 2>&1; then
  echo "[+] Configuring ${IF2} as passive SPAN capture interface (PROMISC, offloads disabled)"
  ip addr flush dev "${IF2}"
  sysctl -w "net.ipv6.conf.${IF2}.disable_ipv6=1" >/dev/null 2>&1 || true
  ip link set dev "${IF2}" arp off promisc on up
  if command -v ethtool >/dev/null 2>&1; then
    ethtool -K "${IF2}" rx off tx off gro off lro off tso off gso off 2>/dev/null || true
  fi
fi

if command -v iptables >/dev/null 2>&1; then
  iptables -t mangle -C POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
    iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
fi

mkdir -p /etc/dhcp
if [[ -f /etc/apt/sources.list ]]; then
  sed -i 's/lv\.archive\.ubuntu\.com/archive.ubuntu.com/g' /etc/apt/sources.list 2>/dev/null || true
fi
sed -i '/supersede domain-name-servers/d' /etc/dhcp/dhclient.conf 2>/dev/null || true
echo "supersede domain-name-servers 8.8.8.8, 1.1.1.1, 198.18.18.12;" >> /etc/dhcp/dhclient.conf

if systemctl is-active --quiet systemd-resolved 2>/dev/null && command -v resolvectl >/dev/null 2>&1; then
  mkdir -p /etc/systemd/resolved.conf.d
  cat > /etc/systemd/resolved.conf.d/99-lab-dns.conf << 'EOF'
[Resolve]
DNS=8.8.8.8 1.1.1.1
FallbackDNS=9.9.9.9
EOF
  systemctl restart systemd-resolved 2>/dev/null || true
  resolvectl dns "${IF0}" 198.18.18.12 2>/dev/null || true
  resolvectl domain "${IF0}" "~apt" 2>/dev/null || true
  ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
else
  rm -f /etc/resolv.conf
  cat > /etc/resolv.conf << 'EOF'
options timeout:1 attempts:1
nameserver 8.8.8.8
nameserver 1.1.1.1
nameserver 198.18.18.12
EOF
fi

SCRIPT_ABS="$(readlink -f "$0")"
if [[ "${SCRIPT_ABS}" != "/usr/local/sbin/configure_linux_network.sh" ]]; then
  cp -f "${SCRIPT_ABS}" /usr/local/sbin/configure_linux_network.sh
  chmod +x /usr/local/sbin/configure_linux_network.sh
fi
cat > /etc/systemd/system/lab-network-setup.service << EOF
[Unit]
Description=Persistent Lab Network & Policy Routing Setup
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/configure_linux_network.sh ${LAB_IP} ${LAB_GW}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload 2>/dev/null || true
systemctl enable lab-network-setup.service 2>/dev/null || true

echo "[OK] ${HOST_ROLE} (${IF0}=${LAB_IP}, OOB=${IF1:-none}) configured persistently."
ip -4 route show
