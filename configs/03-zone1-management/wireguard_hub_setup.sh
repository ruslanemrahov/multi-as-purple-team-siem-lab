#!/usr/bin/env bash
# ==============================================================================
# Zone 1 (AS65301): WireGuard Mesh Concentrator Setup (BPH-WireGuard-Hub .12)
# Generates hub + peer WireGuard configs (MTU 1400) for:
#   - Hub (BPH-WireGuard-Hub):   10.99.0.1/24  (Underlay: 198.51.100.12:51820)
#   - Workstation (Kali-Op):     10.99.0.10/32 (Underlay: 198.51.100.10)
#   - Backend Server (TeamSrv):  10.99.0.11/32 (Underlay: 198.51.100.11)
#   - Tier2-LongHaul-A (AS2):    10.99.0.21/32 (Underlay: 198.18.14.10)
#   - Tier2-Standby-B  (AS3):    10.99.0.22/32 (Underlay: 198.18.16.10)
#   - ORB-Router-T1A   (AS2):    10.99.0.31/32 (Underlay: 203.0.113.10)
# ==============================================================================
set -euo pipefail

OUT_WG="${1:-/etc/wireguard/mesh-export}"
mkdir -p "${OUT_WG}"
umask 077

if ! command -v wg >/dev/null 2>&1; then
  apt-get update && apt-get install -y wireguard wireguard-tools
fi

gen_pair() {
  local name="$1"
  wg genkey | tee "${OUT_WG}/${name}.key" | wg pubkey > "${OUT_WG}/${name}.pub"
}

for peer in hub operator backend tier2a tier2b orbt1a; do
  gen_pair "${peer}"
done

HUB_KEY="$(cat "${OUT_WG}/hub.key")"
HUB_PUB="$(cat "${OUT_WG}/hub.pub")"

cat > /etc/wireguard/wg0.conf << EOF
[Interface]
Address = 10.99.0.1/24
ListenPort = 51820
MTU = 1400
PrivateKey = ${HUB_KEY}
PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
PostDown = iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true

# Kali-Operator
[Peer]
PublicKey = $(cat "${OUT_WG}/operator.pub")
AllowedIPs = 10.99.0.10/32

# Kali-TeamServer (Backend App Listener)
[Peer]
PublicKey = $(cat "${OUT_WG}/backend.pub")
AllowedIPs = 10.99.0.11/32

# Tier2-LongHaul-A (AS65302)
[Peer]
PublicKey = $(cat "${OUT_WG}/tier2a.pub")
AllowedIPs = 10.99.0.21/32

# Tier2-Standby-B (AS65303)
[Peer]
PublicKey = $(cat "${OUT_WG}/tier2b.pub")
AllowedIPs = 10.99.0.22/32

# ORB-Router-T1A (AS65302 Entry Relay)
[Peer]
PublicKey = $(cat "${OUT_WG}/orbt1a.pub")
AllowedIPs = 10.99.0.31/32
EOF

make_peer_cfg() {
  local name="$1"
  local ip="$2"
  cat > "${OUT_WG}/${name}-wg0.conf" << EOF
[Interface]
Address = ${ip}/24
MTU = 1400
PrivateKey = $(cat "${OUT_WG}/${name}.key")

[Peer]
PublicKey = ${HUB_PUB}
Endpoint = 198.51.100.12:51820
AllowedIPs = 10.99.0.0/24
PersistentKeepalive = 20
EOF
}

make_peer_cfg "operator" "10.99.0.10"
make_peer_cfg "backend"  "10.99.0.11"
make_peer_cfg "tier2a"   "10.99.0.21"
make_peer_cfg "tier2b"   "10.99.0.22"
make_peer_cfg "orbt1a"   "10.99.0.31"

systemctl enable --now wg-quick@wg0 2>/dev/null || wg-quick up wg0 || true
echo "[OK] WireGuard Hub active on 10.99.0.1/24. Peer configs exported to: ${OUT_WG}/"
ls -la "${OUT_WG}"/*-wg0.conf
