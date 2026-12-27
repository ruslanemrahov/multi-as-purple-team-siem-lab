#!/usr/bin/env bash
# ==============================================================================
# Zone 1 (AS65301): Isolated Backend Listener & Firewall Lockdown
# Target Node: Kali-TeamServer (eth0: 198.51.100.11, wg0: 10.99.0.11)
# Drops all direct external traffic on eth0 except WireGuard Hub (198.51.100.12)
# and binds an educational HTTP verification API strictly to wg0 (10.99.0.11:8443).
# ==============================================================================
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

# ------------------------------------------------------------------------------
# EGRESS POLICY (2026-12-24): TeamServer egress stays on the LAB like Kali-Operator,
# NOT on OOB. The C2 backend must appear to originate from SafeHaven AS65301
# (eth0 -> 198.51.100.1 -> BGP core -> Cloud0 NAT); OOB eth1 is SSH/management ONLY.
# configure_linux_network.sh puts the default on OOB for dual-homed nodes, so flip it
# back to the lab here and make it persist across reboot (override the boot service).
# Mirrors configs/03-zone1-management/kali_operator_mgmt_setup.sh but for .11.
# ------------------------------------------------------------------------------
TS_LAB_IP="198.51.100.11"; TS_LAB_GW="198.51.100.1"
UNMANAGED="/etc/NetworkManager/conf.d/99-lab-unmanaged.conf"
if [ -f "$UNMANAGED" ]; then
  sed -i 's/interface-name:eth1;//' "$UNMANAGED"
  systemctl reload NetworkManager; sleep 3
fi
# Only (re)connect eth1 if it is NOT already connected — avoids bouncing the OOB SSH
# session this script is often run over (never-default below is stored, applied at boot).
if ! nmcli -t -f DEVICE,STATE dev 2>/dev/null | grep -q '^eth1:connected'; then
  nmcli dev connect eth1 2>/dev/null || true
fi
ETH1_CON="$(nmcli -t -f NAME,DEVICE con show | awk -F: '$2=="eth1"{print $1; exit}')"
[ -n "${ETH1_CON:-}" ] && nmcli con mod "$ETH1_CON" ipv4.never-default yes ipv4.ignore-auto-dns yes
cat > /usr/local/sbin/ts-lab-egress.sh <<EOF
#!/usr/bin/env bash
# Kali-TeamServer: egress on lab (eth0 -> ${TS_LAB_GW} -> BGP -> Cloud0 NAT); eth1 = OOB mgmt only. Idempotent.
set +e
ip link set eth0 up
ip addr replace ${TS_LAB_IP}/24 dev eth0
ip route replace default via ${TS_LAB_GW} dev eth0 metric 0
for i in all eth0 eth1; do sysctl -w net.ipv4.conf.\$i.rp_filter=2 >/dev/null 2>&1; done
EOF
chmod +x /usr/local/sbin/ts-lab-egress.sh
# Standalone boot service (distro-agnostic; does not depend on lab-network-setup.service).
cat > /etc/systemd/system/ts-lab-egress.service <<'EOF'
[Unit]
Description=Kali-TeamServer lab egress (default route on eth0, OOB eth1 is mgmt-only)
After=network-online.target NetworkManager.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ts-lab-egress.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
# If the OOB-flipping boot service exists, neutralize it to run the correct egress instead.
if systemctl list-unit-files | grep -q '^lab-network-setup.service'; then
  mkdir -p /etc/systemd/system/lab-network-setup.service.d
  printf '[Service]\nExecStart=\nExecStart=/usr/local/sbin/ts-lab-egress.sh\n' \
    > /etc/systemd/system/lab-network-setup.service.d/override.conf
fi
systemctl daemon-reload
systemctl enable --now ts-lab-egress.service 2>/dev/null || true

# NetworkManager dispatcher: re-assert lab egress on EVERY NM link event. The oneshot
# boot service alone loses the default route when NM later reconfigures eth0/eth1 (race);
# the dispatcher re-adds it each time NM touches a link, so egress survives reboots/renews.
cat > /etc/NetworkManager/dispatcher.d/50-ts-lab-egress <<'EOF'
#!/bin/sh
/usr/local/sbin/ts-lab-egress.sh
exit 0
EOF
chmod 755 /etc/NetworkManager/dispatcher.d/50-ts-lab-egress

WG_CONF="${1:-}"
if [[ -n "${WG_CONF}" && -f "${WG_CONF}" ]]; then
  mkdir -p /etc/wireguard
  cp -f "${WG_CONF}" /etc/wireguard/wg0.conf
  chmod 600 /etc/wireguard/wg0.conf
  systemctl enable --now wg-quick@wg0 2>/dev/null || wg-quick up wg0
fi

# Strict persistent eth0 firewall: block direct external connections; allow WireGuard Hub + ICMP/established
cat > /usr/local/sbin/lab_backend_firewall.sh << 'FWEOF'
#!/usr/bin/env bash
set -euo pipefail
iptables -F INPUT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i eth1 -j ACCEPT
iptables -A INPUT -i wg0 -s 10.99.0.0/24 -j ACCEPT
iptables -A INPUT -i eth0 -s 198.51.100.0/24 -j ACCEPT
iptables -A INPUT -i eth0 -p icmp -j ACCEPT
iptables -A INPUT -i eth0 -j DROP
FWEOF
chmod +x /usr/local/sbin/lab_backend_firewall.sh
/usr/local/sbin/lab_backend_firewall.sh

cat > /etc/systemd/system/lab-backend-firewall.service << 'EOF'
[Unit]
Description=Persistent eth0 Firewall Lockdown for Lab Backend Server
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/lab_backend_firewall.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now lab-backend-firewall.service 2>/dev/null || true

# Create a benign telemetry verification listener bound strictly to 10.99.0.11:8443
cat > /usr/local/sbin/lab_backend_service.py << 'PYEOF'
#!/usr/bin/env python3
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        payload = {
            "status": "telemetry_ok",
            "backend": "10.99.0.11",
            "path": self.path,
            "forwarded_for": self.headers.get("X-Real-IP", "unknown"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()

if __name__ == "__main__":
    HTTPServer(("10.99.0.11", 8443), Handler).serve_forever()
PYEOF
chmod +x /usr/local/sbin/lab_backend_service.py

cat > /etc/systemd/system/lab-backend.service << 'EOF'
[Unit]
Description=Lab WireGuard-Isolated Backend Verification Service
After=wg-quick@wg0.service
Requires=wg-quick@wg0.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/sbin/lab_backend_service.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now lab-backend.service 2>/dev/null || true
echo "[OK] Backend isolated on wg0 (10.99.0.11:8443); eth0 external inbound blocked."
