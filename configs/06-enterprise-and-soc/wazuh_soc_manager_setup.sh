#!/usr/bin/env bash
# ==============================================================================
# Zeek-Wazuh-SOC (10.10.20.12): As-Built Wazuh Manager + UDP/515 FortiGate Syslog
# - Expands Ubuntu LVM root volume if free space exists in ubuntu-vg (19G -> 38G)
# - Installs wazuh-manager 4.x (lightweight manager without heavy Java indexer)
# - Configures direct FortiGate remote syslog ingestion on UDP/515 (avoids
#   conflict with Ubuntu rsyslogd on UDP/514)
# - Installs custom SOC correlation rules (100510 & 100511) using native static
#   <dstip>/<srcip> CIDR tags and validates with wazuh-analysisd -t
# - Sets up ~/win-share (:8080) HTTP staging service for CorpLAN Windows hosts
# ==============================================================================
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)"; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -f /etc/apt/sources.list ]]; then
  sed -i 's/lv\.archive\.ubuntu\.com/archive.ubuntu.com/g' /etc/apt/sources.list
fi

# 1. Expand root LV if unallocated space exists in ubuntu-vg (prevents wazuh-db full disk)
if command -v vgs >/dev/null 2>&1 && [[ -b /dev/ubuntu-vg/ubuntu-lv ]]; then
  VFREE="$(vgs --noheadings -o vg_free --units m ubuntu-vg 2>/dev/null | tr -dc '0-9.' | cut -d. -f1 || echo 0)"
  if [[ "${VFREE:-0}" -gt 512 ]]; then
    echo "[*] Expanding /dev/ubuntu-vg/ubuntu-lv (+100%FREE)..."
    lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv || true
    resize2fs /dev/ubuntu-vg/ubuntu-lv || true
  fi
fi

# 2. Install Wazuh Manager 4.x
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
if [[ ! -x /var/ossec/bin/wazuh-control ]]; then
  apt-get -o DPkg::Lock::Timeout=180 update
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y curl gnupg apt-transport-https
  curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
    > /etc/apt/sources.list.d/wazuh.list
  apt-get -o DPkg::Lock::Timeout=180 update
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y wazuh-manager
fi

# 3. Configure direct FortiGate syslog listener on UDP/515 (from 10.10.20.1)
if ! grep -q "<port>515</port>" /var/ossec/etc/ossec.conf; then
  sed -i '/<\/ossec_config>/i \  <remote>\n    <connection>syslog</connection>\n    <port>515</port>\n    <protocol>udp</protocol>\n    <allowed-ips>10.10.20.1</allowed-ips>\n  </remote>' /var/ossec/etc/ossec.conf
fi

# 4. Install custom SOC FortiGate telemetry rules (100510 & 100511)
if [[ -f "${SCRIPT_DIR}/lab_fortigate_rules.xml" ]]; then
  install -o root -g wazuh -m 640 "${SCRIPT_DIR}/lab_fortigate_rules.xml" /var/ossec/etc/rules/lab_fortigate_rules.xml
else
  cat > /var/ossec/etc/rules/lab_fortigate_rules.xml <<'EOF'
<group name="local,fortigate,soc_lab,">
  <rule id="100510" level="6">
    <if_sid>81618</if_sid>
    <dstip>198.18.0.0/15</dstip>
    <description>SOC Lab: CorpLAN outbound session to monitored external edge ($(srcip) -> $(dstip):$(dstport))</description>
  </rule>
  <rule id="100511" level="7">
    <if_sid>81618</if_sid>
    <srcip>10.212.134.0/24</srcip>
    <description>SOC Lab: Routed SSL-VPN tunnel traffic to CorpLAN ($(srcip) -> $(dstip):$(dstport))</description>
  </rule>
  <rule id="100512" level="10">
    <if_sid>60106,92657</if_sid>
    <field name="win.eventdata.ipAddress">^10\.212\.134\.</field>
    <description>SOC CRITICAL: Contractor SSL-VPN pool ($(win.eventdata.ipAddress)) authenticated to AD as internal user $(win.eventdata.targetUserName) from $(win.eventdata.workstationName)</description>
    <mitre>
      <id>T1078.002</id>
    </mitre>
  </rule>
</group>
EOF
  chown root:wazuh /var/ossec/etc/rules/lab_fortigate_rules.xml
  chmod 640 /var/ossec/etc/rules/lab_fortigate_rules.xml
fi

/var/ossec/bin/wazuh-analysisd -t
systemctl enable --now wazuh-manager
systemctl restart wazuh-manager

# 5. Internal CorpLAN file-staging HTTP server (:8080) for Root CA / Windows scripts
SHARE_USER="${SUDO_USER:-user}"
SHARE_DIR="/home/${SHARE_USER}/win-share"
mkdir -p "${SHARE_DIR}"
chown -R "${SHARE_USER}:${SHARE_USER}" "${SHARE_DIR}" 2>/dev/null || true

cat > /etc/systemd/system/winshare.service <<EOF
[Unit]
Description=CorpLAN Internal HTTP File Share (:8080)
After=network-online.target

[Service]
Type=simple
User=${SHARE_USER}
WorkingDirectory=${SHARE_DIR}
ExecStart=/usr/bin/python3 -m http.server 8080 --bind 10.10.20.12
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now winshare.service

echo "[OK] Wazuh Manager active (UDP/515 FortiGate syslog + Rules 100510/100511) & winshare (:8080) ready."
