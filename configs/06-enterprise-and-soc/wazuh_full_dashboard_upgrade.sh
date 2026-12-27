#!/usr/bin/env bash
# ==============================================================================
# Wazuh 4.14 Full SIEM Upgrade (Indexer + Manager + Filebeat + Web Dashboard)
# Target Node: Zeek-Wazuh-SOC (10.10.20.12 / OOB DHCP 192.168.50.x)
# Recommended VM Specs before running: 4 vCPU, 8192–10240 MB RAM
#
# Preserves all existing SOC configuration across official All-in-One install:
#   - Enrolled Windows agent keys (/var/ossec/etc/client.keys + queue/rids)
#   - Custom SIEM rules (/var/ossec/etc/rules/lab_fortigate_rules.xml)
#   - FortiGate UDP/515 remote syslog listener in /var/ossec/etc/ossec.conf
#   - Historical alerts (/var/ossec/logs/alerts/alerts.json) for Dashboard ingest
# ==============================================================================
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)"; exit 1; }

BACKUP_DIR="/root/wazuh-preserve-$(date +%Y%m%d-%H%M%S)"
WORK_DIR="/root/wazuh-aio-4.14"
mkdir -p "${BACKUP_DIR}/rids" "${WORK_DIR}"

echo "[*] 1/5 Freeing APT cache & verifying disk/RAM..."
apt-get clean || true
journalctl --vacuum-size=50M >/dev/null 2>&1 || true
if command -v vgs >/dev/null 2>&1 && [[ -b /dev/ubuntu-vg/ubuntu-lv ]]; then
  VFREE="$(vgs --noheadings -o vg_free --units m ubuntu-vg 2>/dev/null | tr -dc '0-9.' | cut -d. -f1 || echo 0)"
  if [[ "${VFREE:-0}" -gt 512 ]]; then
    lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv || true
    resize2fs /dev/ubuntu-vg/ubuntu-lv || true
  fi
fi
df -h /
free -h

echo "[*] 2/5 Backing up enrolled agents, custom rules, and historical alerts to ${BACKUP_DIR} ..."
if [[ -f /var/ossec/etc/client.keys ]]; then
  cp -a /var/ossec/etc/client.keys "${BACKUP_DIR}/client.keys"
fi
if [[ -d /var/ossec/queue/rids ]]; then
  cp -a /var/ossec/queue/rids/. "${BACKUP_DIR}/rids/" 2>/dev/null || true
fi
if [[ -f /var/ossec/etc/rules/lab_fortigate_rules.xml ]]; then
  cp -a /var/ossec/etc/rules/lab_fortigate_rules.xml "${BACKUP_DIR}/lab_fortigate_rules.xml"
fi
if [[ -f /var/ossec/logs/alerts/alerts.json ]]; then
  cp -a /var/ossec/logs/alerts/alerts.json "${BACKUP_DIR}/alerts.json.prev"
fi

echo "[*] 3/5 Running official Wazuh 4.14 All-in-One Installer (Indexer + Server + Filebeat + Dashboard)..."
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
systemctl stop apt-daily.service apt-daily-upgrade.service 2>/dev/null || true

cd "${WORK_DIR}"
curl -fsSLO https://packages.wazuh.com/4.14/wazuh-install.sh
chmod +x wazuh-install.sh
bash ./wazuh-install.sh -a -o -i

echo "[*] 4/5 Restoring enrolled agents, UDP/515 syslog & custom SOC rules..."
systemctl stop wazuh-manager

if [[ -s "${BACKUP_DIR}/client.keys" ]]; then
  cp -f "${BACKUP_DIR}/client.keys" /var/ossec/etc/client.keys
  chown root:wazuh /var/ossec/etc/client.keys
  chmod 640 /var/ossec/etc/client.keys
fi

if [[ -d "${BACKUP_DIR}/rids" ]]; then
  cp -af "${BACKUP_DIR}/rids/." /var/ossec/queue/rids/ 2>/dev/null || true
  chown -R wazuh:wazuh /var/ossec/queue/rids 2>/dev/null || true
fi

if [[ -f "${BACKUP_DIR}/lab_fortigate_rules.xml" ]]; then
  install -o root -g wazuh -m 640 "${BACKUP_DIR}/lab_fortigate_rules.xml" /var/ossec/etc/rules/lab_fortigate_rules.xml
fi

if ! grep -q "<port>515</port>" /var/ossec/etc/ossec.conf; then
  sed -i '/<\/ossec_config>/i \  <remote>\n    <connection>syslog</connection>\n    <port>515</port>\n    <protocol>udp</protocol>\n    <allowed-ips>10.10.20.1</allowed-ips>\n  </remote>' /var/ossec/etc/ossec.conf
fi

/var/ossec/bin/wazuh-analysisd -t
systemctl start wazuh-manager

# Append preserved historical alerts so Filebeat indexes them into Wazuh Dashboard
if [[ -s "${BACKUP_DIR}/alerts.json.prev" ]]; then
  cat "${BACKUP_DIR}/alerts.json.prev" >> /var/ossec/logs/alerts/alerts.json
  chown wazuh:wazuh /var/ossec/logs/alerts/alerts.json
fi

systemctl restart filebeat wazuh-dashboard

echo "[*] 5/5 Verifying services & extracting Dashboard login credentials..."
OOB_IP="$(ip -4 -o addr show | awk '$2!="lo" && $4~"^192\\.168\\.50\\."{sub(/\/.*/,"",$4); print $4; exit}')"
ADMIN_PW="$(tar -O -xvf "${WORK_DIR}/wazuh-install-files.tar" wazuh-install-files/wazuh-passwords.txt 2>/dev/null \
  | awk '/indexer_username: '\''admin'\''/{getline; gsub(/'\''/,"",$2); print $2; exit}' || true)"

echo "==============================================================="
echo "[OK] Full Wazuh 4.14 SIEM Stack Active!"
echo "     wazuh-indexer   : $(systemctl is-active wazuh-indexer)"
echo "     wazuh-manager   : $(systemctl is-active wazuh-manager)"
echo "     filebeat        : $(systemctl is-active filebeat)"
echo "     wazuh-dashboard : $(systemctl is-active wazuh-dashboard)"
echo "     Dashboard URL   : https://${OOB_IP:-10.10.20.12}/"
echo "     Username        : admin"
echo "     Password        : ${ADMIN_PW:-<see wazuh-install-files.tar>}"
echo "==============================================================="
/var/ossec/bin/agent_control -l || true
