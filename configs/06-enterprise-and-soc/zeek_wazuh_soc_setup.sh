#!/usr/bin/env bash
# ==============================================================================
# Zeek + Syslog NSM Sensor Configuration (Zeek-Wazuh-SOC: 10.10.20.12)
# - eth0: 10.10.20.12/24 (VLAN 20 Syslog & Wazuh Manager)
# - eth1: Dynamic DHCP OOB (192.168.50.0/24)
# - eth2: Passive Promiscuous SPAN Tap from SW-Victim-CorpLAN Gi1/0
# ==============================================================================
set -euo pipefail

ZEEK_CA_SNIPPET=""
INSTALL_WAZUH=0
for arg in "$@"; do
  if [[ "${arg}" == "--install-wazuh" ]]; then
    INSTALL_WAZUH=1
  elif [[ -n "${arg}" ]]; then
    ZEEK_CA_SNIPPET="${arg}"
  fi
done

# 1. Auto-detect 3rd NIC (eth2 or ens5) passive capture interface in PROMISC mode with offloads off
mapfile -t PHYS_NICS < <(
  for p in /sys/class/net/*; do
    n="$(basename "$p")"
    [[ -e "$p/device" ]] && echo "$(cat "$p/ifindex"):$n"
  done | sort -n | cut -d: -f2
)
SPAN_IF="${PHYS_NICS[2]:-eth2}"
echo "[*] Using passive SPAN capture interface: ${SPAN_IF}"

ip addr flush dev "${SPAN_IF}"
sysctl -w "net.ipv6.conf.${SPAN_IF}.disable_ipv6=1" >/dev/null 2>&1 || true
ip link set dev "${SPAN_IF}" arp off promisc on up
if command -v ethtool >/dev/null 2>&1; then
  ethtool -K "${SPAN_IF}" rx off tx off gro off lro off tso off gso off 2>/dev/null || true
fi

# 2. Configure rsyslog UDP/514 receiver for FortiGate VPN & Firewall telemetry
mkdir -p /var/log/fortigate
cat > /etc/rsyslog.d/40-fortigate.conf << 'EOF'
module(load="imudp")
input(type="imudp" port="514")

if ($fromhost-ip == "10.10.20.1") then {
    action(type="omfile" file="/var/log/fortigate/fortigate.log")
    stop
}
EOF
systemctl restart rsyslog 2>/dev/null || true

# 3. Verify or install Zeek (never skip silently!)
find_zeek_dir() {
  for d in /opt/zeek /usr/local/zeek /etc/zeek; do
    if [[ -d "${d}" ]]; then
      echo "${d}"
      return 0
    fi
  done
  return 1
}

ZEEK_DIR="$(find_zeek_dir || true)"
if [[ -z "${ZEEK_DIR}" ]]; then
  echo "[*] Zeek not found locally; installing Zeek for Ubuntu 22.04 via OBS / APT..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y curl gnupg ca-certificates ethtool
  echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /' > /etc/apt/sources.list.d/security:zeek.list
  curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_22.04/Release.key \
    | gpg --dearmor > /etc/apt/trusted.gpg.d/security_zeek.gpg
  apt-get update && (apt-get install -y zeek-lts || apt-get install -y zeek)
  ZEEK_DIR="$(find_zeek_dir || true)"
fi

if [[ -z "${ZEEK_DIR}" ]]; then
  echo "[ERROR] Zeek installation directory not found! Check internet reachability on eth1/eth0 and re-run." >&2
  exit 1
fi
export PATH="/opt/zeek/bin:/usr/local/zeek/bin:${PATH}"

NODE_CFG="$(find "${ZEEK_DIR}" -name "node.cfg" | head -n1 || true)"
LOCAL_ZEEK="$(find "${ZEEK_DIR}" -name "local.zeek" | head -n1 || true)"
NETS_CFG="$(find "${ZEEK_DIR}" -name "networks.cfg" | head -n1 || true)"

if [[ -n "${NODE_CFG}" ]]; then
  cat > "${NODE_CFG}" << EOF
[zeek]
type=standalone
host=localhost
interface=${SPAN_IF}
EOF
fi

if [[ -n "${NETS_CFG}" ]]; then
  cat > "${NETS_CFG}" << 'EOF'
10.10.20.0/24       Corporate AD LAN
10.212.134.0/24     FortiGate Routed SSL-VPN Pool
EOF
fi

# Install JA3/JA3S package via zkg (or write native offline JA3/JA3S script fallback)
JA3_LOADED=0
if command -v zkg >/dev/null 2>&1; then
  zkg autoconfig --force >/dev/null 2>&1 || true
  if zkg install --force zeek/salesforce/ja3 >/dev/null 2>&1; then
    JA3_LOADED=1
  fi
fi

if [[ -n "${LOCAL_ZEEK}" ]]; then
  SITE_DIR="$(dirname "${LOCAL_ZEEK}")"
  if [[ "${JA3_LOADED}" -eq 0 ]]; then
    cat > "${SITE_DIR}/ja3_lab.zeek" << 'ZEEKEOF'
# Offline Self-Contained JA3 / JA3S Fingerprint Recorder for ssl.log
@load base/protocols/ssl

module LabJA3;

export {
    redef record SSL::Info += {
        ja3:  string &log &optional;
        ja3s: string &log &optional;
    };
}

type Storage: record {
    c_exts: string &default="";
    e_curves: string &default="";
    ec_fmt: string &default="";
    s_exts: string &default="";
};

global ctx: table[conn_id] of Storage &create_expire=2mins;

function is_grease(v: count): bool {
    return (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0x00ff));
}

function append_val(cur: string, v: count): string {
    if ( is_grease(v) ) return cur;
    return cur == "" ? fmt("%d", v) : fmt("%s-%d", cur, v);
}

event ssl_extension(c: connection, is_client: bool, code: count, val: string) &priority=5 {
    if ( c$id !in ctx ) ctx[c$id] = Storage();
    if ( is_client )
        ctx[c$id]$c_exts = append_val(ctx[c$id]$c_exts, code);
    else
        ctx[c$id]$s_exts = append_val(ctx[c$id]$s_exts, code);
}

event ssl_extension_elliptic_curves(c: connection, is_client: bool, curves: index_vec) &priority=5 {
    if ( ! is_client ) return;
    if ( c$id !in ctx ) ctx[c$id] = Storage();
    for ( i in curves )
        ctx[c$id]$e_curves = append_val(ctx[c$id]$e_curves, curves[i]);
}

event ssl_extension_ec_point_formats(c: connection, is_client: bool, point_formats: index_vec) &priority=5 {
    if ( ! is_client ) return;
    if ( c$id !in ctx ) ctx[c$id] = Storage();
    for ( i in point_formats )
        ctx[c$id]$ec_fmt = append_val(ctx[c$id]$ec_fmt, point_formats[i]);
}

event ssl_client_hello(c: connection, version: count, record_version: count, possible_ts: time, client_random: string, session_id: string, ciphers: index_vec, comp_methods: index_vec) &priority=1 {
    if ( ! c?$ssl ) return;
    if ( c$id !in ctx ) ctx[c$id] = Storage();
    local ciph_str = "";
    for ( i in ciphers )
        ciph_str = append_val(ciph_str, ciphers[i]);
    local raw = fmt("%d,%s,%s,%s,%s", version, ciph_str, ctx[c$id]$c_exts, ctx[c$id]$e_curves, ctx[c$id]$ec_fmt);
    c$ssl$ja3 = md5_hash(raw);
}

event ssl_server_hello(c: connection, version: count, record_version: count, possible_ts: time, server_random: string, session_id: string, cipher: count, comp_method: count) &priority=1 {
    if ( ! c?$ssl ) return;
    if ( c$id !in ctx ) ctx[c$id] = Storage();
    local raw = fmt("%d,%d,%s", version, cipher, ctx[c$id]$s_exts);
    c$ssl$ja3s = md5_hash(raw);
}
ZEEKEOF
  fi

  if ! grep -q "Lab NSM Monitoring Additions" "${LOCAL_ZEEK}"; then
    cat >> "${LOCAL_ZEEK}" << 'EOF'

# Lab NSM Monitoring Additions
@load frameworks/files/hash-all-files
@load protocols/ssl/validate-certs
@load protocols/dns/detect-external-names
EOF
    if [[ "${JA3_LOADED}" -eq 1 ]]; then
      echo "@load packages" >> "${LOCAL_ZEEK}"
    else
      echo "@load ./ja3_lab.zeek" >> "${LOCAL_ZEEK}"
    fi
  fi

  if [[ -n "${ZEEK_CA_SNIPPET}" && -f "${ZEEK_CA_SNIPPET}" ]] && ! grep -q "SSL::root_certs" "${LOCAL_ZEEK}"; then
    cat "${ZEEK_CA_SNIPPET}" >> "${LOCAL_ZEEK}"
  fi
fi

if command -v zeekctl >/dev/null 2>&1; then
  zeekctl deploy
else
  echo "[ERROR] zeekctl binary not found in PATH!" >&2
  exit 1
fi

# 4. Optional Full Wazuh All-in-One SIEM Installation (--install-wazuh)
if [[ "${INSTALL_WAZUH}" -eq 1 ]]; then
  echo "[*] Installing Wazuh 4.9 All-in-One Manager/Indexer/Dashboard..."
  curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh
  bash ./wazuh-install.sh -a -i
  if [[ -f /var/ossec/etc/ossec.conf ]] && ! grep -q "/var/log/fortigate/fortigate.log" /var/ossec/etc/ossec.conf; then
    sed -i '/<\/ossec_config>/i \  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/fortigate/fortigate.log</location>\n  </localfile>' /var/ossec/etc/ossec.conf
    systemctl restart wazuh-manager 2>/dev/null || true
  fi
fi

echo "[OK] Zeek eth2 SPAN sensor (with JA3/JA3S) & UDP/514 FortiGate syslog receiver active."

# =============================================================================
# AS-BUILT — SOC pipeline actually deployed 2026-12-24 (differs from script above)
# =============================================================================
# vIOS-L2 local SPAN is BROKEN on this image (does not mirror, wedges dataplane) —
# Zeek has no live feed. NSM is provided by FortiGate -> Wazuh syslog instead.
# Only wazuh-manager was installed (NOT the all-in-one indexer/dashboard):
#   curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor | \
#     sudo tee /usr/share/keyrings/wazuh.gpg >/dev/null
#   echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] \
#     https://packages.wazuh.com/4.x/apt/ stable main" | \
#     sudo tee /etc/apt/sources.list.d/wazuh.list
#   sudo apt-get update && sudo apt-get install -y wazuh-manager
#   sudo systemctl enable --now wazuh-manager
#
# Wazuh receives FortiGate syslog DIRECTLY (remote syslog), NOT via a localfile.
# IMPORTANT: Ubuntu rsyslogd already holds UDP/514 on this host, so Wazuh uses
# UDP/515 on BOTH ends (verify with: sudo ss -lunp | grep 514).
# Added before </ossec_config> in /var/ossec/etc/ossec.conf:
#   <remote>
#     <connection>syslog</connection>
#     <port>515</port>
#     <protocol>udp</protocol>
#     <allowed-ips>10.10.20.1</allowed-ips>   <!-- FortiGate CorpLAN interface -->
#   </remote>
#   sudo systemctl restart wazuh-manager
#
# FortiGate side (console telnet 192.168.50.102 30146, or web https://192.168.50.194):
#   config log syslogd setting
#       set status enable
#       set server "10.10.20.12"
#       set port 515
#       set mode udp
#       set format default
#   end
#   config firewall policy        # CorpLAN -> WAN policy
#       edit <id>
#           set logtraffic all
#       next
#   end
#
# VERIFIED: alerts.json -> decoder "fortigate-firewall-v5", rule 81619
#   ("Fortigate: Multiple high traffic events from same source"), location 10.10.20.1.
#
# GOTCHA — disk: Zeek root LV shipped at 19G and filled to 100%, which broke
# wazuh-db ("Cannot save Syscheck"). ubuntu-vg had 19G unallocated (vgs VFree).
# Fix: sudo apt-get clean; sudo journalctl --vacuum-size=50M;
#      sudo lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv; sudo resize2fs /dev/ubuntu-vg/ubuntu-lv
# -> 38G/50%. If Wazuh db errors recur, check `df -h /` first.
#
# indexer-connector WARNINGs in ossec.log are expected (no wazuh-indexer/dashboard
# installed); file-based alerts in /var/ossec/logs/alerts/ work regardless.
#
# CUSTOM SOC TELEMETRY RULES (/var/ossec/etc/rules/lab_fortigate_rules.xml):
# Default FortiGate rule 81618 ("Traffic to be aware of") is level 0, so single
# accepted sessions do not enter alerts.json unless elevated. Note that in Wazuh
# XML rules, srcip and dstip are built-in static CIDR tags (<srcip>/<dstip>), NOT
# dynamic <field name="dstip"> tags (using <field> causes wazuh-analysisd error:
# "Field 'dstip' is static"). Validate before restart with:
#   sudo /var/ossec/bin/wazuh-analysisd -t
# =============================================================================
