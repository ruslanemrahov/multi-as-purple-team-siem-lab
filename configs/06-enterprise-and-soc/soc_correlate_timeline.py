#!/usr/bin/env python3
# ==============================================================================
# SOC Multi-Layer SIEM Timeline Correlator (FortiGate Syslog + Windows AD Agent)
# Usage on Zeek-Wazuh-SOC:
#   sudo grep -E "10\.212\.134\.|198\.18\.18\." /var/ossec/logs/alerts/alerts.json \
#     | python3 soc_correlate_timeline.py
# ==============================================================================
import json
import sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        a = json.loads(line)
    except json.JSONDecodeError:
        continue

    r = a.get("rule", {})
    ag = a.get("agent", {}).get("name", "")
    d = a.get("data", {})
    w = d.get("win", {}).get("eventdata", {})
    eid = d.get("win", {}).get("system", {}).get("eventID", "")

    if "remip" in d:
        info = "VPN Tunnel-Up: remip={} -> tunnelip={} vpn_user={}".format(
            d.get("remip"), d.get("tunnelip", "-"), d.get("dstuser")
        )
    elif w:
        info = "AD EventID={} ad_user={} logonType={} src={} ({})".format(
            eid,
            w.get("targetUserName"),
            w.get("logonType", "-"),
            w.get("ipAddress"),
            r.get("description", ""),
        )
    elif "srcip" in d or "dstip" in d:
        info = "Firewall: {} -> {}:{} ({})".format(
            d.get("srcip"),
            d.get("dstip"),
            d.get("dstport", "icmp"),
            d.get("service", "-"),
        )
    else:
        info = r.get("description", "-")

    print(
        "[{}] Agent={:<14} Rule={:<6} (L{}) | {}".format(
            a.get("timestamp", "")[:19],
            ag,
            r.get("id", ""),
            r.get("level", ""),
            info,
        )
    )
