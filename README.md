# Multi-AS OPSEC Infrastructure, L4/L7 Redirector Mesh & Network Engineering Lab (34 Nodes)

![Platform](https://img.shields.io/badge/Platform-PNETLab%20v5.3-0284c7?style=flat-square)
![Focus](https://img.shields.io/badge/Focus-OPSEC%20%26%20Red%20Team%20Infra%20Engineering-dc2626?style=flat-square)
![Routing](https://img.shields.io/badge/Network-5--AS%20eBGP%20%2F%20iBGP%20Backbone-d97706?style=flat-square)
![Redirectors](https://img.shields.io/badge/Redirectors-L4%20SNI%20%2B%20PROXY%20Proto%20%2B%20L7%20JA3%2FJA4-7c3aed?style=flat-square)
![Backhaul](https://img.shields.io/badge/Overlay-WireGuard%20Mesh%20%2B%20PKI%20%2B%20Tor%20v3-0f172a?style=flat-square)
![Validation](https://img.shields.io/badge/Telemetry%20Validation-Zeek%20SPAN%20%2B%20Wazuh%204.14-059669?style=flat-square)

A **34-node Multi-Autonomous-System Network & OPSEC Infrastructure Engineering laboratory** built on **PNETLab**.

Most lab setups test infrastructure on a single flat `/24` NAT network—hiding the routing, TLS fingerprinting, GeoIP filtering, and attribution pitfalls that decide whether real-world operations survive inspection. This project engineers the **full network stack from the ISP backbone up**: a **5-AS `eBGP`/`iBGP` Internet core**, **compartmentalized multi-hop SOCKS5 transit relay pools (ORB chains)** across separate jurisdictions, **stateless Tier-1 L4 SNI passthrough redirectors (`ssl_preread` + `PROXY Protocol`)**, **Tier-2 L7 TLS `JA3`/`JA4` fingerprint-filtering proxies**, **WireGuard hub-and-spoke encrypted backhauls** with zero public backend exposure, **`TTL=30s` authoritative DNS failover**, and **wire-level OPSEC verification** against an enterprise FortiGate + Active Directory + Zeek/Wazuh perimeter.

> **Tam Azərbaycan Dilli Sıfırdan-Sona Mühəndislik Bələdçisi (1,030+ sətir):** Bütün 34 qovşağın şəbəkə, OPSEC memarlığı və addım-addım qurulum əmrləri üçün **[Obsidian_Lab_Beledcisi.md](./Obsidian_Lab_Beledcisi.md)** faylına baxın.

---

## Full 34-Node Multi-AS Topology

![34-Node Multi-AS OPSEC & Network Architecture](./apt_global_infra_topology.png)

---

## Core OPSEC & Network Engineering Architecture

### 1. Real 5-AS Internet Backbone (`eBGP` / `iBGP` & Data-Plane Isolation)
- **Tier-1 IXP Core (`AS65000`):** Dual-router `iBGP` core (`R-IXP-West` `100.64.0.253`, `R-IXP-East` `100.64.0.254`) interconnected with four distinct Autonomous Systems (`AS65301`–`AS65304`) over `/30` `eBGP` transit and direct inter-AS peering links (`100.64.1.0/30` – `100.64.8.0/30`).
- **Strict RFC1918 & OOB Air-Gap:** `R-IXP-East` provides dynamic NAT for package installation while enforcing an extended inbound/outbound ACL that completely blocks `192.168.0.0/16` management subnets from crossing the simulated Internet data-plane.

### 2. Compartmentalized Multi-Tier Redirector Pipeline (Preserving True `JA3`/`JA4` Across L4 Hops)

A classic OPSEC mistake in multi-tier proxy design is terminating TLS on the frontline edge VPS: doing so exposes TLS private keys on disposable frontline nodes and replaces the client's TLS handshake when forwarding upstream—blinding Tier-2 `JA3`/`JA4` filters.

This architecture decouples **L4 routing**, **L7 TLS fingerprint inspection**, and **backend isolation** across three separate Autonomous Systems:

```mermaid
flowchart LR
    CLIENT["Enterprise Client\n(AS65304 Customer LAN)"] -->|"1. TLS ClientHello\nSNI: cdn.edge-telemetry.apt"| T1["Tier-1 Frontline Edge\n(AS65304: 198.18.18.10 / .11)\nNginx stream ssl_preread\nNO TLS Keys on Disk"]
    T1 -->|"2. Raw TLS + PROXY Protocol\n(Preserves Real Client IP\n& Original JA3 / JA4)"| T2["Tier-2 Long-Haul Filter\n(AS65302: 198.18.14.10 |\nStandby AS65303: 198.18.16.10)\nCustom Nginx JA3/JA4 Engine"]
    T2 -->|"JA3 Allowlisted"| WG["Encrypted WireGuard Mesh\n(10.99.0.21 -> 10.99.0.11:8443)"]
    T2 -.->|"Unauthorized JA3 / Scanner"| DECOY["404 / Decoy Redirect\n(Backend Never Revealed)"]
    WG --> CORE["Isolated Core Backend\n(AS65301: 198.51.100.11)\neth0 Public Inbound: DROP"]
```

- **Zero Key Material on Frontline Nodes (`Tier1-L4Proxy-1` `.10` & `Tier1-L4Proxy-2` `.11`):** Frontline proxies run pure TCP L4 SNI routing (`ssl_preread on; proxy_protocol on;`). Seizure or inspection of a Tier-1 VPS yields **zero TLS certificates, zero private keys, and zero WireGuard keys**.
- **True Client `JA3`/`JA4` Enforcement (`Tier2-LongHaul-A` & `Tier2-Standby-B`):** Built from source with `nginx-ssl-fingerprint` + OpenSSL patches, Tier-2 parses the `PROXY Protocol` header (`set_real_ip_from 198.18.18.0/24`) and evaluates the client's exact TLS `JA3` hash before deciding whether to proxy into WireGuard or drop/deflect scanners.
- **Sub-Minute Edge Rotation (`TTL=30s` DNS Failover):** `FastFlux-DNS` (`198.18.18.12`) serves `.apt` zones with `local-ttl=30`. If `Tier1-L4Proxy-1` (`.10`) is burned or blocked at a perimeter firewall, rotating the `A` record to `.11` seamlessly migrates active clients within 30 seconds without touching Tier-2 or the backend.
- **Hardened Core Backend (`AS65301`):** `iptables` drops all inbound connections on public `eth0` (`198.51.100.11`); the backend service binds exclusively to `wg0` (`10.99.0.11:8443`).

### 3. Cross-AS Multi-Hop Transit Relay Mesh (ORB Chains) & GeoIP Policy Evasion

Enterprise perimeters frequently restrict remote-access portals (such as SSL-VPN) to **domestic ISP GeoIP blocks**, instantly dropping connections from foreign ASNs or datacenter ranges.

```mermaid
flowchart LR
    OP["Operator Workstation\n(AS65301: 198.51.100.10\nwg0: 10.99.0.10)"] -->|"WireGuard\nUDP/51820"| HUB["BPH-WireGuard-Hub\n(AS65301: 10.99.0.1)"]
    HUB -->|"WG Spoke\n10.99.0.31"| H1["Transit Hop 1 (AS65302)\n203.0.113.10:1080\n(Standby: .11)"]
    H1 -->|"eBGP Transit\nSOCKS5"| H2["Transit Hop 2 (AS65303)\n192.0.2.10:1080\n(Standby: .11)"]
    H2 -->|"eBGP Transit\nSOCKS5"| EXIT["Domestic Broadband Exit (AS65304)\n198.18.17.10:1080\n(Standby: .11)"]
    EXIT -->|"Matches Domestic GeoIP\n(198.18.17.0/24)"| FGT["FortiGate SSL-VPN (:443)\nppp0: 10.212.134.200 (MTU 1300)\nSplit-Route: 10.10.20.0/24 ONLY"]
```

- **Dual Redundant 3-Hop Chains (`Chain A` + `Chain B`):** Six dedicated Ubuntu relay routers across three Autonomous Systems (`203.0.113.0/24` ➔ `192.0.2.0/24` ➔ `198.18.17.0/24`) prevent single-ASN correlation between Zone 1 and the target perimeter.
- **OPSEC Split-Tunnel Routing & MTU Discipline:** Rather than pushing a full default route into the target's SSL-VPN (which leaks operator background traffic into the defender's NGFW!), `start_split_sslvpn.sh` tunnels SSL-VPN over a local `proxychains4 + socat` listener (`--no-routes --no-dns`) and injects **only** `10.10.20.0/24 dev ppp0 mtu 1300`, preventing fragmentation across nested `Ethernet -> WireGuard -> 3x SOCKS5 -> PPP/TLS` encapsulation.

### 4. Global PKI, Compartmentalized HTTPS Portals & Air-Gapped Tor v3 Service
- **Custom Two-Tier Lab PKI (`build_lab_pki.sh`):** Offline Root CA (`Lab Global Root CA`) issuing X.509v3 SAN certificates for `cdn.edge-telemetry.apt`, `notes.cloud-sync.apt`, and `portal.corp-docs.apt` across completely separate subnets and ASNs so compromise of one domain/IP never links sibling services.
- **Localhost-Bound Tor Hidden Service (`198.18.16.12`):** Nginx listens strictly on `127.0.0.1:8080` (`0` public TCP web ports exposed on `ens3`), reachable exclusively via its Tor v3 `.onion` circuit.

---

## OPSEC Audit & Wire-Level Telemetry Verification (Purple Team Lens)

To **prove** what our OPSEC choices actually hide—and where residual artifacts still appear to a mature defender—Zone 5 runs a full **FortiGate NGFW + Cisco `vIOS-L2` Lossless RX SPAN (`Zeek`) + Active Directory + Wazuh 4.14 SIEM** stack:

| OPSEC Control Tested | What the Defender Sees (FortiGate / Zeek / Wazuh) | Architectural Takeaway |
| :--- | :--- | :--- |
| **Zone 1 IP Concealment (`198.51.100.0/24`)** | FortiGate & Zeek **never** see `198.51.100.x` or `10.99.0.x` in any packet, DNS log, or TLS session. | Multi-AS transit + WireGuard backhaul achieves **100% network-layer origin masking**. |
| **Domestic Exit Hop (`198.18.17.10`)** | Passes FortiGate GeoIP filter (`Rule 81622`: `remip=198.18.17.10`), blending into domestic ISP space. | Bypasses perimeter GeoIP blocks, **but** identity-layer mismatch (`vpn.contractor` pool `10.212.134.200` logging into AD as internal user `e.mammadov`) triggers cross-layer correlation (`Rule 100512`). |
| **L4 SNI Passthrough + `TTL=30s` DNS Rotation** | Switching `.18.10` ➔ `.18.11` rotates the destination IP on FortiGate (`Rule 100510`) in `<30s` without dropping the TLS trust chain. | Static IP blocklists fail against disposable L4 edge nodes; defenders must hunt on `JA3`/`JA3S`, SNI, and beacon timing instead of static IPs. |

---

## 34-Node Inventory & Multi-AS IP Plan

Full CSV addressing table: [`apt_global_ip_plan.csv`](./apt_global_ip_plan.csv).

| Zone / ASN | Subnets | Nodes (`ID: Hostname`) | Network & OPSEC Role |
| :--- | :--- | :--- | :--- |
| **IXP Core (`AS65000`)** | `100.64.10.0/30`, `100.64.1..4.0/30` | `1: R-IXP-West`, `2: R-IXP-East` | Tier-1 `iBGP`/`eBGP` Internet core, dynamic NAT & `RFC1918` data-plane isolation ACL |
| **Zone 1 (`AS65301`)** | `198.51.100.0/24`, `wg0: 10.99.0.0/24` | `3: R-AS65301`, `4: SW-SafeHaven`, `5: BPH-WireGuard-Hub`, `6: Kali-Operator`, `7: Kali-TeamServer` | Isolated core LAN, WireGuard concentrator (`10.99.0.1:51820`), PKI Root CA, firewalled backend (`wg0`-only `:8443`), operator console |
| **Zone 2 (`AS65302`)** | `203.0.113.0/24`, `198.18.14.0/24` | `8: R-AS65302`, `9: SW-ORB-Pool1`, `10: ORB-Router-T1A`, `11: ORB-Router-T1B`, `12: Tier2-LongHaul-A` | Offshore Hop-1 SOCKS5 relays (`:1080`, `wg0: 10.99.0.31`) + primary L7 TLS & `JA3`/`JA4` allowlist redirector (`wg0: 10.99.0.21`) |
| **Zone 3 (`AS65303`)** | `192.0.2.0/24`, `198.18.16.0/24` | `13: R-AS65303`, `14: SW-ORB-Pool2`, `15: ORB-Router-T2A`, `16: ORB-Router-T2B`, `17: SW-CloudOps-T2`, `18: Tier2-Standby-B`, `19: DeadDrop-Web`, `20: Tor-Onion-Portal` | Offshore Hop-2 SOCKS5 relays, standby L7 `JA3` redirector (`wg0: 10.99.0.22`), `notes.cloud-sync.apt` HTTPS, localhost-isolated Tor v3 `.onion` |
| **Zone 4 (`AS65304`)** | `198.18.17.0/24`, `198.18.18.0/24`, `100.64.17.0/30` | `21: R-AS65304`, `22: SW-Domestic-ORB`, `23: ORB-Home-Exit1`, `24: ORB-Home-Exit2`, `25: SW-Frontline-VPS`, `26: Tier1-L4Proxy-1`, `27: Tier1-L4Proxy-2`, `28: FastFlux-DNS`, `29: Phish-Staging` | Domestic residential SOCKS5 exits (GeoIP-trusted), stateless L4 SNI + `PROXY Protocol` edge proxies, `.apt` authoritative DNS (`TTL=30s`), `portal.corp-docs.apt` |
| **Zone 5 (Target Perimeter & Telemetry)** | `10.10.20.0/24`, `SSL-VPN: 10.212.134.0/24` | `30: FortiGate-Victim`, `31: SW-Victim-CorpLAN`, `32: WinServer-AD-DC`, `33: Win10-Domain-PC`, `34: Zeek-Wazuh-SOC` | FortiGate NGFW (GeoIP SSL-VPN + `UDP/515` syslog), `vIOS-L2` lossless RX SPAN, `victim.corp` AD DC, domain client, Zeek + Wazuh 4.14 SIEM |

---

## Repository Structure

```text
.
├── apt_global_infra.unl                 # Importable PNETLab v5.3 34-node topology (clean 3-tier visual layout)
├── apt_global_infra_topology.png        # High-resolution Multi-AS network & OPSEC flow diagram
├── apt_global_ip_plan.csv               # Complete 34-node IP, ASN, VLAN, and interface inventory
├── Obsidian_Lab_Beledcisi.md            # Full 1,030+ line step-by-step engineering runbook (Azerbaijani)
└── configs/
    ├── 01-routers-switches/             # 6 Cisco IOL L3 eBGP/iBGP router configs + 7 L2/SPAN switch configs
    ├── 02-network-and-pki/              # Declarative Linux Netplan automation + 2-tier X.509 SAN PKI builder
    ├── 03-zone1-management/             # WireGuard Hub generator, eth0-DROP backend firewall, split-tunnel SSL-VPN wrapper
    ├── 04-dns-and-web-services/         # Authoritative .apt dnsmasq (TTL=30s), HTTPS portals, air-gapped Tor v3 portal
    ├── 05-relay-c2-infra/               # Stateless L4 SNI + PROXY Protocol edge, custom Nginx JA3/JA4 builder & L7 filter, SOCKS5 ORB nodes
    └── 06-enterprise-and-soc/           # FortiGate GeoIP perimeter config, AD DC & client PowerShell setup, Zeek + Wazuh 4.14 validation stack
```

---

## Deployment Order

1. **Import Topology:** Load [`apt_global_infra.unl`](./apt_global_infra.unl) into PNETLab (`~22 GB` RAM for core network + OPSEC mesh, or `~30 GB` RAM with the full graphical Wazuh 4.14 Indexer/Dashboard running concurrently).
2. **Layer 1 — Multi-AS BGP Backbone & Switching:** Apply [`configs/01-routers-switches/`](./configs/01-routers-switches/) across all 6 Cisco IOL L3 routers and 7 L2 switches; verify full `eBGP`/`iBGP` convergence across `AS65000`–`AS65304`.
3. **Layer 2 — Addressing & Internal PKI:** Configure persistent Linux networking via [`configure_linux_network.sh`](./configs/02-network-and-pki/configure_linux_network.sh) and generate the Root CA + SAN leaf certificates with [`build_lab_pki.sh`](./configs/02-network-and-pki/build_lab_pki.sh).
4. **Layer 3 — WireGuard Backhaul, Transit Relays & Multi-Tier Redirectors:** Deploy `BPH-WireGuard-Hub` and backend `iptables` isolation (`03-zone1-management`), `.apt` DNS (`TTL=30s`) & HTTPS/Tor services (`04-dns-and-web-services`), and the Tier-1 L4 SNI + Tier-2 L7 `JA3`/`JA4` redirector mesh + 6 SOCKS5 transit routers (`05-relay-c2-infra`).
5. **Layer 4 — Target Perimeter & OPSEC Telemetry Validation:** Configure FortiGate GeoIP SSL-VPN, Active Directory (`victim.corp`), and Zeek/Wazuh (`06-enterprise-and-soc`) to test and verify network/identity OPSEC boundaries on the wire.

---

## Disclaimer

All network topologies, routing configurations, TLS proxy scripts, and telemetry rules in this repository are designed strictly for **authorized network engineering, OPSEC architecture research, and defensive telemetry validation** inside an isolated laboratory environment.
