---
title: PNETLab Qlobal Şəbəkə, BGP və Purple Team Arxitektura Ensiklopediyası
aliases:
  - Qlobal Şəbəkə Lab Bələdçisi
  - PNETLab Purple Team Guide
tags:
  - pnetlab
  - purple-team
  - network-engineering
  - bgp
  - wireguard
  - fortigate
  - active-directory
  - zeek
  - pki
  - tls-ja3
created: 2026-12-21
updated: 2026-12-27
---

# PNETLab Qlobal Şəbəkə, BGP və Purple Team Arxitektura Ensiklopediyası

![34-Qovşaqlı Multi-AS Topologiya](./apt_global_infra.png)

> [!info] Lab Pasportu
> - **PNETLab Faylı:** `apt_global_infra.unl` (`/opt/unetlab/labs/RUSLAN/apt_global_infra.unl`)
> - **Xəritələr və Plan:** `apt_global_infra_topology.png`, `apt_global_infra_topology.svg`, `apt_global_ip_plan.csv`
> - **Ümumi Cihaz Sayı:** **34 node**
>   - `6×` Cisco IOL L3 Router (`i86bi_Linux-L3-AdvEnterpriseK9-M2_157_3_May_2018.bin`) — *Avtomatik konfiqurasiyalı*
>   - `6×` Cisco IOL L2 Switch (`i86bi_linux_l2-adventerprisek9-ms.SSA.high_iron_20190423.bin`) — *Avtomatik konfiqurasiyalı*
>   - `1×` Cisco `vIOS-L2` SPAN Switch (`viosl2-adventerprisek9-m.cml.SSA.high_iron_20180510`) — *Avtomatik konfiqurasiyalı (`config_viosl2.py`)*
>   - `21×` QEMU VM (`FortiGate v7.2.0`, `Windows Server 2016 AD`, `Windows 10 Enterprise`, `Kali Linux`, `Ubuntu 22.04 Server`)
> - **Real Şəbəkə və İnternet Çıxışı (`pnet0` / `Cloud0`):** `192.168.50.0/24` — **100% Dinamik DHCP** (heç bir cihaza statik `192.168.50.x` verilmir).

---

## Mündəricat
1. [[#1. Memarlıq İcmalı və Tam IP Cədvəli]]
2. [[#2. Cihazların Yandırılma Sırası (Staged Boot Order)]]
3. [[#3. Host-Host Konfiqurasiya Ardıcıllığı]]
4. [[#4. Bütün Trafik Axınlarının Paket Səviyyəsində Təhlili]]
5. [[#5. Tunel-İçində-Tunel MTU və MSS Riyaziyyatı]]
6. [[#6. Müdafiə və Analiz (SOC / Zeek / Syslog / AD Loq Korrelyasiyası)]]
7. [[#7. Genişləndirilmiş Şəbəkə, Kriptoqrafiya və Təhlükəsizlik Terminləri Lüğəti]]
8. [[#8. Diaqnostika və Troubleshooting Yaddaş Kitabçası]]
9. [[#9. Tam Qurulum Jurnalı, Konfiqurasiya İnventarı və As-Built Yekun Qeydlər]]
10. [[#10. Sıfırdan 34/34 Qovşağa Tam İcra Kitabçası — Bütün Əmrlər və Fayllar (Runbook)]]

---

## 1. Memarlıq İcmalı və Tam IP Cədvəli

Bu laboratoriya 5 müstəqil **Avtonom Sistem (`AS`)** üzərində qurulmuş kiçik qlobal internet modelini, çoxqatlı proksi/ötürücü şəbəkəsini və müəssisə Active Directory + SOC monitorinq mühitini birləşdirir.

```mermaid
flowchart TB
    Cloud["Cloud0 (pnet0: 192.168.50.0/24 Dinamik DHCP)"]
    IXPW["R-IXP-West (AS65000)"]
    IXPE["R-IXP-East (AS65000 + NAT Overload)"]
    AS1["Zone 1: AS65301 (RU) - 198.51.100.0/24"]
    AS2["Zone 2: AS65302 (NL) - 203.0.113.0/24 & 198.18.14.0/24"]
    AS3["Zone 3: AS65303 (CH) - 192.0.2.0/24 & 198.18.16.0/24"]
    AS4["Zone 4: AS65304 (AZ) - 198.18.17.0/24 & 198.18.18.0/24"]
    FGT["FortiGate-Victim (WAN: 100.64.17.2/30)"]
    CORP["SW-Victim-CorpLAN (vIOS-L2 VLAN 20: 10.10.20.0/24)"]

    IXPW <-->|"iBGP 100.64.10.0/30"| IXPE
    IXPE <-->|"e0/3 DHCP + NAT"| Cloud
    IXPW <-->|"eBGP 100.64.1.0/30"| AS1
    IXPW <-->|"eBGP 100.64.2.0/30"| AS2
    IXPE <-->|"eBGP 100.64.3.0/30"| AS3
    IXPE <-->|"eBGP 100.64.4.0/30"| AS4
    AS1 <-->|"eBGP 100.64.5.0/30"| AS2
    AS2 <-->|"eBGP 100.64.6.0/30"| AS3
    AS3 <-->|"eBGP 100.64.7.0/30"| AS4
    AS2 <-->|"eBGP 100.64.8.0/30"| AS4
    AS4 -->|"Public WAN 100.64.17.0/30"| FGT
    FGT -->|"10.10.20.1/24"| CORP
```

### 1.1. BGP Nüvəsi P2P Tranzit Xətləri (`100.64.0.0/10` — RFC 6598)

| Xətt Rolu | Subnet | Cihaz A (Port: IP) | Cihaz B (Port: IP) | Protokol |
| :--- | :--- | :--- | :--- | :--- |
| **IXP Core Backbone** | `100.64.10.0/30` | `R-IXP-West` (`e0/0`: `.1`) | `R-IXP-East` (`e0/0`: `.2`) | `iBGP (AS65000)` |
| **IXP ↔ Zone 1** | `100.64.1.0/30` | `R-IXP-West` (`e0/1`: `.1`) | `R-AS65301-SafeHaven` (`e0/0`: `.2`) | `eBGP` |
| **IXP ↔ Zone 2** | `100.64.2.0/30` | `R-IXP-West` (`e0/2`: `.1`) | `R-AS65302-Transit1` (`e0/0`: `.2`) | `eBGP` |
| **IXP ↔ Zone 3** | `100.64.3.0/30` | `R-IXP-East` (`e0/1`: `.1`) | `R-AS65303-Transit2` (`e0/0`: `.2`) | `eBGP` |
| **IXP ↔ Zone 4** | `100.64.4.0/30` | `R-IXP-East` (`e0/2`: `.1`) | `R-AS65304-DomesticISP` (`e0/0`: `.2`) | `eBGP` |
| **Peering AS1 ↔ AS2** | `100.64.5.0/30` | `R-AS65301` (`e0/1`: `.1`) | `R-AS65302` (`e0/1`: `.2`) | `eBGP` |
| **Peering AS2 ↔ AS3** | `100.64.6.0/30` | `R-AS65302` (`e0/2`: `.1`) | `R-AS65303` (`e0/1`: `.2`) | `eBGP` |
| **Peering AS3 ↔ AS4** | `100.64.7.0/30` | `R-AS65303` (`e0/2`: `.1`) | `R-AS65304` (`e0/1`: `.2`) | `eBGP` |
| **Express AS2 ↔ AS4** | `100.64.8.0/30` | `R-AS65302` (`e0/3`: `.1`) | `R-AS65304` (`e0/2`: `.2`) | `eBGP` |
| **Enterprise WAN** | `100.64.17.0/30` | `R-AS65304` (`e1/1`: `.1`) | `FortiGate-Victim` (`port1`: `.2`) | Statik + BGP elanı |

### 1.2. Zonalar, Subnetlər və Hostlar Cədvəli (100% RFC Test Blokları)

| Zona & GeoIP | Şəbəkə (CIDR) | Standart | Şlüz (`.1`) | Hostlar və IP Ünvanları | Təyinatı |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Zone 1 (AS65301 — RU)** | `198.51.100.0/24` | RFC 5737 | `R-AS65301` | `.10` `Kali-Operator` (+`eth1` OOB)<br>`.11` `Kali-TeamServer` (+`eth1` OOB)<br>`.12` `BPH-WireGuard-Hub` (`10.99.0.1`) | İdarəetmə iş stansiyası, qapalı arxa server və WireGuard VPN mərkəzi |
| **Zone 2A (AS65302 — NL)** | `203.0.113.0/24` | RFC 5737 | `R-AS65302` | `.10` `ORB-Router-T1A`<br>`.11` `ORB-Router-T1B` | Rezidensial ISP blokundakı ötürücü (relay) qovşaqlar (Hop 1) |
| **Zone 2B (AS65302 — NL)** | `198.18.14.0/24` | RFC 2544 | `R-AS65302` | `.10` `Tier2-LongHaul-A` (`wg0: 10.99.0.21`) | Ayrı bulud VPS blokunda TLS terminasiyası və JA3/HTTP başlıq filtri |
| **Zone 3A (AS65303 — CH)** | `192.0.2.0/24` | RFC 5737 | `R-AS65303` | `.10` `ORB-Router-T2A`<br>`.11` `ORB-Router-T2B` | İkinci tranzit ölkədəki rezidensial ötürücü qovşaqlar (Hop 2) |
| **Zone 3B (AS65303 — CH)** | `198.18.16.0/24` | RFC 2544 | `R-AS65303` | `.10` `Tier2-Standby-B` (`wg0: 10.99.0.22`)<br>`.11` `DeadDrop-Web`<br>`.12` `Tor-Onion-Portal` | Ehtiyat Tier-2 proksi, statik HTTPS məlumat səhifəsi və izolyasiya olunmuş servis |
| **Zone 4A (AS65304 — AZ)** | `198.18.17.0/24` | RFC 2544 | `R-AS65304` | `.10` `ORB-Home-Exit1`<br>`.11` `ORB-Home-Exit2` | Müəssisə ilə **eyni yerli ölkə/ISP** daxilindəki ev çıxış qovşaqları (`GeoIP: AZ`) |
| **Zone 4B (AS65304 — AZ)** | `198.18.18.0/24` | RFC 2544 | `R-AS65304` | `.10` `Tier1-L4Proxy-1`<br>`.11` `Tier1-L4Proxy-2`<br>`.12` `FastFlux-DNS`<br>`.13` `Phish-Staging` | Layer-4 SNI Passthrough proksilər, `.apt` üçün səlahiyyətli DNS (`TTL=30s`) və veb server |
| **Zone 5 (Enterprise AD)** | `10.10.20.0/24`<br>*(VPN: `10.212.134.0/24`)* | RFC 1918 | `FortiGate` (`10.10.20.1`) | `.10` `WinServer-AD-DC`<br>`.11` `Win10-Domain-PC`<br>`.12` `Zeek-Wazuh-SOC` (+`eth1` OOB, `eth2` SPAN) | FortiGate SSL-VPN perimetri, `victim.corp` AD domeni və tam paket/loq monitorinqi |

---

## 2. Cihazların Yandırılma Sırası (Staged Boot Order)

> [!warning] CPU və Disk Yüklənməsinin Qarşısının Alınması
> Serverdə 78 GB RAM kifayət etsə də, 12 fiziki CPU nüvəsində eyni saniyədə 21 QEMU maşınını qaldırmaq disk növbəsi yaradır. Aşağıdakı **4 qrup ardıcıllığına** əməl edin:

1. **Qrup 1 — Şəbəkə Nüvəsi (13 Cihaz):**
   - `R-IXP-East`, `R-IXP-West`, `R-AS65301..65304` + `SW-SafeHaven`, `SW-ORB-Pool1`, `SW-ORB-Pool2`, `SW-CloudOps-T2`, `SW-Domestic-ORB`, `SW-Frontline-VPS` + `SW-Victim-CorpLAN` (`viosl2`).
   - *Gözləmə müddəti:* ~60–90 saniyə (`SW-Victim-CorpLAN` QEMU üzərində açılıb `config_viosl2.py` skripti ilə konfiqurasiya olunana qədər).
2. **Qrup 2 — Perimetr Firewall və SOC Sensoru (2 Cihaz):**
   - `FortiGate-Victim` və `Zeek-Wazuh-SOC`.
3. **Qrup 3 — Windows Active Directory (2 Cihaz):**
   - Əvvəl `WinServer-AD-DC`, tam açıldıqdan 1–2 dəqiqə sonra `Win10-Domain-PC`.
4. **Qrup 4 — Aktiv Ssenari Linux/Kali Qovşaqları (10 Cihaz):**
   - `BPH-WireGuard-Hub`, `Kali-TeamServer`, `Kali-Operator`, `FastFlux-DNS`, `DeadDrop-Web`, `Tier1-L4Proxy-1`, `Tier2-LongHaul-A`, `ORB-Router-T1A`, `ORB-Router-T2A`, `ORB-Home-Exit1`.
   - *(Ehtiyat qovşaqları — `T1B`, `T2B`, `Exit2`, `Proxy-2`, `Standby-B` — yalnız ehtiyat/failover testlərində yandırın).*

---

## 3. Host-Host Konfiqurasiya Ardıcıllığı

### Addım 0 — Routerlər və Switch-lər (İlk Açılış NVRAM Möhürlənməsi)
`configs/01-routers-switches/` daxilindəki bütün 13 konfiqurasiya faylı `.unl` daxilində `<objects><configs>` bölməsinə gömülüdür:
1. **6 IOL L3 BGP Router** (`R-IXP-West`, `R-IXP-East`, `R-AS65301..65304`): İlk soyuq açılışda konsolda `Would you like to enter the initial configuration dialog? [yes/no]:` sualına **`no`** cavabı verin — həmin an gömülü konfiqurasiya avtomatik yüklənir. Ardınca **`enable` ➔ `wr`** yazıb NVRAM-a daimi həkk edin.
2. **6 IOL L2 Switch (`SW-*`) və `SW-Victim-CorpLAN` (`vIOS-L2`)**: `[yes/no]` soruşmadan birbaşa hazır adları ilə açılırlar, lakin port VLAN təyinatlarının növbəti reboot-larda silinməməsi üçün ilk açılışda hər birinə girib **`enable` ➔ `wr`** icra edin.
   > ⚠️ **`SW-Victim-CorpLAN` SPAN — SÖNDÜRÜLMÜŞ (2026-12-22, təsdiqlənmiş fix):** Bu `vIOS-L2` build-ində aktiv SPAN (`Gi0/0-3 rx → Gi1/0`) dataplane-i **kilidləyir** — VLAN 20-də TCP axınları steady-state-də belə qırılır (`"closed on receive"` — DC→Zeek http fetch xətasının əsl səbəbi bu idi), və monitor olunan portda **hər hansı link flap** (Windows VM reboot-u AD/domain join zamanı, və ya `Restart-NetAdapter`) forwarding-i **tam kilidləyir**: MAC address-table **boşalır**, CorpLAN-da heç nə danışmır (ARP həll olmur → `Destination host unreachable`). **Bərpa:** `no monitor session 1` (port `shut/no-shut` bounce TƏK BAŞINA açmır). **Qayda:** monitor olunan VM-lər reboot edərkən SPAN **OFF** qalmalıdır; NSM mirror-u yalnız bütün Windows reboot-ları bitəndən sonra, minimal scope ilə (`monitor session 1 source Gi0/0 both` — yalnız FortiGate uplink) aç və sonra VLAN 20-də TCP-nin işlədiyini yoxla. Təfərrüat: `configs/01-routers-switches/SW-Victim-CorpLAN.cfg`.

### Addım 1 — Linux/Kali Şəbəkə Qurulumu və Lab PKI
1. İkili interfeysi olan və çıxışı OOB-dan gedən SOC node-da (və ya ümumi Ubuntu node-larda) `configure_linux_network.sh`, çıxışı **BGP laboratoriyasında (`eth0`)** qalmalı olan `Kali-Operator` və `Kali-TeamServer` maşınlarında isə onların öz xüsusi skriptlərini işlədin:
   ```bash
   # Zeek-Wazuh-SOC və ya standart Ubuntu node-ları üçün:
   sudo bash configs/02-network-and-pki/configure_linux_network.sh Zeek-Wazuh-SOC
   # Kali-Operator üçün (default route eth0-da qalır, eth1 yalnız OOB SSH olur):
   sudo bash configs/03-zone1-management/kali_operator_mgmt_setup.sh
   ```
2. `Kali-Operator` üzərində PKI zəncirini yaradın:
   ```bash
   bash configs/02-network-and-pki/build_lab_pki.sh ~/lab-pki-out
   ```

### Addım 2 — `FortiGate-Victim` (`Qemu NIC = e1000`)
PNETLab-da `FortiGate-Victim` qovşağının şəbəkə kartı `e1000` olmalıdır. FortiGate CLI-ya (`telnet 192.168.50.102 30146`) daxil olub əvvəl sınaq lisenziyasının `vdom-max=1` portal limitinə görə zavod portalını təmizləyin (`config vpn ssl web portal` → `purge` → `y` → `end`), ardınca `configs/06-enterprise-and-soc/FortiGate-Perimeter.conf` faylını tətbiq edin (və ya `FortiGate-Full-Backup.conf` ilə birbaşa restore edin). Yoxlama:
```fortios
get system interface physical
get router info routing-table all
```
*(Burada `port3`-ün `192.168.50.x` DHCP IP aldığı, əsas `0.0.0.0/0` marşrutunun isə `port1` `100.64.17.1` üzərində olduğu görünməlidir).*

### Addım 3 — `WinServer-AD-DC` və `Win10-Domain-PC`
1. *(QEMU 2.4.0 qeydi: `Win10-Domain-PC` açılmazdan əvvəl PNETLab GUI `Qemu Options`-dan dəstəklənməyən `hv_reset,hv_vpindex,hv_runtime,hv_synic,hv_stimer` bayraqları silinməlidir).*
2. `Zeek-Wazuh-SOC` (`http://10.10.20.12:8080/sim-internet-root-ca.cer`) üzərindən Root CA sertifikatını hər iki maşının `C:\sim-internet-root-ca.cer` yoluna endirin.
3. `WinServer-AD-DC` üzərində `windows_ad_dc_setup.ps1` işlədin (1-ci icra AD quraşdırıb reboot edir; 2-ci icra `.apt -> 198.18.18.12` DNS Conditional Forwarder, Root CA və `e.mammadov` istifadəçisini yaradır).
4. `Win10-Domain-PC` üzərində `windows_client_setup.ps1` işlədib `victim.corp` domeninə qoşun (Firefox `ImportEnterpriseRoots = 1` daxil olmaqla).
5. Hər iki maşında **Administrator PowerShell** açıb Wazuh Agent (`v4.14.12`) qoşun:
   ```powershell
   irm -UseBasicParsing http://10.10.20.12:8080/agent.ps1 | iex
   ```

### Addım 4 — `Zeek-Wazuh-SOC` (`10.10.20.12`)
Canlı sistemdə `vIOS-L2` SPAN deaktiv saxlanıldığı üçün əsas SOC telemetriyası **FortiGate → Wazuh Manager (`UDP/515`)** birbaşa Syslog axını və xüsusi `100510 / 100511` qaydaları üzərindən işləyir (`rsyslogd` `UDP/514` portunu tutduğu üçün `UDP/515` istifadə olunur):
```bash
sudo bash configs/02-network-and-pki/configure_linux_network.sh Zeek-Wazuh-SOC
sudo bash configs/06-enterprise-and-soc/wazuh_soc_manager_setup.sh
```
*(Qeyd: Əlavə olaraq passiv Zeek paket analizi skripti `configs/06-enterprise-and-soc/zeek_wazuh_soc_setup.sh` daxilində saxlanılıb).*

### Addım 5 — Zone 1 WireGuard Konsentratoru və İdarəetmə
1. `BPH-WireGuard-Hub` (`198.51.100.12`): `sudo bash configs/03-zone1-management/wireguard_hub_setup.sh /etc/wireguard/mesh-export`
2. `Kali-Operator` (`198.51.100.10`, egress lab `eth0`-da qalır, OOB SSH `eth1`-də):
   ```bash
   sudo bash configs/03-zone1-management/kali_operator_mgmt_setup.sh
   sudo bash configs/03-zone1-management/workstation_setup.sh ~/operator-wg0.conf
   ```
3. `Kali-TeamServer` (`198.51.100.11`, egress lab `eth0`-da, yalnız `wg0: 10.99.0.11:8443` dinləyir):
   ```bash
   sudo bash configs/03-zone1-management/backend_server_setup.sh ~/backend-wg0.conf
   ```

### Addım 6 — Zone 2, Zone 3 və Zone 4 DNS, Reverse-Proxy və Tranzit Relay Xidmətləri
1. **`FastFlux-DNS` (`198.18.18.12`):**
   ```bash
   sudo bash configs/04-dns-and-web-services/dns_server_setup.sh
   ```
   (`systemd-resolved`-i söndürür, `dnsmasq` üzərində `listen-address=127.0.0.1,198.18.18.12`, `bind-dynamic`, `local-ttl=30` və `.apt` rekordlarını aktivləşdirir).
2. **`Tier2-LongHaul-A` (`198.18.14.10`, `wg0: 10.99.0.21`):**
   - `tier2a-wg0.conf` ilə `wg-quick@wg0` aktiv edilir və Lab PKI `tier2-edge` sertifikatı `/etc/nginx/certs/c2.{crt,key}` kimi köçürülür.
   - `nginx 1.31.9 + OpenSSL 3.6.2 + phuslu/nginx-ssl-fingerprint` yığılır və `PROXY protocol` + `JA3 allowlist` rejimi işə salınır:
   ```bash
   bash configs/05-relay-c2-infra/tier2_ja3_build.sh
   sudo bash configs/05-relay-c2-infra/tier2_ja3_redirector.sh learn plain     # ilkin JA3 tutma
   sudo bash configs/05-relay-c2-infra/tier2_ja3_redirector.sh enforce proxy   # Tier1 hazır olduqda
   ```
3. **`Tier1-L4Proxy-1` (`198.18.18.10`):**
   ```bash
   sudo bash configs/05-relay-c2-infra/tier1_l4_passthrough.sh proxy
   ```
   (`libnginx-mod-stream` + `ssl_preread on;` + `proxy_protocol on;` ilə TLS açarı saxlamadan axını `198.18.14.10:443` ünvanına ötürür).
4. **3 Tranzit Relay Qovşağı (`ORB-Router-T1A`, `ORB-Router-T2A`, `ORB-Home-Exit1`):**
   ```bash
   sudo bash configs/05-relay-c2-infra/transit_relay_node_setup.sh ORB-Router-T1A ~/orbt1a-wg0.conf
   sudo bash configs/05-relay-c2-infra/transit_relay_node_setup.sh ORB-Router-T2A
   sudo bash configs/05-relay-c2-infra/transit_relay_node_setup.sh ORB-Home-Exit1
   ```
5. **Köməkçi HTTPS Veb Serverlər (`DeadDrop-Web` `198.18.16.11`, `Phish-Staging` `198.18.18.13` — istəyə bağlı):**
   ```bash
   sudo bash configs/04-dns-and-web-services/static_https_web_setup.sh DeadDrop-Web fullchain.pem privkey.pem
   ```

---

## 4. Bütün Trafik Axınlarının Paket Səviyyəsində Təhlili

### 4.1. FLOW A — Çoxqatlı Relay və GeoIP-Qorumalı SSL-VPN Bağlantısı (`A1 ➔ A5`)

```mermaid
sequenceDiagram
    participant Op as "Kali-Operator (198.51.100.10)"
    participant WG as "BPH-WG-Hub (10.99.0.1)"
    participant R1 as "ORB-T1A (203.0.113.10 - NL)"
    participant R2 as "ORB-T2A (192.0.2.10 - CH)"
    participant R3 as "ORB-Home-Exit1 (198.18.17.10 - AZ)"
    participant FGT as "FortiGate-Victim (100.64.17.2:443)"
    participant PC as "Win10-Domain-PC (10.10.20.11)"

    Op->>WG: WireGuard UDP/51820 (10.99.0.10 -> 10.99.0.31)
    WG->>R1: WG Tunel Daxili Ötürmə
    R1->>R2: Hop 1 -> Hop 2 (SRC: 203.0.113.10 -> DST: 192.0.2.10)
    R2->>R3: Hop 2 -> Hop 3 (SRC: 192.0.2.10 -> DST: 198.18.17.10)
    R3->>FGT: TLS/443 SSL-VPN (SRC: 198.18.17.10 [GeoIP=AZ!] -> DST: 100.64.17.2)
    Note over FGT: GeoIP=AZ təsdiqlənir! Pool IP: 10.212.134.200 verilir
    Op->>PC: Split-Tunnel ppp0 üzərindən (SRC: 10.212.134.200 -> DST: 10.10.20.11)
```

**Hər addımda IP başlığının dəyişməsi:**
- **Zone 1 daxilində:** Xarici paket `198.51.100.10 ➔ 198.51.100.12:51820` (UDP WireGuard).
- **Zone 2 ↔ Zone 3 arasında:** `203.0.113.10 ➔ 192.0.2.10` (`eBGP` üzərindən `AS65302 ➔ AS65303`).
- **Zone 4 ↔ FortiGate WAN arasında:** `198.18.17.10 ➔ 100.64.17.2:443`. FortiGate yalnız bu son başlığı görür (`GeoIP: AZ`).
- **Müəssisə LAN-ı daxilində (`SW-Victim-CorpLAN`):** FortiGate-də `set nat disable` olduğu üçün daxili paket `10.212.134.200 ➔ 10.10.20.11` kimi görünür.

---

### 4.2. FLOW B — AD DNS, Layer-4 SNI Passthrough və Layer-7 TLS/JA3 Yoxlaması (`B1 ➔ B4`)

```mermaid
sequenceDiagram
    participant Win as "Win10-PC (10.10.20.11)"
    participant AD as "WinServer-AD-DC (10.10.20.10)"
    participant DNS as "FastFlux-DNS (198.18.18.12)"
    participant T1 as "Tier1-L4Proxy-1 (198.18.18.10)"
    participant T2 as "Tier2-LongHaul-A (198.18.14.10)"
    participant BE as "Backend-Server (wg0: 10.99.0.11:8443)"

    Win->>AD: DNS Sorğu: cdn.edge-telemetry.apt?
    AD->>DNS: Conditional Forwarder (.apt -> 198.18.18.12)
    DNS-->>AD: A Rekordu: 198.18.18.10 (TTL=30s)
    AD-->>Win: 198.18.18.10
    Win->>T1: TLS ClientHello (SNI: cdn.edge-telemetry.apt, Win10 JA3)
    Note over T1: Şifrə AÇILMIR! SNI oxunur + PROXY Protocol əlavə edilir
    T1->>T2: PROXY TCP4 100.64.17.2 ... + Orijinal TLS ClientHello
    Note over T2: TLS ilk dəfə açılır! Win10 JA3 + HTTP Header yoxlanılır
    T2->>BE: WireGuard wg0 (10.99.0.21 -> 10.99.0.11:8443)
    BE-->>Win: HTTP 200 JSON Cavab (eyni zəncirlə geri)
```

> [!check] Niyə `Tier-1` L4 Passthrough, `Tier-2` isə L7 TLS Terminasiya Edir?
> Əgər `Tier-1` TLS şifrəsini özündə açsaydı (Layer-7 proxy), `Tier-2` ilə yeni TLS əlaqəsi quranda `Tier-2` yalnız `Tier-1`-dəki Nginx/OpenSSL-in `JA3` barmaq izini görəcəkdi. **Layer-4 `ssl_preread`** sayəsində:
> 1. Ön xətt `Tier-1` serverində **heç bir özəl TLS açarı (`privkey.pem`) saxlanılmır**.
> 2. Orijinal `ClientHello` bayt-bayt `Tier-2`-yə çatır və müştərinin həqiqi **JA3** imzası qorunur.
> 3. **`PROXY protocol`** sayəsində `Tier-2` paketin `198.18.18.10`-dan yox, əslində `100.64.17.2`-dən (FortiGate WAN) gəldiyini də bilir.

---

## 5. Tunel-İçində-Tunel MTU və MSS Riyaziyyatı

Çoxqatlı tunellərdə ən böyük praktiki problem: `ping` işlədiyi halda HTTPS, RDP və ya SMB-nin **0 baytda donmasıdır** (*PMTUD Blackhole*). Buna görə labda aşağıdakı dəqiq ölçü pillələri qurulub:

| Qat / İnterfeys | MTU (Bayt) | Əlavə Başlıq Yükü | Təhlükəsiz TCP MSS | Harada Tənzimlənib? |
| :--- | :---: | :--- | :---: | :--- |
| **Fiziki / Virtual Ethernet (`eth0`)** | `1500` | Standart L2/L3 (`40B` IP+TCP) | `1460` | Bütün IOL və QEMU portları |
| **Host Uzaqdan Giriş (`ipsec1`)** | `1422` | Xarici IPsec ESP/UDP (`~78B`) | `1360` | `R-IXP-East e0/3`: `ip tcp adjust-mss 1360` |
| **Zone 1 WireGuard (`wg0`)** | `1400` | WireGuard IPv4/UDP (`60–80B`) | `1360` | `wireguard_hub_setup.sh` (`MTU = 1400`) |
| **FortiGate SSL-VPN (`ppp0`)** | `1300` | TLS + PPP + TCP/IP (`~95B`) | `1260–1300` | `FortiGate-Perimeter.conf` (`tcp-mss 1300`) |
| **Əlavə Daxili Pivoting Tuneli (varsa)** | `1180` | İkinci qat TLS/Yamux (`~95B`) | `1140` | `iptables TCPMSS --clamp-mss-to-pmtu` |

---

## 6. Müdafiə və Analiz (SOC / Wazuh SIEM / Syslog / AD Loq Korrelyasiyası)

```mermaid
flowchart LR
    PC["Win10-PC (10.10.20.11)"] --- SW["SW-Victim-CorpLAN (vIOS-L2 VLAN 20)"]
    DC["WinServer-AD-DC (10.10.20.10)"] --- SW
    FGT["FortiGate (10.10.20.1)"] --- SW
    FGT ==>|"UDP/515 Remote Syslog"| ZEEK_IP["Zeek-Wazuh-SOC (ens3: 10.10.20.12)"]
    DC -.->|"Wazuh Agent TCP/1514 (EID 4624/4768/5145)"| ZEEK_IP
    PC -.->|"Wazuh Agent TCP/1514"| ZEEK_IP
```

### SOC Analitiki Hansı Loqda Nəyi Görür?
1. **Wazuh SIEM Alertləri (`/var/ossec/logs/alerts/alerts.json` — `UDP/515` FortiGate Syslog):**
   - **`Rule 81622` (`level 3` — `Fortigate: VPN user connected`):**
     `subtype="vpn" action="tunnel-up" remip=198.18.17.10 tunnelip=10.212.134.200 user="vpn.contractor"`
     Analitik daxili `10.212.134.200` tunel IP-sinin yalnız yerli `AS65304` çıxış nöqtəsinə (`198.18.17.10`) bağlandığını görür (`AS65301` görünmür).
   - **`Rule 100510` (`level 6` — `CorpLAN outbound session to monitored external edge`):**
     `srcip=10.10.20.11 -> dstip=198.18.18.10:443`, `transip=100.64.17.2`, `policyname="CorpLAN-to-WAN"`.
     Perimetr yalnız ön `Tier1` (`198.18.18.10`) ünvanını görür; `Tier2` (`198.18.14.10`) və `Backend` (`198.51.100.11`) firewall loquna düşmür.
   - **`Rule 100511` (`level 7` — `Routed SSL-VPN tunnel traffic to CorpLAN`):**
     `srcip=10.212.134.200 -> dstip=10.10.20.10`, `srcintf="ssl.root"`, `policyname="SSLVPN-to-CorpLAN"`, `trandisp="noop"` (`set nat disable` sayəsində SNAT yoxdur).
   - **`Rule 100512` (`level 10` — `SOC CRITICAL: Contractor SSL-VPN pool authenticated to AD as internal user`):**
     Domain Controller (`Agent=SRV`) üzərində `EventID 4624` (`Rule 60106/92657`) mənbə ünvanı `10.212.134.x` olduqda dərhal kritik `Level 10` həyəcan siqnalı yaradır (`ad_user=e.mammadov`, `src=10.212.134.200`, `workstationName=KALI-OPERATOR`).
2. **Zeek Şəbəkə Loqları (`/opt/zeek/logs/current/`):**
   - `conn.log`: Hər TCP/UDP sessiyasının müddəti, bayt həcmi və periodik intervalı (*beaconing jitter* təhlili üçün).
   - `dns.log`: `10.10.20.11 ➔ 10.10.20.10` və `10.10.20.10 ➔ 198.18.18.12` sorğuları, `TTLs = 30.0` (qısa ömürlü DNS qeydlərinin aşkarlanması).
   - `ssl.log` & `x509.log`: `server_name` (`SNI`), müştəri `ja3` və server `ja3s` imzaları, sertifikat zəncirinin `validation_status = ok` olub-olmaması.
   - `weird.log`: Paket təkrarlanması və ya qeyri-standart TCP bayraqları (`RX-only` SPAN sayəsində təmiz qalır).
3. **Windows AD & Endpoint Event ID-ləri:**
   - `Event ID 4624` (Logon Type 3 / 10): `Source Network Address = 10.212.134.200` (`nat disable` sayəsində firewall IP-si yox, birbaşa VPN hovuz IP-si görünür!).
   - `Event ID 4768 / 4769`: Kerberos TGT/TGS bilet sorğuları.
   - `Event ID 5140 / 5145`: Şəbəkə paylaşımlarına (`SMB`) giriş.

---

## 7. Genişləndirilmiş Şəbəkə, Kriptoqrafiya və Təhlükəsizlik Terminləri Lüğəti

### A. Marşrutlaşdırma və ISP Nüvəsi Terminləri
- **AS (`Autonomous System`) & ASN:** Vahid marşrutlaşdırma siyasətinə malik müstəqil şəbəkə (provayder, dövlət qurumu, iri şirkət) və onun qlobal nömrəsi (`AS65000–65304` özəl lab diapazonudur: RFC 6996).
- **eBGP vs iBGP:** Fərqli AS-lər arasında marşrut mübadiləsi **eBGP** (*AD=20*, hop sayğacı olaraq `AS-PATH` istifadə edir); eyni AS-in öz routerləri arasında mübadilə **iBGP** (*AD=200*) adlanır.
- **`AS-PATH` Loop Prevention:** BGP routeri elan olunan marşrutun `AS-PATH` siyahısında öz ASN nömrəsini görərsə, halqa (loop) yaranmasın deyə həmin marşrutu rədd edir.
- **`next-hop-self`:** eBGP-dən öyrənilən marşrut iBGP qonşusuna ötürülərkən xarici P2P link IP-si dəyişdirilmir; `next-hop-self` routerə tapşırır ki, növbəti addım kimi öz daxili IP-sini yazsın.
- **IXP (`Internet Exchange Point`):** Provayderlərin tranzit haqqı ödəmədən birbaşa bir-birinə qoşulduğu mərkəzi mübadilə nöqtəsi.
- **RIB vs FIB (CEF):** **RIB** (*Routing Information Base* — `show ip route`) bütün protokolların toplandığı idarəetmə cədvəlidir; **FIB** (*Forwarding Information Base* / Cisco `ip cef`) paketləri mikrosaniyədə yönləndirən optimallaşdırılmış cədvəldir.
- **Administrative Distance (AD):** Eyni şəbəkəyə iki fərqli protokoldan yol gələndə routerin hansına inanacağını təyin edən etibarlılıq rəqəmi (kiçik olan qalib gəlir: `Connected = 0`, `Static = 1`, `FortiOS DHCP = 5`, `eBGP = 20`, `OSPF = 110`, `iBGP = 200`, `Cisco DHCP = 254`).
- **`Null0` Discard Route (`AD 250`):** Yüksək AD (`250`) ilə yazılan qoruyucu ümumi marşrut; dəqiq alt-şəbəkə aktivdirsə ona mane olmur, çökübsə paketi `0.0.0.0/0` ilə çölə qaçmağa qoymayıb zibil qutusuna (`Null0`) atır.
- **RFC Xüsusi IP Blokları:**
  - `RFC 1918` (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`): Şirkət/ev daxili özəl IP-lər (internetdə marşrutlanmır).
  - `RFC 6598` (`100.64.0.0/10`): Provayder səviyyəli `CGNAT` bloku (labda BGP `/30` tranzit xətləri üçün istifadə olunub).
  - `RFC 5737` (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`): Rəsmi sənədləşmə və nümunə blokları (real internetdə heç bir sayta məxsus deyil).
  - `RFC 2544` (`198.18.0.0/15`): Şəbəkə sınaq və laboratoriya avadanlıqları üçün ayrılmış blok.

### B. Host İzolyasiyası, Firewall və VPN Terminləri
- **OOB (`Out-of-Band Management`):** Əsas şəbəkə çöksə və ya bağlansa belə cihazı idarə etmək üçün ayrılmış müstəqil fiziki/virtual kanal (`eth1` / `port3` → `192.168.50.0/24`).
- **PBR (`Policy-Based Routing` / Linux `ip rule`):** Adi marşrutlaşdırma yalnız `Destination IP`-yə baxır; PBR isə `Source IP` (`from 192.168.50.x lookup 200`) əsasında ayrıca marşrut cədvəli seçir.
- **RPF (`Reverse Path Forwarding` — Strict vs Feasible/Loose):** Saxta IP (`IP Spoofing`) qoruması. **Strict RPF** paketin gəldiyi portun həmin mənbəyə ən yaxşı çıxış yolu olmasını tələb edir; **Loose/Feasible RPF** (`rp_filter=2`) isə həmin mənbəyə cədvəldə keçərli yolun olmasını yoxlayır (çoxportlu maşınlarda asimmetrik kəsilmənin qarşısını alır).
- **NAT Overload (PAT / SNAT):** Daxili IP-lərin tək xarici IP və fərqli mənbə portları (`1024–65535`) ilə çölə çıxarılması.
- **Split-Tunneling vs Full-Tunneling:** **Full-tunnel** bütün trafiki (`0.0.0.0/0`) VPN-ə salır; **Split-tunnel** isə yalnız konkret daxili subnetləri (`10.10.20.0/24`) VPN-ə göndərib qalan trafiki yerli şəbəkədə saxlayır.
- **Routed VPN (`nat disable`) vs SNAT VPN (`nat enable`):** SNAT aktiv olduqda bütün VPN istifadəçiləri daxili serverlərə firewall-un öz LAN IP-si (`10.10.20.1`) kimi görünür; `nat disable` olduqda hər VPN müştərisi öz unikal VPN IP-si (`10.212.134.x`) ilə görünür.
- **WireGuard:** Müasir kriptoqrafiya (`ChaCha20-Poly1305`, `Curve25519`) üzərində işləyən, çox az başlıq yükü olan sürətli L3 UDP VPN tuneli.
- **ORB (`Operational Relay Box`):** Sabit datasentr serverləri əvəzinə coğrafi paylanmış kənar/ev tipli marşrutlaşdırıcılardan ibarət aralıq ötürücü qatı.
- **GeoIP Override:** Firewall-da xüsusi IP bloklarına süni olaraq ölkə kimliyi (`AZ`, `NL`, `CH`, `RU`) təyin etmək.

### C. TLS, PKI, Proksi və DNS Terminləri
- **TLS `ClientHello` & `SNI` (`Server Name Indication`):** HTTPS bağlantısının ilk paketidir. Eyni IP-də çoxlu sayt ola bildiyi üçün müştəri hansı domenə qoşulmaq istədiyini `ClientHello` içindəki `SNI` sahəsində açıq mətnlə göndərir.
- **Layer-4 Stream SNI Passthrough (`ngx_stream_ssl_preread_module`):** Proksi TLS şifrəsini açmır (sertifikat/açar saxlamır), yalnız ilk paketdəki `SNI` adını oxuyub bütün TCP axınını olduğu kimi arxa serverə ötürür.
- **`PROXY Protocol` (HAProxy Standard):** L4 proksi TCP paketini arxa serverə ötürəndə mənbə IP proksinin öz IP-sinə dəyişir; `PROXY protocol` axının ilk sətrinə `PROXY TCP4 <Real_Client_IP> ...` yazaraq müştərinin əsl IP-sini arxa serverə çatdırır.
- **JA3 / JA3S / JA4:** `ClientHello` (`JA3` / `JA4`) və `ServerHello` (`JA3S`) içindəki TLS parametrlərindən çıxarılan rəqəmsal barmaq izi. IP və ya domen dəyişsə belə, müştəri proqramının (məs. Python `requests`, `curl`, Go və ya Windows `WinHTTP`) kitabxana imzası eyni qalır.
- **PKI (`Root CA` ➔ `Intermediate CA` ➔ `Leaf Cert` + `SAN`):**
  - **Root CA:** Əməliyyat sisteminin və brauzerin qeyd-şərtsiz güvəndiyi kök sertifikat.
  - **Intermediate CA:** Kök açarı riskə atmamaq üçün Root CA tərəfindən səlahiyyətləndirilmiş aralıq imzalayıcı.
  - **SAN (`Subject Alternative Name`):** Müasir brauzerlər köhnə `CN` (*Common Name*) sahəsinə yox, yalnız `SAN` içindəki `DNS:...` və `IP:...` siyahısına baxır.
- **Authoritative vs Recursive DNS:** **Recursive DNS** (məs. `WinServer-AD-DC`, `8.8.8.8`) cavabı tapana qədər digər serverləri sorğulayan vasitəçidir; **Authoritative DNS** (`FastFlux-DNS: 198.18.18.12`) isə domenin əsl sahibi olub dəqiq IP cavabını verən mənbədir.
- **DNS Conditional Forwarder:** Recursive DNS serverə verilən qayda: *"Əgər sorğu `.apt` ilə bitirsə, internetə yox, birbaşa `198.18.18.12`-yə soruş."*
- **DNS `TTL` (`Time-To-Live`):** DNS cavabının müştəri və aralıq DNS keşində neçə saniyə saxlanacağını göstərən vaxt (`30s` olduqda müştəri hər 30 saniyədən bir yeni IP yoxlayır).

### D. Switch Mirroring və NSM (`Zeek`) Terminləri
- **SPAN (`Switched Port Analyzer` / Port Mirroring):** Switch portlarından keçən trafikin kopyasının şəbəkə sensoruna göndərilməsi.
- **`RX-only` vs `Both` SPAN:** Eyni VLAN daxilində A cihazından B cihazına gedən kadr A portuna **daxil olur (`rx`)** və B portundan **çıxır (`tx`)**. Bütün portlarda `both` seçilsə, sensor eyni kadrı **2 dəfə** alır; bütün portlarda yalnız **`rx`** seçildikdə isə hər kadr sensora dəqiq **1 dəfə** düşür.
- **`PROMISC` (Promiscuous Mode):** Adi rejimdə şəbəkə kartı öz MAC ünvanına aid olmayan kadrları rədd edir; `promisc on` kartı gələn bütün SPAN kadrlarını nüvəyə (`Zeek`-ə) ötürməyə məcbur edir.
- **NIC Hardware Offloading (`GRO`, `LRO`, `TSO`, `GSO`):** Performans üçün virtual/fiziki şəbəkə kartının bir neçə `1500` baytlıq TCP paketini birləşdirib `8000–64000` baytlıq tək nəhəng paket kimi əməliyyat sisteminə verməsi. NSM sensorlarında (`eth2`) bu mütləq **söndürülməlidir** (`ethtool -K eth2 gro off lro off tso off gso off`), əks halda `Zeek` səhv checksum və pozulmuş paket ölçüləri görür.

---

## 8. Diaqnostika və Troubleshooting Yaddaş Kitabçası

### 1) BGP və Real İnternet NAT Yoxlaması (`R-IXP-East` CLI)
```ios
show ip interface brief                ! Ethernet0/3 192.168.50.x DHCP IP alıbmı?
show ip bgp summary                    ! Bütün qonşularda State/PfxRcd rəqəm göstərirmi?
show ip route 0.0.0.0                  ! DHCP default route aktivdirmi?
ping 8.8.8.8 source Loopback0          ! BGP nüvəsindən real internet işləyirmi?
show ip nat translations               ! Daxili VM-lərin NAT cədvəli yaranırmı?
```

### 2) İki-Portlu Linux/Kali Hostlarda Marşrut Yoxlaması
```bash
ip -4 addr show                        # eth0 (lab IP) və eth1 (192.168.50.x DHCP) aktivdirmi?
ip rule show                           # priority 100: from 192.168.50.x lookup 200 varmı?
ip route get 100.64.17.2               # Lab WAN-a gedən yol eth0-ı göstərirmi? (Mütləq eth0 olmalıdır!)
ip route get 8.8.8.8                   # İnternet yolu işləyirmi?
```

### 3) `vIOS-L2` SPAN və `Zeek` Paket Tutma Yoxlaması
```ios
! SW-Victim-CorpLAN CLI:
show monitor session 1
```
```bash
# Zeek-Wazuh-SOC terminalında (Win10-dan 10.10.20.10-a ping gedərkən):
ip -d link show eth2                   # PROMISC və UP görünməlidir
sudo tcpdump -ni eth2 -c 10 icmp       # Hər Echo Request/Reply təkrarsız (1 ədəd) görünməlidir
```

### 4) DNS və TLS Sertifikat Zənciri Yoxlaması
```bash
# DNS həlli (FastFlux-DNS 198.18.18.12 üzərindən):
dig @198.18.18.12 cdn.edge-telemetry.apt +noall +answer +ttlid

# Tier-1 L4 SNI Passthrough -> Tier-2 TLS Zənciri testi:
openssl s_client -connect 198.18.18.10:443 -servername cdn.edge-telemetry.apt -CAfile ./lab-pki-out/root/sim-internet-root-ca.pem
```
### 5) PNETLab Canlı Qurulum Təcrübəsindən Kritik Qeydlər
- **`FortiGate` QEMU NIC Sürücüsü (`e1000`):** `QEMU 2.4.0` mühitində FortiGate `virtio-net-pci` istifadə etdikdə `ICMP (ping)` işləsə də, NAT-dan keçən `TCP (SSH/SCP/HTTPS)` paketlərinin checksum-u pozulur. `FortiGate` qovşağında **Qemu NIC = `e1000`** seçilməlidir (Trial veb interfeysi isə `http://<port3_IP>/` `port 80` üzərindən açılır).
- **Cisco `vIOS-L2` `err-disabled (loopback)` Qoruması:** Qoşulu VM-lər yenidən başladıqda virtual körpü `keepalive` kadrlarını əks etdirib portu bağlamasın deyə `SW-Victim-CorpLAN` üzərində `no errdisable detect cause all` və portlarda `no keepalive` aktiv saxlanmalıdır.
- **Ubuntu 22.04 `dnsmasq (2.91)` Uzaq Alt-Şəbəkə Cavabı + Boot Yarışı:** `/etc/dnsmasq.d/lab-zones.conf` daxilində `listen-address=127.0.0.1,198.18.18.12` **və `bind-dynamic`** yazılmalıdır. `listen-address` `--local-service` rejimini söndürüb başqa subnetlərdən (`10.10.20.0/24`, `100.64.17.2`) gələn sorğulara cavab verməyi açır; `bind-dynamic` isə (`bind-interfaces`-dən fərqli olaraq) `198.18.18.12` IP-si `dnsmasq`-dan **sonra** qalxsa belə ona bağlanır — beləcə boot anında IP gec gələndə `dnsmasq` sıradan çıxmır. *(Əvvəl `bind-interfaces` idi.)*
- **⚠️ `netplan`-da statik IP + marşrutlar DEKLARATİV olmalıdır (Zeek/FastFlux `dig` nasazlığının KÖK SƏBƏBİ):** Lab IP-si və marşrutları yalnız imperativ (`ip addr add` / `ip route`) qoyulduqda, `netplan` faylı interfeysi **ünvansız** elan etsə, istənilən sonrakı `netplan apply` / `systemd-networkd` reload (hətta OOB NIC-də DHCP hadisəsi) IP-ni və bütün lab marşrutlarını **səssizcə silir**. Bərpa servisi yalnız **boot-da** işlədiyi üçün (reboot olmadan heç nə geri qaytarmır) `198.18.18.12` əlçatmaz olub `dig ... timed out` verir. **Həll:** `configs/02-network-and-pki/configure_linux_network.sh` artıq `/etc/netplan/99-lab-manual.yaml`-a birbaşa `addresses: [<LAB_IP>]` + `routes:` (dual-homed node-larda lab-subnetləri `${IF0}`-dan, tək-NIC node-larda isə `0.0.0.0/0` lab-şlüzdən) yazır — yəni `networkd` özü IP-yə sahib çıxır və `netplan apply` onu bir daha uçura bilmir. Fayl 0600 icazə ilə yazılır (netplan "Permissions too open" xəbərdarlığının qarşısını alır).
- **Yoxlama (hər lab Linux node-unda bir dəfə):** `ip route show dev ens3 | grep static` — lab marşrutları `proto static` (netplan/networkd) kimi görünməlidir; `dig @198.18.18.12 cdn.edge-telemetry.apt +short` → `198.18.18.10`.
- **Kali-Operator OOB idarəetmə + lab egress (fərqli dizayn):** Operator maşınında egress **LAB-da** qalmalıdır (eth0 → 198.51.100.1 → BGP → Cloud0 NAT; `traceroute`-da router hopları görünür), idarəetmə isə eth1-in OOB DHCP IP-sinə (192.168.50.x) SSH ilə. Buna görə `configure_linux_network.sh` **işlədilmir** (o, dual-homed node-da default-u OOB-a qoyur). Əvəzinə `configs/03-zone1-management/kali_operator_mgmt_setup.sh`: (1) köhnə skriptin `99-lab-unmanaged.conf`-da `eth1`-i unmanaged etməsini düzəldir (NM eth1-i idarə etsin), (2) eth1 profilini `never-default` + `ignore-auto-dns` edir, (3) `op-lab-egress.sh` + `lab-network-setup.service` override ilə boot-da default-u eth0-da saxlayır (köhnə skriptin boot-da egress-i OOB-a keçirmə landmine-ini neytrallaşdırır). İdarəetmə return-path PBR tələb etmir, çünki tunel mənbələri 192.168.50.0/24-ə SNAT olunur (connected route cavab verir). `kali:kali`, mgmt IP indi **192.168.50.193**.


---

## 9. Tam Qurulum Jurnalı, Konfiqurasiya İnventarı və As-Built Yekun Qeydlər

> [!success] Yekun Status (2026-12-27 — `34 / 34` Qovşaq Tamamlandı!)
> Laboratoriyadakı **bütün `34 / 34` qovşağın hamısı** (`12` Cisco IOL BGP/L2 + `1` Cisco `vIOS-L2` + `21` QEMU VM — əsas və bütün ehtiyat/köməkçi qovşaqlar daxil olmaqla) canlı mühitdə eyni vaxtda işləyir (`cəmi 26 GB / 76 GB RAM`, `Load ~1.37`), NVRAM və deklarativ Netplan səviyyəsində kalıcı edilib, Windows AD/Client Wazuh Agentləri (`001 WIN-10ENT`, `002 SRV`) aktivdir və bütün şəbəkə + SIEM axınları `100%` təsdiqlənib.

---

### 9.1. Lokal Qovluqdakı Bütün Konfiqurasiya Fayllarının Tam İnventarı (`~/Documents/PnetLab-Labs/APT`)

| Qovluq / Fayl | Hədəf Qovşaq(lar) | Təyinatı və Son Yenilənmə |
| :--- | :--- | :--- |
| `apt_global_infra.unl` | PNETLab Topologiyası | 34 qovşaq və 41 şəbəkəni birləşdirən əsas PNETLab XML topologiya faylı |
| `apt_global_ip_plan.csv` | Bütün Qovşaqlar | Bütün BGP `/30` P2P xətləri, LAN blokları və interfeys–IP cədvəli |
| `apt_global_infra_topology.svg` / `.png` | Vizual Xəritə | 5 Avtonom Sistem, OOB/Cloud0 və axınları göstərən vektor/piksel sxem |
| `configs/01-routers-switches/R-IXP-West.cfg` | `R-IXP-West` (`AS65000`) | Qərb IXP nüvə routeri (`iBGP` + `AS65301`/`AS65302` `eBGP`) |
| `configs/01-routers-switches/R-IXP-East.cfg` | `R-IXP-East` (`AS65000`) | Şərq IXP routeri (`e0/3` Cloud0 DHCP NAT Overload, `PROTECT-REAL-LAN` ACL, `adjust-mss 1360`) |
| `configs/01-routers-switches/R-AS65301-SafeHaven.cfg` | `R-AS65301` (`Zone 1`) | `198.51.100.0/24` şlüzü və `eBGP` tranzit elanı |
| `configs/01-routers-switches/R-AS65302-Transit1.cfg` | `R-AS65302` (`Zone 2`) | `203.0.113.0/24` və `198.18.14.0/24` şlüzü, çoxxətli `eBGP` |
| `configs/01-routers-switches/R-AS65303-Transit2.cfg` | `R-AS65303` (`Zone 3`) | `192.0.2.0/24` və `198.18.16.0/24` şlüzü, `eBGP` |
| `configs/01-routers-switches/R-AS65304-DomesticISP.cfg` | `R-AS65304` (`Zone 4`) | `198.18.17.0/24`, `198.18.18.0/24` və FortiGate WAN (`100.64.17.0/30` `e1/1`) şlüzü |
| `configs/01-routers-switches/SW-*.cfg` (6 fayl) | 6× IOL L2 Switch | Hər zonanın L2 paylayıcı kommutatoru (`portfast`, `no errdisable detect cause all`) |
| `configs/01-routers-switches/SW-Victim-CorpLAN.cfg` | `SW-Victim-CorpLAN` | `vIOS-L2` `VLAN 20` kommutatoru (`no keepalive`, dataplane kilidlənməsinə qarşı SPAN söndürülüb) |
| `configs/02-network-and-pki/configure_linux_network.sh` | Linux Qovşaqları | PCI `ifindex` avtomatik NIC aşkarlanması (`eth*`/`ens*`), **deklarativ Netplan** (`0600`), OOB PBR |
| `configs/02-network-and-pki/build_lab_pki.sh` | İdarəetmə Stansiyası | İkiqat PKI (`Lab Global Root CA` → `Cloud TLS Intermediate R3` → SAN Leaf sertifikatlar + `.cer`) |
| `configs/03-zone1-management/wireguard_hub_setup.sh` | `BPH-WireGuard-Hub` | `10.99.0.1/24` (`UDP/51820`, `MTU 1400`) WireGuard mərkəzi və bütün peer fayllarının generasiyası |
| `configs/03-zone1-management/kali_operator_mgmt_setup.sh` | `Kali-Operator` | Default marşrutu lab `eth0`-da saxlayıb `eth1`-i yalnız OOB SSH (`never-default` + NM dispatcher) edir |
| `configs/03-zone1-management/workstation_setup.sh` | `Kali-Operator` | `wg0` (`10.99.0.10`), 3-hop `proxychains4.conf`, TLS 1.0 uyğun `start_split_sslvpn.sh` + avto `socat` `:10443` + `ppp0` hook |
| `configs/03-zone1-management/backend_server_setup.sh` | `Kali-TeamServer` | Lab `eth0` egress + NM dispatcher, kalıcı `eth0` `iptables` kilidi və `10.99.0.11:8443` arxa servis |
| `configs/04-dns-and-web-services/dns_server_setup.sh` | `FastFlux-DNS` | `systemd-resolved` deaktivasiyası, `dnsmasq` `bind-dynamic` + `.apt` (`TTL=30s`) qeydləri |
| `configs/04-dns-and-web-services/static_https_web_setup.sh` | `198.18.16.11` / `198.18.18.13` | Köməkçi HTTPS test veb serverləri (`notes.cloud-sync.apt`, `portal.corp-docs.apt`) üçün Netplan + Nginx TLS quraşdırıcısı |
| `configs/04-dns-and-web-services/tor_hidden_portal_setup.sh` | `Tor-Onion-Portal` (`198.18.16.12`) | Lokalhost-izolyasiyalı Nginx (`127.0.0.1:8080`) və Tor v3 `.onion` xidməti quraşdırıcısı |
| `configs/05-relay-c2-infra/tier1_l4_passthrough.sh` | `Tier1-L4Proxy-1/2` | Ubuntu `libnginx-mod-stream` dinamik yüklənməsi, L4 `ssl_preread` SNI passthrough + `plain\|proxy` rejimi |
| `configs/05-relay-c2-infra/tier2_ja3_build.sh` | `Tier2-LongHaul-A` | `nginx 1.31.9` + `OpenSSL 3.6.2` + `phuslu/nginx-ssl-fingerprint` (`JA3/JA4` + `realip`) istehsalat yığımı |
| `configs/05-relay-c2-infra/tier2_ja3_redirector.sh` | `Tier2-LongHaul-A` / `Standby-B` | Lab PKI `tier2-edge` TLS terminasiyası, `learn\|enforce` JA3 allowlist, `PROXY protocol` və `wg0` ötürməsi |
| `configs/05-relay-c2-infra/tier2_standby_deploy.sh` | `Tier2-Standby-B` (`198.18.16.10`) | Ehtiyat L7 JA3 proksisinin (`wg0: 10.99.0.22` + hazır `nginx 1.31.9` binary) sürətli quraşdırıcısı |
| `configs/05-relay-c2-infra/transit_relay_node_setup.sh` | `ORB-Router-T1A/T2A/Exit1` | Deklarativ Netplan, `DPkg::Lock::Timeout=180`, opsional `wg0` və `microsocks` (`TCP/1080`) systemd xidməti |
| `configs/06-enterprise-and-soc/FortiGate-Perimeter.conf` | `FortiGate-Victim` | Tab-sız FortiOS 7.2 konfiqurasiyası (`admin-port 80`, `admin-scp`, `DOMESTIC_AZ_ISP`, `split-tunnel-portal`, `nat disable`, Syslog `UDP/515`) |
| `configs/06-enterprise-and-soc/FortiGate-Full-Backup.conf` | `FortiGate-Victim` | Canlı cihazdan `sys_config` ilə çıxarılmış rəsmi tam sistem backup faylı (`FGVMK6-7.2.0-FW-build1157`, `319 KB`) |
| `configs/06-enterprise-and-soc/windows_ad_dc_setup.ps1` | `WinServer-AD-DC` | DHCP söndürülməsi, `10.10.20.10`, `victim.corp` AD DS, `.apt -> 198.18.18.12` Forwarder, Root CA və istifadəçi |
| `configs/06-enterprise-and-soc/windows_client_setup.ps1` | `Win10-Domain-PC` | `10.10.20.11`, DNS `10.10.20.10`, Root CA + Firefox `ImportEnterpriseRoots`, firewall icazəsi və `victim.corp` domain join |
| `configs/06-enterprise-and-soc/windows_wazuh_agent_enroll.ps1` | `WinServer-AD-DC` & `Win10` | `Zeek-Wazuh-SOC` (`:8080/agent.ps1`) üzərindən bir sətirlə Wazuh Agent `v4.14.12` quraşdıran PowerShell skripti |
| `configs/06-enterprise-and-soc/wazuh_soc_manager_setup.sh` | `Zeek-Wazuh-SOC` | LVM disk genişləndirilməsi (`38G`), `wazuh-manager`, `UDP/515` FortiGate Syslog, `100510/100511` qaydaları və `:8080` fayl paylaşımı |
| `configs/06-enterprise-and-soc/wazuh_full_dashboard_upgrade.sh` | `Zeek-Wazuh-SOC` | Mövcud agentləri (`001/002`), `UDP/515` Syslog-u və qaydaları qoruyaraq tam **Wazuh 4.14 Indexer + Filebeat + Web Dashboard (`:443`)** quraşdırıcısı |
| `configs/06-enterprise-and-soc/lab_fortigate_rules.xml` | `Zeek-Wazuh-SOC` | `Rule 100510` (xarici HTTPS çıxış), `Rule 100511` (Routed SSL-VPN) və `Rule 100512` (`Level 10` VPN→AD kimlik anomaliyası) SIEM qaydaları |
| `configs/06-enterprise-and-soc/soc_correlate_timeline.py` | `Zeek-Wazuh-SOC` | FortiGate VPN (`81622`), Firewall (`100510/100511`) və Windows AD (`92657 / EID 4624`) loqlarını tək cədvəldə birləşdirən Python aləti |
| `configs/06-enterprise-and-soc/zeek_wazuh_soc_setup.sh` | `Zeek-Wazuh-SOC` | Zeek NSM JA3/JA3S skripti və canlı SOC kurulum qeydləri |

---

### 9.2. Canlı Sistemdə Aktiv və Təsdiqlənmiş Qovşaqların Vəziyyəti (`34 / 34` Qovşaq — 100%)

| Qovşaq Adı | Zona / AS | Lab IP (& Tunel IP) | OOB (`pnet0` DHCP) | Resurs (Canlı) | Təsdiqlənmiş Xidmət / Rol |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `R-IXP-West` | `AS65000` | `100.64.0.253/32` | — | IOL (`1024M`) | `iBGP` + Qərb `eBGP` marşrutlaşdırması (`wr` edilib) |
| `R-IXP-East` | `AS65000` | `100.64.0.254/32` | `192.168.50.192` | IOL (`1024M`) | `Cloud0` NAT Overload + `default-information originate` (`wr`) |
| `R-AS65301..65304` (4 ədəd) | `AS65301–65304` | Zona `.1` şlüzləri | — | IOL (`1024M`) | 4 ölkə/ISP `eBGP` routerləri (`wr` edilib) |
| `SW-*` (6 ədəd IOL L2) | Zona 1–4 | L2 Access | — | IOL (`512M`) | Zona daxili L2 kommutasiya (`wr` edilib) |
| `SW-Victim-CorpLAN` | Zona 5 | `VLAN 20` L2 | — | QEMU (`1G`, `cpulimit=0`) | Korporativ L2 switch (`SPAN OFF`, `0%` paket itkisi) |
| `FortiGate-Victim` | Zona 5 Edge | WAN `100.64.17.2`<br>LAN `10.10.20.1` | `192.168.50.194` (`:80`) | QEMU (`2G`, `e1000`) | `DOMESTIC_AZ_ISP` SSL-VPN (`10.212.134.200`), `nat disable`, Syslog `UDP/515` |
| `WinServer-AD-DC` | Zona 5 Corp | `10.10.20.10/24` | — | QEMU (`4G`, `2 vCPU`) | `victim.corp` AD DC, DNS Forwarder (`.apt -> 198.18.18.12`), Root CA, **Wazuh Agent `003 (SRV)`** |
| `Win10-Domain-PC` | Zona 5 Corp | `10.10.20.11/24` | — | QEMU (`4G`, `2 vCPU`) | `VICTIM\e.mammadov` stansiyası, Root CA (`AD16A0DF...`), **Wazuh Agent `004 (WIN-10ENT)`** |
| `Zeek-Wazuh-SOC` | Zona 5 SOC | `10.10.20.12/24` | `192.168.50.205` (`:443`) | QEMU (`10G`, `4 vCPU`, `38G` LVM) | Tam **Wazuh 4.14 Stack** (`Indexer` + `Manager UDP/515` + `Filebeat` + `Web Dashboard :443`), `Rules 100510–100512`, `winshare :8080` |
| `Kali-Operator` | Zona 1 (`AS65301`) | `198.51.100.10/24`<br>`wg0: 10.99.0.10`<br>`ppp0: 10.212.134.200` | `192.168.50.193` | QEMU (`2G`, `1 vCPU`) | Lab PKI mənbəyi (`~/lab-pki-out`), `proxychains4`, Split-Tunnel SSL-VPN |
| `Kali-TeamServer` | Zona 1 (`AS65301`) | `198.51.100.11/24`<br>`wg0: 10.99.0.11` | `192.168.50.191` | QEMU (`4G`, `2 vCPU`) | `eth0` firewall ilə qapalı, yalnız `10.99.0.11:8443` HTTPS dinləyici |
| `BPH-WireGuard-Hub` | Zona 1 (`AS65301`) | `198.51.100.12/24`<br>`wg0: 10.99.0.1` | — | QEMU (`1G`, `1 vCPU`) | `UDP/51820` WireGuard konsentratoru (`MTU 1400`, MSS clamping) |
| `FastFlux-DNS` | Zona 4B (`AS65304`) | `198.18.18.12/24` | — | QEMU (`1G`, `1 vCPU`) | `dnsmasq` (`bind-dynamic`, `.apt` zonası `TTL=30s`) |
| `Tier1-L4Proxy-1` | Zona 4B (`AS65304`) | `198.18.18.10/24` | — | QEMU (`1G`, `1 vCPU`) | Nginx `stream` (`ssl_preread` + `proxy_protocol on` → `198.18.14.10:443`) |
| `Tier1-L4Proxy-2` | Zona 4B (`AS65304`) | `198.18.18.11/24` | — | QEMU (`1G`, `1 vCPU`) | Ehtiyat L4 SNI Passthrough proksi (`TTL=30s` DNS Failover təsdiqlənib) |
| `Web-Portal (.18.13)` | Zona 4B (`AS65304`) | `198.18.18.13/24` | — | QEMU (`1G`, `1 vCPU`) | `https://portal.corp-docs.apt/` Nginx TLS portalı (Lab PKI `web-portal`) |
| `DeadDrop-Web` | Zona 3B (`AS65303`) | `198.18.16.11/24` | — | QEMU (`1G`, `1 vCPU`) | `https://notes.cloud-sync.apt/` Nginx TLS portalı (Lab PKI `notes-pointer`) |
| `Tier2-LongHaul-A` | Zona 2B (`AS65302`) | `198.18.14.10/24`<br>`wg0: 10.99.0.21` | — | QEMU (`2G`, `2 vCPU`) | Əsas L7 `nginx 1.31.9 + JA3/JA4` (`enforce proxy` → `10.99.0.11:8443`) |
| `Tier2-Standby-B` | Zona 3B (`AS65303`) | `198.18.16.10/24`<br>`wg0: 10.99.0.22` | — | QEMU (`2G`, `2 vCPU`) | Ehtiyat L7 `nginx 1.31.9 + JA3/JA4` (`enforce proxy` → `10.99.0.11:8443`) |
| `Tor-Onion-Portal` | Zona 3B (`AS65303`) | `198.18.16.12/24` | — | QEMU (`1G`, `1 vCPU`) | Lokalhost-izolyasiyalı `127.0.0.1:8080` + aktiv Tor v3 `.onion` servisi |
| `ORB-Router-T1A / T1B` | Zona 2A (`AS65302`) | `203.0.113.10` (`wg0: .31`)<br>`203.0.113.11` | — | QEMU (`2×1G`) | Əsas və Ehtiyat Tranzit Hop 1 (`microsocks :1080`) |
| `ORB-Router-T2A / T2B` | Zona 3A (`AS65303`) | `192.0.2.10` & `192.0.2.11` | — | QEMU (`2×1G`) | Əsas və Ehtiyat Tranzit Hop 2 (`microsocks :1080`) |
| `ORB-Home-Exit1 / Exit2` | Zona 4A (`AS65304`) | `198.18.17.10` & `198.18.17.11` | — | QEMU (`2×1G`) | Əsas və Ehtiyat Yerli `AZ` ISP Çıxışı — Hop 3 (`microsocks :1080`) |

> [!note] PNETLab Serverində Canlı `.unl` Qeydi
> Canlı PNETLab serverində (`/opt/unetlab/tmp/51` / `/opt/unetlab/labs/RUSLAN/apt_global_infra.unl`) GUI üzərindən edilmiş vacib VM tənzimləmələri var (`FortiGate` `e1000` NIC, `Win10` QEMU 2.4.0 CPU bayraqları, `Kali-TeamServer` `4096MB/2vCPU`, `Tier2-LongHaul-A` `2048MB/2vCPU`, `SW-Victim-CorpLAN` NVRAM `no monitor session 1`). Buna görə lokal `.unl` faylını serverin üzərinə **yazmayın** ki, canlı VM diskləri və resurs ayarları qorunsun.

---

### 9.3. Başdan-Sona İcra Edilmiş Qurulum Prosesi və Təsdiqlənmiş Nəticələr

1. **Mərhələ 1 — BGP Nüvəsi və Real İnternet Çıxışı:**
   - `R-IXP-East` `e0/3` interfeysi `Cloud0` (`192.168.50.0/24`) üzərindən dinamik DHCP IP (`192.168.50.192`) aldı, `PROTECT-REAL-LAN` ACL ilə ev/idarəetmə şəbəkəsini izolyasiya edərək bütün lab AS-lərinə (`AS65301..65304`) NAT Overload və `0.0.0.0/0` BGP marşrutu verdi. Bütün router və kommutatorlarda `wr` ilə NVRAM yaddaşa yazıldı.
2. **Mərhələ 2 — Kanonik İkiqat PKI və Windows Root CA Etibarı:**
   - `Kali-Operator` (`~/lab-pki-out`) üzərində vahid `Lab Global Root CA` yaradıldı:
     - **SHA-1 Thumbprint (Windows `Cert:\LocalMachine\Root`):** `AD16A0DF1510B5D084BD104E39A3763E5593B38A`
     - **SHA-256 Fingerprint:** `EB:C3:46:E8:9F:70:D4:FD:B1:CC:2D:2F:1A:DD:D7:DB:AB:76:0F:78:8A:13:F3:34:E1:A0:B2:74:30:DF:5E:E6`
   - Eyni Root CA həm `WinServer-AD-DC`, həm `Win10-Domain-PC` etibarlı kök anbarına əlavə edildi; eyni kök zəncirindən imzalanmış `tier2-edge` (`CN=cdn.edge-telemetry.apt`, `Issuer=Cloud TLS Intermediate R3`) sertifikatı `Tier2-LongHaul-A`-ya quraşdırıldı.
3. **Mərhələ 3 — Korporativ Perimetr (`FortiGate`), Active Directory və `.apt` DNS Zənciri:**
   - `FortiGate-Victim` üzərində `DOMESTIC_AZ_ISP` (`198.18.17.0–198.18.18.255`), tək `split-tunnel-portal`, `Policy 1` (`CorpLAN-to-WAN`, SNAT `100.64.17.2`) və `Policy 2` (`SSLVPN-to-CorpLAN`, `nat disable`, `tcp-mss 1300`) quruldu.
   - `WinServer-AD-DC` (`10.10.20.10`) üzərində `victim.corp` domeni və `.apt -> 198.18.18.12` Conditional Forwarder aktivləşdirildi; `FastFlux-DNS` (`198.18.18.12`) `cdn.edge-telemetry.apt -> 198.18.18.10` cavabını qaytarmağa başladı.
4. **Mərhələ 4 — Flow B (`Tier1 L4 SNI` → `Tier2 L7 JA3/JA4` → `WireGuard` → `Backend` + `Wazuh Rule 100510`):**
   - `Tier1-L4Proxy-1` (`198.18.18.10`) TLS şifrəsini açmadan `ssl_preread` + `proxy_protocol on` ilə bağlantını `Tier2-LongHaul-A` (`198.18.14.10:443`) üzərinə yönləndirdi.
   - `Tier2` loqunda `Win10` müştərisinin həm real FortiGate WAN IP-si (`client=100.64.17.2`), həm də toxunulmaz `Schannel` TLS imzası (`ja3=925c7b6a3db2a8808ac065e0ce3b8ffb`, `ja4=t12d210700_76e208dd3e22_f28add8e7af0`) qeydə alındı.
   - Həmin JA3 `/etc/nginx/ja3-allowlist.conf` siyahısına salınıb `enforce proxy` aktivləşdirildi: `Win10` (`ja3_allowed=1`) arxa serverə keçdi, fərqli TLS imzalı sorğular (`ja3_allowed=0`) isə `302 -> https://www.microsoft.com/` ilə kənarlaşdırıldı.
   - `Zeek-Wazuh-SOC`-da `Rule 100510` (`level 6`) yalnız `10.10.20.11 -> 198.18.18.10:443` sessiyasını gördü (`Tier2` və `Backend` gizli qaldı).
5. **Mərhələ 5 — Flow A (`WireGuard` → `3 Tranzit Qovşağı` → `FortiGate Split-Tunnel SSL-VPN` + `Wazuh Rule 81622 & 100511`):**
   - `Kali-Operator` (`wg0: 10.99.0.10`) → `ORB-Router-T1A` (`10.99.0.31:1080`) → `ORB-Router-T2A` (`192.0.2.10:1080`) → `ORB-Home-Exit1` (`198.18.17.10:1080`) zənciri quruldu.
   - Birbaşa `198.51.100.10`-dan `100.64.17.2:443`-ə müraciət FortiGate tərəfindən bloklandığı halda, 3-qovşaqlı yerli çıxış (`198.18.17.10`) üzərindən `ppp0` (`10.212.134.200`, `MTU 1300`) uğurla qalxdı və yalnız `10.10.20.0/24` split-marşrutu əlavə edildi.
   - `Zeek-Wazuh-SOC` `alerts.json` daxilində eyni anda həm **`Rule 81622`** (`remip=198.18.17.10`, `tunnelip=10.212.134.200`), həm də **`Rule 100511`** (`10.212.134.200 -> 10.10.20.10`, `trandisp="noop"`) qeydə alındı.

---

### 9.4. Qurulum Boyu Aşkarlanıb Həll Edilən 15 Real Mühəndislik Problemi

| # | Qarşılaşılan Problem | Kök Səbəb | Tətbiq Edilən Kalıcı Həll |
| :-: | :--- | :--- | :--- |
| **1** | Köhnə `.unl` faylında cihazların görünməməsi | `<nodes>`/`<networks>` teqləri yox idi, konsol növləri yanlış idi | Tam PNETLab XML sxemi, IOL `slot+port*16` port hesablaması tətbiq edildi |
| **2** | 12 saat sonra Ubuntu VM-lərdə `ens3` IP və marşrutların itməsi | Netplan interfeysi ünvansız (`dhcp4: false`) saxladığı üçün `networkd` reload zamanı imperativ IP-ləri silirdi | `configure_linux_network.sh` və bütün relay/proxy skriptləri **deklarativ Netplan** (`addresses:` + `routes:`, `chmod 600`) yazır |
| **3** | `FastFlux-DNS` ping cavabı versə də uzaq subnetdən `dig` timeout verməsi | `systemd-resolved` port 53-ü tuturdu, `dnsmasq` `--local-service` uzaq subnetləri atırdı, `bind-interfaces` boot yarışına düşürdü | `systemd-resolved` söndürüldü, `listen-address=127.0.0.1,198.18.18.12` + **`bind-dynamic`** yazıldı |
| **4** | `FortiGate` üzərindən ping keçdiyi halda TCP (SSH/HTTP) donması | QEMU 2.4.0 + FortiOS `virtio` NIC sürücüsündə NAT TCP checksum xətası | `FortiGate-Victim` NIC tipi **`e1000`** olaraq dəyişdirildi |
| **5** | FortiOS 7.2 Trial CLI xətaları (`geoip-override`, `vdom-max=1` portal, HTTPS GUI yoxdur) | Sınaq lisenziyası HTTPS GUI-ni bağlayır və maksimum 1 SSL-VPN portalına icazə verir | `admin-port 80`, zavod portalı `purge` edildikdən sonra tək `split-tunnel-portal`, `DOMESTIC_AZ_ISP` IP aralığı istifadə edildi |
| **6** | `SW-Victim-CorpLAN` (`vIOS-L2`) portlarının bağlanması və CorpLAN paket itkisi | Virtual körpü `keepalive` əks olunması, `monitor session 1` dataplane kilidi və PNETLab `cpulimit 50%` | `no keepalive`, `no errdisable detect cause all`, `no monitor session 1` və switch üçün `cpulimit` azad edildi |
| **7** | `Win10-Domain-PC` QEMU 2.4.0-da açılmaması (`Property '.hv-reset' not found`) | Şablondakı yeni QEMU 4.1 Hyper-V bayraqları QEMU 2.4.0 tərəfindən dəstəklənmirdi | Dəstəklənməyən `hv_reset,hv_vpindex,hv_runtime,hv_synic,hv_stimer` bayraqları çıxarıldı |
| **8** | `Kali-Operator` və `Kali-TeamServer` reboot sonrası internet çıxışının OOB `eth1`-ə dönməsi | NetworkManager `eth1` DHCP yeniləməsində yeni default route yazırdı | `eth1` `ipv4.never-default yes` + `/etc/NetworkManager/dispatcher.d/50-*-lab-egress` əlavə edildi |
| **9** | `Zeek-Wazuh-SOC` kök diskinin `100%` dolması və `UDP/514` port toqquşması | `19G` LV dolmuşdu (`ubuntu-vg`-də `19G` boş yer var idi); Ubuntu `rsyslogd` `UDP/514`-ü tuturdu | `lvextend -l +100%FREE` + `resize2fs` (`38G`) edildi; FortiGate ↔ Wazuh birbaşa **`UDP/515`** üzərinə quruldu |
| **10** | `Tier1-L4Proxy-1`-də `unknown directive "stream"` Nginx xətası | Ubuntu 22.04-də `stream` dinamik moduldur (`libnginx-mod-stream`) və yeni `nginx.conf`-da `include` yox idi | `tier1_l4_passthrough.sh` faylına `libnginx-mod-stream` və 1-ci sətirə `include /etc/nginx/modules-enabled/*.conf;` əlavə olundu |
| **11** | `Win10`-da `curl.exe` ilə `0x80092012` (CRL revocation) xətası | `curl.exe` (`Schannel`) daxili PKI sertifikatında CRL URL görmədikdə hard-fail edir (`.NET`/`WinHTTP`-dən fərqli olaraq) | CA imzasını tam yoxlayan `curl.exe --ssl-no-revoke` istifadə olundu |
| **12** | Wazuh qaydasında `Failure to read rule 100510. Field 'dstip' is static` | Wazuh XML-də `srcip`/`dstip` dinamik `<field>` yox, daxili statik teqlərdir | `<dstip>198.18.0.0/15</dstip>` və `<srcip>10.212.134.0/24</srcip>` + `wazuh-analysisd -t` tətbiq edildi |
| **13** | Yeni Ubuntu VM-lərdə `lv.archive.ubuntu.com` yavaşlığı və `unattended-upgrades` dpkg kilidi | İlk internet çıxışında arxa plan yeniləməsi `/var/lib/dpkg/lock-frontend`-i tuturdu | Bütün skriptlərə `archive.ubuntu.com` əvəzləməsi və `apt-get -o DPkg::Lock::Timeout=180` əlavə edildi |
| **14** | `openfortivpn`-də `error:0A00042E: tlsv1 alert protocol version` | FortiOS 7.2 Trial VM yalnız `TLSv1.0` dəstəkləyir, `openfortivpn` isə minimum `TLS 1.2` tələb edirdi | `openssl-fortivpn.cnf`-də `MinProtocol = TLSv1` + `SECLEVEL=0` və `openfortivpn`-də `--min-tls=1.0 --cipher-list=DEFAULT:@SECLEVEL=0` tətbiq edildi |
| **15** | PowerShell etibar etdiyi halda Mozilla Firefox-un daxili PKI saytında xəbərdarlıq çıxarması | Firefox Windows `Cert:\LocalMachine\Root` əvəzinə öz `NSS` bazasına baxır | `HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Certificates` → `ImportEnterpriseRoots = 1` korporativ GPO reyestr qaydası əlavə edildi |

---

### 9.5. Gündəlik İşə Salma və Sürətli Sağlamlıq Yoxlaması (`Quick Verification`)

Laboratoriyanı bağlayıb yenidən açdıqda bütün servislər (`netplan`, `dnsmasq`, `nginx`, `wg-quick@wg0`, `transit-socks5`, `wazuh-manager`, `ts-lab-egress`, `lab-backend-firewall`) `systemd` vasitəsilə **avtomatik başlayır**. Yalnız 2 interaktiv sessiyanı ehtiyac olduqda işə salırsınız:

1. **Arxa HTTPS dinləyicisi (`Kali-TeamServer` `10.99.0.11:8443`):** `tmux attach -t c2` (əgər VM söndürülübsə yenidən başladın və ya `lab-backend.service` istifadə edin).
2. **İnteraktiv Split-Tunnel SSL-VPN (`Kali-Operator`):**
   ```bash
   sudo /usr/local/bin/start_split_sslvpn.sh
   ```
   *(Yenilənmiş skript `127.0.0.1:10443` üzərində `socat` yönləndiricisi açıq deyilsə avtomatik özü qaldırır, `TLSv1.0` ilə qoşulur və `ppp0` üzərindən yalnız `10.10.20.0/24` marşrutunu əlavə edir).*
3. **30 Saniyəlik Tam Zəncir Testi:**
   - **Flow B (`Win10` PowerShell):** `curl.exe --ssl-no-revoke -I https://cdn.edge-telemetry.apt`
   - **Flow A (`Kali-Operator`):** `ping -c 2 10.10.20.10`
   - **SOC (`Zeek-Wazuh-SOC`):** `sudo grep -E '"100510"|"100511"|"81622"' /var/ossec/logs/alerts/alerts.json | tail -n 5`


---

### 9.6. FortiGate-VM Sınaq Lisenziyası (15 Günlük Trial) Bitdikdə `Backup` və `Wipe / Restore` Qaydası

Canlı firewall-un tam rəsmi sistem ehtiyat nüsxəsi (`sys_config`, `FGVMK6-7.2.0-FW-build1157`, `319 KB`) lokal qovluqda `configs/06-enterprise-and-soc/FortiGate-Full-Backup.conf` kimi saxlanılıb.

#### A) Yenidən Backup Almaq Lazım Olduqda (Lokal Kali Terminalından)
```bash
ssh -J user@192.168.50.205 admin@10.10.20.1 $'config system global\nset admin-scp enable\nend\n'
scp -O -o ProxyJump=user@192.168.50.205 admin@10.10.20.1:sys_config \
    ~/Documents/PnetLab-Labs/APT/configs/06-enterprise-and-soc/FortiGate-Full-Backup.conf
```

#### B) 15 Günlük Trial Müddəti Bitdikdə 1 Dəqiqəlik Sıfırlama və Bərpa (`Wipe & Restore`)
1. **PNETLab Web GUI-də:** `FortiGate-Victim` üzərinə sağ klik → **Stop** → **Wipe** → **Start** edin *(kabellər və `e1000` NIC sürücüsü yerində qalır, yalnız disk sıfırlanır və yeni 15 günlük müddət başlayır)*.
2. **Konsolda (`telnet 192.168.50.102 30146`):** `admin` (boş şifrə) ilə daxil olub yeni şifrə təyin edin, sonra yalnız `port2` IP və `admin-scp` verin:
   ```fortios
   config system interface
   edit "port2"
   set mode static
   set ip 10.10.20.1 255.255.255.0
   set allowaccess ping ssh http
   next
   end
   config system global
   set admin-scp enable
   end
   ```
3. **Lokal Kali Terminalından Tam Konfiqurasiyanı Geri Yükləyin:**
   ```bash
   scp -O -o ProxyJump=user@192.168.50.205 \
       ~/Documents/PnetLab-Labs/APT/configs/06-enterprise-and-soc/FortiGate-Full-Backup.conf \
       admin@10.10.20.1:fgt-restore-config
   ```
   *(FortiGate faylı qəbul edən kimi avtomatik yenidən başlayır və bütün interfeyslər, marşrutlar, `DOMESTIC_AZ_ISP`, `vpn.contractor`, `split-tunnel-portal`, `nat disable` və `UDP/515` Wazuh Syslog 100% əvvəlki vəziyyətinə qayıdır. Alternativ olaraq Web GUI `http://<port3_IP>/` → **admin → Configuration → Restore** və ya fərqli FortiOS versiyası üçün `FortiGate-Perimeter.conf` CLI faylı istifadə edilə bilər).*


---

### 9.7. Tam Qrafik Wazuh 4.14 SIEM Web Dashboard (`https://192.168.50.205/`) və SOC Təlim Yol Xəritəsi

`Zeek-Wazuh-SOC` (`4 vCPU`, `10 GB RAM`) üzərində tam **Wazuh 4.14 All-in-One Stack** (`wazuh-indexer`, `wazuh-manager`, `filebeat`, `wazuh-dashboard`) aktivdir:

- **Veb İnterfeys (OOB brauzerdən):** `https://192.168.50.205/` *(Username: `admin`)*
- **Admin şifrəsini istənilən vaxt terminaldan görmək üçün (`Zeek-Wazuh-SOC`-da):**
  ```bash
  sudo tar -O -xvf /root/wazuh-aio-4.14/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt | grep -A1 "indexer_username: 'admin'"
  ```
- **Qoşulu Aktiv Agentlər:** `Zeek-Wazuh-SOC (000)`, `SRV (Domain Controller - 10.10.20.10)`, `WIN-10ENT (Client - 10.10.20.11)` + `UDP/515` FortiGate Remote Syslog (`Rule 100510 / 100511 / 100512`).

#### Müstəqil Təcrübə və İrəli Səviyyə SOC Məşqləri:
1. **Threat Hunting & MITRE ATT&CK Paneli:** Wazuh Dashboard → *Threat Intelligence → MITRE ATT&CK* və *Threat Hunting* bölmələrində `rule.id:(81622 OR 100510 OR 100511 OR 100512 OR 60122)` filtri ilə şəbəkə və Active Directory hadisələrinin qrafik xronologiyasını təhlil edin.
2. **Sysmon for Windows İnteqrasiyası:** `WinServer-AD-DC` və `Win10-Domain-PC` üzərinə Microsoft `Sysmon` (`SwiftOnSecurity` XML konfiqurasiyası ilə) quraşdırıb Wazuh agent `ossec.conf` faylında `Microsoft-Windows-Sysmon/Operational` kanalını aktiv edin (`EventID 1` proses yaranması, `EventID 3` şəbəkə bağlantısı, `EventID 22` DNS sorğusu).
3. **Zero-Trust & Hardening Sınağı:** FortiGate `Policy 2` (`SSLVPN-to-CorpLAN`) qaydasını `ALL` əvəzinə yalnız konkret IP və porta məhdudlaşdırıb (`Least Privilege`), bloklanan trafik cəhdlərinin Wazuh Dashboard-da `action="deny"` olaraq necə göründüyünü test edin.


---

## 10. Sıfırdan 34/34 Qovşağa Tam İcra Kitabçası — Bütün Əmrlər və Fayllar (Runbook)

Bu bölmə laboratoriyanı istənilən yeni PNETLab serverində və ya sıfırlanmış (`Wipe`) mühitdə **1-ci cihazdan 34-cü cihaza qədər** heç bir detal itirmədən yenidən qurmaq üçün istifadə olunan **bütün faylları və bütün əmrləri** dəqiq icra sırası ilə əhatə edir.

---

### 10.1. PNETLab Topologiyasının Yüklənməsi və VM Resurs/QEMU Parametrləri
- **Fayl:** `apt_global_infra.unl` → PNETLab serverində `/opt/unetlab/labs/RUSLAN/apt_global_infra.unl`
- **İcazələrin düzəldilməsi (yalnız ilk yükləmədə PNETLab serverində):**
  ```bash
  /opt/unetlab/wrappers/unl_wrapper -a fixpermissions
  ```
- **İlk Start-dan əvvəl PNETLab Web GUI-də yoxlanmalı VM parametrləri:**
  1. `FortiGate-Victim`: **Qemu NIC = `e1000`** *(QEMU 2.4.0 `virtio` NAT TCP checksum xətasının qarşısını alır)*.
  2. `Win10-Domain-PC`: **Qemu Options** sahəsindən QEMU 2.4.0-ın dəstəkləmədiyi `hv_reset,hv_vpindex,hv_runtime,hv_synic,hv_stimer` bayraqlarını silin (`hv_spinlocks=0x1fff,hv_vapic,hv_time,hv_relaxed` qala bilər).
  3. **Tövsiyə olunan RAM / vCPU ölçüləri:**
     - `Zeek-Wazuh-SOC`: **4 vCPU / 10240 MB RAM** *(Tam Wazuh Indexer + Dashboard üçün)*
     - `Kali-TeamServer`: **2 vCPU / 4096 MB RAM**
     - `Tier2-LongHaul-A` və `Tier2-Standby-B`: **2 vCPU / 2048 MB RAM**
     - `WinServer-AD-DC` və `Win10-Domain-PC`: **2 vCPU / 4096 MB RAM**

---

### 10.2. Mərhələ 1 — 13 Şəbəkə Cihazının (`6 BGP Router + 7 Switch`) İşə Salınması və NVRAM Möhürlənməsi
- **Konfiqurasiya faylları:** `configs/01-routers-switches/*.cfg` (13 fayl `.unl` daxilində gömülüdür).
- **1) 6 Cisco IOL L3 BGP Router (`R-IXP-West`, `R-IXP-East`, `R-AS65301..65304`):**
  PNETLab-da Start edin, Telnet konsollarına qoşulun (`30117, 30118, 30119, 30124, 30129, 30137`), ilkin suala **`no`** cavabı verib yaddaşa yazın:
  ```ios
  Would you like to enter the initial configuration dialog? [yes/no]: no
  enable
  wr
  show ip bgp summary
  ping 8.8.8.8 source Loopback0
  ```
- **2) 6 Cisco IOL L2 Switch (`SW-SafeHaven`, `SW-ORB-Pool1`, `SW-ORB-Pool2`, `SW-CloudOps-T2`, `SW-Domestic-ORB`, `SW-Frontline-VPS`):**
  Hər birinin konsolunda (`30120, 30125, 30130, 30133, 30138, 30141`):
  ```ios
  enable
  wr
  ```
- **3) Korporativ L2 Kommutator (`SW-Victim-CorpLAN` — `vIOS-L2`, port `30147`):**
  *(SPAN kilidlənməsinə qarşı `no monitor session 1` aktivdir)*:
  ```ios
  enable
  configure terminal
  no errdisable detect cause all
  no monitor session 1
  end
  wr
  show vlan brief
  ```

---

### 10.3. Mərhələ 2 — Zone 1 (`AS65301`): İdarəetmə Stansiyası, İkiqat Lab PKI, WireGuard Hub və Arxa Server

#### A) `Kali-Operator` (`eth0: 198.51.100.10/24`, `eth1: OOB DHCP 192.168.50.x`)
- **Fayllar:** `configs/03-zone1-management/kali_operator_mgmt_setup.sh`, `configs/02-network-and-pki/build_lab_pki.sh`
- VNC-də `eth1` DHCP IP-sini (`ip -4 a`) öyrəndikdən sonra lokal terminaldan skriptləri göndərin:
  ```bash
  scp ~/Documents/PnetLab-Labs/APT/configs/03-zone1-management/kali_operator_mgmt_setup.sh \
      ~/Documents/PnetLab-Labs/APT/configs/03-zone1-management/workstation_setup.sh \
      ~/Documents/PnetLab-Labs/APT/configs/02-network-and-pki/build_lab_pki.sh \
      kali@192.168.50.193:~/
  ```
- `Kali-Operator` SSH daxilində marşrutu (`eth0` BGP default + `eth1` OOB) və Lab PKI sertifikat zəncirini qurun:
  ```bash
  sudo bash ~/kali_operator_mgmt_setup.sh
  bash ~/build_lab_pki.sh ~/lab-pki-out
  openssl x509 -noout -subject -fingerprint -sha1 -in ~/lab-pki-out/root/sim-internet-root-ca.pem
  openssl x509 -noout -fingerprint -sha256 -in ~/lab-pki-out/root/sim-internet-root-ca.pem
  traceroute -n 8.8.8.8
  ```

#### B) `BPH-WireGuard-Hub` (`198.51.100.12/24`, `wg0: 10.99.0.1/24`, `UDP/51820`)
- **Fayllar:** `configs/02-network-and-pki/configure_linux_network.sh`, `configs/03-zone1-management/wireguard_hub_setup.sh`
- **VNC-də ilkin IP:**
  ```bash
  sudo ip addr add 198.51.100.12/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 198.51.100.1
  ```
- **Lokal terminaldan `Kali-Operator` vasitəsilə quraşdırma:**
  ```bash
  scp -o ProxyJump=kali@192.168.50.193 \
      ~/Documents/PnetLab-Labs/APT/configs/02-network-and-pki/configure_linux_network.sh \
      ~/Documents/PnetLab-Labs/APT/configs/03-zone1-management/wireguard_hub_setup.sh \
      user@198.51.100.12:~/
  ssh -J kali@192.168.50.193 -t user@198.51.100.12 '
    sudo bash ~/configure_linux_network.sh BPH-WireGuard-Hub &&
    sudo bash ~/wireguard_hub_setup.sh /etc/wireguard/mesh-export &&
    sudo cp /etc/wireguard/mesh-export/*-wg0.conf ~/ &&
    sudo chown user:user ~/*-wg0.conf
  '
  ```
- **Yaranmış `*-wg0.conf` açarlarını `Kali-Operator`-a çəkin:**
  ```bash
  ssh kali@192.168.50.193 'scp user@198.51.100.12:~/*-wg0.conf ~/ && ssh user@198.51.100.12 "rm -f ~/*-wg0.conf"'
  ```

#### C) `Kali-TeamServer` (`eth0: 198.51.100.11/24`, `wg0: 10.99.0.11/24`, `eth1: OOB DHCP`)
- **Fayl:** `configs/03-zone1-management/backend_server_setup.sh`
- Lokal terminaldan skripti və `backend-wg0.conf` faylını göndərib aktivləşdirin (`eth0` xarici bağlantıları `DROP` edir, yalnız `wg0: 10.99.0.11:8443` açıq qalır):
  ```bash
  scp ~/Documents/PnetLab-Labs/APT/configs/03-zone1-management/backend_server_setup.sh kali@192.168.50.191:~/
  ssh kali@192.168.50.193 'scp ~/backend-wg0.conf kali@198.51.100.11:~/'
  ssh -t kali@192.168.50.191 'sudo bash ~/backend_server_setup.sh ~/backend-wg0.conf && sudo iptables -L INPUT -v -n'
  ```

---

### 10.4. Mərhələ 3 — Zone 5 Perimetr Firewall (`FortiGate`) və SOC SIEM (`Zeek-Wazuh-SOC`)

#### A) `FortiGate-Victim` (`port1: 100.64.17.2/30`, `port2: 10.10.20.1/24`, `port3: OOB DHCP`)
- **Fayllar:** `configs/06-enterprise-and-soc/FortiGate-Perimeter.conf` və ya `configs/06-enterprise-and-soc/FortiGate-Full-Backup.conf`
- **Üsul 1 (CLI ilə sıfırdan):** `telnet 192.168.50.102 30146` → `admin` şifrəsini təyin edin → əvvəl zavod SSL-VPN portalını silin:
  ```fortios
  config vpn ssl web portal
  purge
  y
  end
  ```
  Ardınca `configs/06-enterprise-and-soc/FortiGate-Perimeter.conf` faylının bütün mətnini konsola yapışdırın.
- **Üsul 2 (Tam Backup ilə 10 saniyəlik Restore):** Bölmə `9.6`-dakı `scp -O ... FortiGate-Full-Backup.conf admin@10.10.20.1:fgt-restore-config` əmrini işlədin.

#### B) `Zeek-Wazuh-SOC` (`ens3: 10.10.20.12/24`, `ens4: OOB DHCP 192.168.50.205`)
- **Fayllar:** `configure_linux_network.sh`, `wazuh_soc_manager_setup.sh`, `wazuh_full_dashboard_upgrade.sh`, `lab_fortigate_rules.xml`, `soc_correlate_timeline.py`, `windows_wazuh_agent_enroll.ps1`
- Lokal terminaldan bütün SOC fayllarını və Root CA `.cer` sertifikatını SOC maşınına göndərin:
  ```bash
  scp ~/Documents/PnetLab-Labs/APT/configs/02-network-and-pki/configure_linux_network.sh \
      ~/Documents/PnetLab-Labs/APT/configs/06-enterprise-and-soc/wazuh_soc_manager_setup.sh \
      ~/Documents/PnetLab-Labs/APT/configs/06-enterprise-and-soc/wazuh_full_dashboard_upgrade.sh \
      ~/Documents/PnetLab-Labs/APT/configs/06-enterprise-and-soc/lab_fortigate_rules.xml \
      ~/Documents/PnetLab-Labs/APT/configs/06-enterprise-and-soc/soc_correlate_timeline.py \
      ~/Documents/PnetLab-Labs/APT/configs/06-enterprise-and-soc/windows_ad_dc_setup.ps1 \
      ~/Documents/PnetLab-Labs/APT/configs/06-enterprise-and-soc/windows_client_setup.ps1 \
      ~/Documents/PnetLab-Labs/APT/configs/06-enterprise-and-soc/windows_wazuh_agent_enroll.ps1 \
      user@192.168.50.205:~/
  ssh kali@192.168.50.193 'cat ~/lab-pki-out/root/sim-internet-root-ca.cer' \
      | ssh user@192.168.50.205 'mkdir -p ~/win-share && cat > ~/win-share/sim-internet-root-ca.cer'
  ```
- `Zeek-Wazuh-SOC` SSH daxilində şəbəkəni, `:8080` Windows paylaşım qovluğunu və tam **Wazuh 4.14 All-in-One SIEM + Web Dashboard (`:443`)** platformasını qurun:
  ```bash
  sudo bash ~/configure_linux_network.sh Zeek-Wazuh-SOC
  sudo bash ~/wazuh_soc_manager_setup.sh
  cp -f ~/windows_ad_dc_setup.ps1 ~/windows_client_setup.ps1 ~/win-share/
  cp -f ~/windows_wazuh_agent_enroll.ps1 ~/win-share/agent.ps1
  curl -fL https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi -o ~/win-share/wazuh-agent.msi

  # Tam Qrafik Wazuh Indexer + Filebeat + Dashboard (:443) quraşdırılması (tmux içində):
  tmux new -s wazuh
  sudo bash ~/wazuh_full_dashboard_upgrade.sh
  ```

---

### 10.5. Mərhələ 4 — Zone 4B Səlahiyyətli `.apt` DNS Serveri (`FastFlux-DNS` `198.18.18.12`)
- **Fayllar:** `configs/02-network-and-pki/configure_linux_network.sh`, `configs/04-dns-and-web-services/dns_server_setup.sh`
- **VNC-də ilkin IP:**
  ```bash
  sudo ip addr add 198.18.18.12/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 198.18.18.1
  ```
- **SSH üzərindən quraşdırma və yoxlama:**
  ```bash
  scp -o ProxyJump=kali@192.168.50.193 \
      ~/Documents/PnetLab-Labs/APT/configs/02-network-and-pki/configure_linux_network.sh \
      ~/Documents/PnetLab-Labs/APT/configs/04-dns-and-web-services/dns_server_setup.sh \
      user@198.18.18.12:~/
  ssh -J kali@192.168.50.193 -t user@198.18.18.12 '
    sudo bash ~/configure_linux_network.sh FastFlux-DNS &&
    sudo bash ~/dns_server_setup.sh
  '
  ssh kali@192.168.50.193 'dig @198.18.18.12 cdn.edge-telemetry.apt notes.cloud-sync.apt portal.corp-docs.apt +short'
  ```

---

### 10.6. Mərhələ 5 — Zone 5 Windows Active Directory (`victim.corp`) və Wazuh Agentləri

#### A) `WinServer-AD-DC` (`10.10.20.10/24`, gw `10.10.20.1`)
- **Fayllar:** `configs/06-enterprise-and-soc/windows_ad_dc_setup.ps1`, `windows_wazuh_agent_enroll.ps1`
- VNC **Administrator PowerShell** daxilində:
  ```powershell
  # İlk IP (faylları :8080-dən çəkmək üçün):
  $if = (Get-NetAdapter | ? Status -eq "Up" | select -First 1).Name
  Set-NetIPInterface -InterfaceAlias $if -Dhcp Disabled
  New-NetIPAddress -InterfaceAlias $if -IPAddress 10.10.20.10 -PrefixLength 24 -DefaultGateway 10.10.20.1
  Invoke-WebRequest -UseBasicParsing http://10.10.20.12:8080/sim-internet-root-ca.cer -OutFile C:\sim-internet-root-ca.cer
  Invoke-WebRequest -UseBasicParsing http://10.10.20.12:8080/windows_ad_dc_setup.ps1 -OutFile C:\windows_ad_dc_setup.ps1

  # 1-ci icra (AD DS + DNS qurur və avtomatik reboot edir):
  Set-ExecutionPolicy Bypass -Scope Process -Force
  C:\windows_ad_dc_setup.ps1

  # Reboot sonrası 2-ci icra (.apt -> 198.18.18.12 Forwarder, Root CA, e.mammadov və Wazuh Agent):
  Set-ExecutionPolicy Bypass -Scope Process -Force
  C:\windows_ad_dc_setup.ps1
  irm -UseBasicParsing http://10.10.20.12:8080/agent.ps1 | iex
  ```

#### B) `Win10-Domain-PC` (`10.10.20.11/24`, DNS `10.10.20.10`)
- **Fayllar:** `configs/06-enterprise-and-soc/windows_client_setup.ps1`, `windows_wazuh_agent_enroll.ps1`
- VNC **Administrator PowerShell** daxilində:
  ```powershell
  $if = (Get-NetAdapter | ? Status -eq "Up" | select -First 1).Name
  Set-NetIPInterface -InterfaceAlias $if -Dhcp Disabled
  New-NetIPAddress -InterfaceAlias $if -IPAddress 10.10.20.11 -PrefixLength 24 -DefaultGateway 10.10.20.1
  Set-DnsClientServerAddress -InterfaceAlias $if -ServerAddresses 10.10.20.10
  Invoke-WebRequest -UseBasicParsing http://10.10.20.12:8080/sim-internet-root-ca.cer -OutFile C:\sim-internet-root-ca.cer
  Invoke-WebRequest -UseBasicParsing http://10.10.20.12:8080/windows_client_setup.ps1 -OutFile C:\windows_client_setup.ps1
  Set-ExecutionPolicy Bypass -Scope Process -Force
  C:\windows_client_setup.ps1
  # Domain join (`VICTIM\Administrator`) və reboot sonrası Admin PowerShell-də:
  irm -UseBasicParsing http://10.10.20.12:8080/agent.ps1 | iex
  ```

---

### 10.7. Mərhələ 6 — Flow B: Çoxqatlı L4/L7 Reverse-Proxy Zənciri (`Tier2-A/B` & `Tier1-1/2`)

#### A) `Tier2-LongHaul-A` (`198.18.14.10/24`, `wg0: 10.99.0.21`)
- **Fayllar:** `configure_linux_network.sh`, `tier2_ja3_build.sh`, `tier2_ja3_redirector.sh`
- **VNC-də ilkin IP:**
  ```bash
  sudo ip addr add 198.18.14.10/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 198.18.14.1
  ```
- **SSH üzərindən `nginx 1.31.9 + OpenSSL 3.6.2 + JA3/JA4` yığımı və aktivləşdirilməsi:**
  ```bash
  scp -o ProxyJump=kali@192.168.50.193 \
      ~/Documents/PnetLab-Labs/APT/configs/02-network-and-pki/configure_linux_network.sh \
      ~/Documents/PnetLab-Labs/APT/configs/05-relay-c2-infra/tier2_ja3_build.sh \
      ~/Documents/PnetLab-Labs/APT/configs/05-relay-c2-infra/tier2_ja3_redirector.sh \
      user@198.18.14.10:~/
  ssh kali@192.168.50.193 '
    scp ~/tier2a-wg0.conf \
        ~/lab-pki-out/certs/tier2-edge/fullchain.pem \
        ~/lab-pki-out/certs/tier2-edge/privkey.pem \
        user@198.18.14.10:~/
  '
  ssh -J kali@192.168.50.193 -t user@198.18.14.10 '
    sudo bash ~/configure_linux_network.sh Tier2-LongHaul-A &&
    bash ~/tier2_ja3_build.sh &&
    sudo install -m 600 ~/tier2a-wg0.conf /etc/wireguard/wg0.conf &&
    sudo systemctl enable --now wg-quick@wg0 &&
    sudo mkdir -p /etc/nginx/certs &&
    sudo install -m 644 ~/fullchain.pem /etc/nginx/certs/c2.crt &&
    sudo install -m 600 ~/privkey.pem /etc/nginx/certs/c2.key &&
    rm -f ~/privkey.pem &&
    echo "\"925c7b6a3db2a8808ac065e0ce3b8ffb\" 1;" | sudo tee /etc/nginx/ja3-allowlist.conf &&
    sudo bash ~/tier2_ja3_redirector.sh enforce proxy
  '
  ```

#### B) `Tier2-Standby-B` (`198.18.16.10/24`, `wg0: 10.99.0.22` — Hazır Binary ilə 15 Saniyəlik Qurulum)
- **Fayl:** `configs/05-relay-c2-infra/tier2_standby_deploy.sh`
- **VNC-də ilkin IP:**
  ```bash
  sudo ip addr add 198.18.16.10/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 198.18.16.1
  ```
- **SSH üzərindən quraşdırma:**
  ```bash
  scp -o ProxyJump=kali@192.168.50.193 \
      ~/Documents/PnetLab-Labs/APT/configs/05-relay-c2-infra/tier2_standby_deploy.sh \
      ~/Documents/PnetLab-Labs/APT/configs/05-relay-c2-infra/tier2_ja3_redirector.sh \
      user@198.18.16.10:~/
  ssh kali@192.168.50.193 '
    scp user@198.18.14.10:/usr/sbin/nginx ~/nginx-ja3.bin &&
    scp ~/tier2b-wg0.conf ~/nginx-ja3.bin \
        ~/lab-pki-out/certs/tier2-edge/fullchain.pem \
        ~/lab-pki-out/certs/tier2-edge/privkey.pem \
        user@198.18.16.10:~/
  '
  ssh -J kali@192.168.50.193 -t user@198.18.16.10 '
    sudo bash ~/tier2_standby_deploy.sh ~/tier2b-wg0.conf ~/nginx-ja3.bin ~/fullchain.pem ~/privkey.pem ~/tier2_ja3_redirector.sh &&
    rm -f ~/privkey.pem
  '
  ```

#### C) `Tier1-L4Proxy-1` (`198.18.18.10`) və `Tier1-L4Proxy-2` (`198.18.18.11`)
- **Fayl:** `configs/05-relay-c2-infra/tier1_l4_passthrough.sh`
- **VNC-də ilkin IP-lər:**
  ```bash
  # Tier1-L4Proxy-1:
  sudo ip addr add 198.18.18.10/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 198.18.18.1
  # Tier1-L4Proxy-2:
  sudo ip addr add 198.18.18.11/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 198.18.18.1
  ```
- **SSH üzərindən quraşdırma:**
  ```bash
  scp -o ProxyJump=kali@192.168.50.193 ~/Documents/PnetLab-Labs/APT/configs/05-relay-c2-infra/tier1_l4_passthrough.sh user@198.18.18.10:~/
  ssh -J kali@192.168.50.193 -t user@198.18.18.10 'sudo bash ~/tier1_l4_passthrough.sh proxy Tier1-L4Proxy-1'

  scp -o ProxyJump=kali@192.168.50.193 ~/Documents/PnetLab-Labs/APT/configs/05-relay-c2-infra/tier1_l4_passthrough.sh user@198.18.18.11:~/
  ssh -J kali@192.168.50.193 -t user@198.18.18.11 'sudo bash ~/tier1_l4_passthrough.sh proxy Tier1-L4Proxy-2'
  ```
- **Canlı `TTL=30s` DNS Failover Əmri (`FastFlux-DNS` `.10` ↔ `.11` dəyişikliyi):**
  ```bash
  ssh -J kali@192.168.50.193 -t user@198.18.18.12 "sudo sed -i 's|cdn.edge-telemetry.apt/198.18.18.10|cdn.edge-telemetry.apt/198.18.18.11|' /etc/dnsmasq.d/lab-zones.conf && sudo systemctl restart dnsmasq"
  ```

---

### 10.8. Mərhələ 7 — HTTPS Veb Serverləri (`198.18.16.11`, `198.18.18.13`) və Tor `.onion` Servisi (`198.18.16.12`)
- **Fayllar:** `configs/04-dns-and-web-services/static_https_web_setup.sh`, `configs/04-dns-and-web-services/tor_hidden_portal_setup.sh`
- **VNC-də ilkin IP-lər:**
  ```bash
  # 198.18.16.11 (notes.cloud-sync.apt):
  sudo ip addr add 198.18.16.11/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 198.18.16.1
  # 198.18.18.13 (portal.corp-docs.apt):
  sudo ip addr add 198.18.18.13/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 198.18.18.1
  # 198.18.16.12 (Tor-Onion-Portal):
  sudo ip addr add 198.18.16.12/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 198.18.16.1
  ```
- **SSH üzərindən quraşdırma:**
  ```bash
  scp ~/Documents/PnetLab-Labs/APT/configs/04-dns-and-web-services/static_https_web_setup.sh \
      ~/Documents/PnetLab-Labs/APT/configs/04-dns-and-web-services/tor_hidden_portal_setup.sh \
      kali@192.168.50.193:~/

  # 1) notes.cloud-sync.apt (198.18.16.11):
  ssh -t kali@192.168.50.193 '
    scp ~/static_https_web_setup.sh ~/lab-pki-out/certs/notes-pointer/fullchain.pem ~/lab-pki-out/certs/notes-pointer/privkey.pem user@198.18.16.11:~/ &&
    ssh -t user@198.18.16.11 "sudo bash ~/static_https_web_setup.sh DeadDrop-Web ~/fullchain.pem ~/privkey.pem && rm -f ~/privkey.pem"
  '

  # 2) portal.corp-docs.apt (198.18.18.13):
  ssh -t kali@192.168.50.193 '
    scp ~/static_https_web_setup.sh ~/lab-pki-out/certs/web-portal/fullchain.pem ~/lab-pki-out/certs/web-portal/privkey.pem user@198.18.18.13:~/ &&
    ssh -t user@198.18.18.13 "sudo bash ~/static_https_web_setup.sh Web-Portal ~/fullchain.pem ~/privkey.pem && rm -f ~/privkey.pem"
  '

  # 3) Tor-Onion-Portal (198.18.16.12 — 127.0.0.1:8080 + v3 .onion):
  ssh -t kali@192.168.50.193 '
    scp ~/tor_hidden_portal_setup.sh user@198.18.16.12:~/ &&
    ssh -t user@198.18.16.12 "sudo bash ~/tor_hidden_portal_setup.sh"
  '
  ```

---

### 10.9. Mərhələ 8 — Flow A: 6 Tranzit Marşrutlaşdırıcı (`A` və `B` Zəncirləri) və Split-Tunnel SSL-VPN
- **Fayllar:** `configs/05-relay-c2-infra/transit_relay_node_setup.sh`, `configs/03-zone1-management/workstation_setup.sh`
- **VNC-də ilkin IP-lər (6 qovşaq):**
  ```bash
  # Əsas A Zənciri:
  # ORB-Router-T1A:  sudo ip addr add 203.0.113.10/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 203.0.113.1
  # ORB-Router-T2A:  sudo ip addr add 192.0.2.10/24   dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 192.0.2.1
  # ORB-Home-Exit1:  sudo ip addr add 198.18.17.10/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 198.18.17.1

  # Ehtiyat B Zənciri:
  # ORB-Router-T1B:  sudo ip addr add 203.0.113.11/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 203.0.113.1
  # ORB-Router-T2B:  sudo ip addr add 192.0.2.11/24   dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 192.0.2.1
  # ORB-Home-Exit2:  sudo ip addr add 198.18.17.11/24 dev ens3 && sudo ip link set ens3 up && sudo ip route add default via 198.18.17.1
  ```
- **`Kali-Operator` üzərindən 6 tranzit qovşağının və öz `wg0` + SSL-VPN mühitinin qurulması:**
  ```bash
  scp ~/Documents/PnetLab-Labs/APT/configs/05-relay-c2-infra/transit_relay_node_setup.sh kali@192.168.50.193:~/

  # Kali-Operator daxilində:
  scp ~/transit_relay_node_setup.sh ~/orbt1a-wg0.conf user@203.0.113.10:~/
  ssh -t user@203.0.113.10 'sudo bash ~/transit_relay_node_setup.sh ORB-Router-T1A ~/orbt1a-wg0.conf'

  for pair in "192.0.2.10:ORB-Router-T2A" "198.18.17.10:ORB-Home-Exit1" \
              "203.0.113.11:ORB-Router-T1B" "192.0.2.11:ORB-Router-T2B" "198.18.17.11:ORB-Home-Exit2"; do
    ip="${pair%:*}"; name="${pair#*:}"
    scp ~/transit_relay_node_setup.sh "user@${ip}:~/"
    ssh -t "user@${ip}" "sudo bash ~/transit_relay_node_setup.sh ${name}"
  done

  # İş stansiyasında wg0 (10.99.0.10), proxychains4 və Split-Tunnel SSL-VPN qurulumu:
  sudo bash ~/workstation_setup.sh ~/operator-wg0.conf
  ```

---

### 10.10. Mərhələ 9 — Ucdan-Uca Yoxlama və SIEM Korrelyasiya Əmrləri (Tam Xülasə)

1. **Flow B (`Win10-Domain-PC` PowerShell):**
   ```powershell
   nslookup cdn.edge-telemetry.apt
   curl.exe --ssl-no-revoke -I https://cdn.edge-telemetry.apt
   curl.exe --ssl-no-revoke https://notes.cloud-sync.apt/
   curl.exe --ssl-no-revoke https://portal.corp-docs.apt/
   ```
2. **Flow A (`Kali-Operator` — `tmux` daxilində Split-Tunnel SSL-VPN + AD sorğusu):**
   ```bash
   tmux new -s vpn
   sudo /usr/local/bin/start_split_sslvpn.sh
   # Tunnel is up and running çıxdıqdan sonra: Ctrl+B, sonra D
   ip -4 -br addr show ppp0
   smbclient -L //10.10.20.10 -U 'VICTIM\e.mammadov'
   ```
3. **SOC / Wazuh SIEM (`Zeek-Wazuh-SOC` CLI + Veb Panel):**
   - **CLI Xronologiya Korrelyasiyası (`Rule 81622`, `100510`, `100511`, `100512 Level 10`):**
     ```bash
     sudo /var/ossec/bin/agent_control -l
     sudo grep -E "10\.212\.134\.|198\.18\." /var/ossec/logs/alerts/alerts.json | tail -n 15 | python3 ~/soc_correlate_timeline.py
     ```
   - **Qrafik Veb Panel (`https://192.168.50.205/` → Threat Hunting → Events):**
     ```text
     rule.id : (81622 or 100510 or 100511 or 100512 or 60122)
     ```
