# Auto Feed Discovery – Report
**Aktualisiert:** 2026-11-29 13:21 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 2 |
| Kandidaten gesamt | **12593** |
| davon GitHub (Topics+Code) | **12423** |
| davon GitLab | **170** |
| davon Awesome-Lists | **2415** |
| Tools/Libraries vor Eval gefiltert | **1136** |
| davon Hard-Reject (awesome-Liste etc.) | **189** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **4184** |
| Vorfilter: DI-/IoC-Bibliotheken | **2** |
| EVAL-Kandidaten (nach Stratifizierung) | **432** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **432** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **430** |
| Neu angenommene Feed-Dateien | **3** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **190** |
| Abgelehnte Repositories (dieser Run) | **430** |
| davon GitLab abgelehnt | **15** |
| Feeds gesamt (aktiv) | **193** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **173275** |
| SQLite-Refresh-Cache-Hits | **54/193** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **394** |
| Falsche Größe (<30 / >2,000,000 IPs) | **25** |
| IP-Datei veraltet (>30d) | **11** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `1birdo_lyrebird_intel` | [1Birdo/lyrebird-intel](https://github.com/1Birdo/lyrebird-intel) | GITHUB | 6,924 | 67.1% | 0.0% | 0 | 🆕 NEU |
| `nawabs11_terrarium` | [nawabs11/terrarium](https://github.com/nawabs11/terrarium) | GITHUB | 19,176 | 66.3% | 0.0% | 0 | 🆕 NEU |
| `nawabs11_terrarium_ssh_bruteforce` | [nawabs11/terrarium](https://github.com/nawabs11/terrarium) | GITHUB | 8,609 | 80.7% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `njuj/unmask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/obstracts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xMarcio/pocindex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RavinduRathnayaka/LiveThreatMap-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EndlessFractal/Threat-Intel-Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `not-sekiun/Consortium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoasASantos/RTLC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxDcb/C2Implant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxDcb/C2TeamServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Z-Labs/bof-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SquidSec/SquidC5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burningwave/core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyanfish/naps2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/Nettacker` | GITHUB | IP-Datei 451d alt |
| `GamehunterKaan/AutoPWN-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i18next/i18next-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Udayraj123/OMRChecker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SimulPiscator/AirSane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manisandro/gImageReader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `margelo/react-native-vision-camera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonaslejon/malicious-pdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saraff-9EB1047A4BEB4cef8506B29BA325BD5A/Saraff.Twain.NET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `John00-crypto/sbft-bip39-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x90skysn3k/brutespray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberRoute/bruter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `calebevans/mulder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SlimKQL/Detections.AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kunai-project/kunai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a2awais/Threat-Hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotYuSheng/TracePcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Garyson26/Wiestell_threatIntel_platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshuagodwin7929/Purple-Team-Automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nebulock-Inc/agentic-threat-hunting-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kdeldycke/meta-package-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `molior-dbs/molior` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wimpysworld/deb-get` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aptly-dev/aptly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lbr38/repomanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rickysarraf/apt-offline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AOSC-Dev/oma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mexirica/aptui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HeiDumb/pacmangr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PatchMon/PatchMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheDuffman85/linux-update-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pawdroid/Free-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHSanaei/3x-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NiREvil/vless` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whoahaow/rjsxrd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mheidari98/.proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jichangtuijian-cheap/cheap-airports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sub-store-org/Sub-Store` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeilaoMi/AutoMergePublicNodes-Optimized` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahdibland/V2RayAggregator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhuhaiuk/free-nodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahanKenway/Freedom-V2Ray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abhixwill/enjoy-kids-sms-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peasoft/NoMoreWalls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `surgioproject/surgio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahdi0024/ProxyCollector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhyrzt/xrat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tony-wang1990/laowang-sub-converter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Barabama/FreeNodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v2macapp/v2mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiddify/Hiddify-Manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lunavaledev/muti_xray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-NeXT-Project/NeXT-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qr243vbi/nekobox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skjolber/3d-bin-container-packing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshspeagle/brutus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agourlay/zip-password-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfBlockerNG/pfBlockerNG` | GITHUB | Größe: 0 IPs |
| `yahuisme/vps-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acepanel/panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crazy-max/docker-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomMoulard/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aldaviva/Fail2Ban4Win` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sous-chefs/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oluceps/nixos-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirceanton/mikrotik-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2GT-Media-Group-LLC/mikrotik-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrAriaNet/Get-IP-Iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Davie3/mikrotik-cloudflare-iplist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beeyev/Mikrotik-RouterOS-automatic-backup-and-update` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirceanton/external-dns-provider-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danikf/tik4net` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cacti/plugin_mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luqasz/librouteros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sakib-m/IP-Prefix-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodePagol/ISP-Mikrotik-Billing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChiefGyk3D/pfsense-siem-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfrest/pfSense-pkg-saml2-auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfrest/pfSense-pkg-RESTAPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisghansen/kubernetes-pfsense-controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-socks5-tproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudnativelabs/kube-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ukanth/afwall` | GITHUB | IP-Datei 2375d alt |
| `iximiuz/pathviz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miniupnp/miniupnp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lenny-ts/caddy-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x-way/iptables-tracer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhaoweih/Shadowsocks-Tutorial` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `black-desk/cgtproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mintyYuki/antiddos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pspete/psPAS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruzickap/malware-cryptominer-container` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasserbdj96/hiphp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcocesarato/PHP-Antimalware-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dpangestuw/Free-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zloi-user/hideip.me` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfpcom/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunny9577/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/Rotating-Proxies-With-Python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JMousqueton/CTI-MSTeams-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wddadk/Offensive-OSINT-Tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jieyab89/OSINT-Cheat-sheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AynOps/AynOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryanguenthner/365` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ultrasecurity/webkiller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arxhr007/Aliens_eye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamehameha-ctrl/sniperscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotLoBi/NotLoBi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xInfection/TIDoS-Framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `forshaur/aarya` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zarcolio/sitedorks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ejfkdev/dj` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kosty-cloud/kosty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corvus-gateway/corvus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bukaleyang/zhongkui-waf` | GITHUB | IP-Datei 836d alt |
| `theonemule/docker-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agenticslabs-xyz/lurensic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marven11/Fenjing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RuiSiang/PoW-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Esri/geoportal-server-harvester` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `biandratti/huginn-net` | GITHUB | IP-Datei 70d alt |
| `aixisstudio/Wiretap` | GITHUB | Größe: 0 IPs |
| `bx33661/Wireshark-MCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Radz-04/Cybersecurity-survival-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dedsec1121fk/DedSec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NSM-Barii/Vader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `postfinance/topf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `serhii-myronets/terraform-talos-gitops-cluster` | GITHUB | IP-Datei 281d alt |
| `Suraj151/pdi-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daq-tools/kotori` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HydraDragonAntivirus/HydraDragonAntivirus` | GITHUB | Größe: 0 IPs |
| `stellar-optics/stellar-prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stellar-optics/stellar-xdr-lens` | GITHUB | IP-Datei 44d alt |
| `stellar-optics/stellar-focus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AyinkxLab/ai-code-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `8damon/Blackbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waydabber/BetterDisplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niklasr22/BrightIntosh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dCache/oncrpc4j` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antoniocosta/unifi-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hjdhjd/homebridge-unifi-protect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ozark-Connect/NetworkOptimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sirkirby/unifi-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tinkerologie/ha-unifi-insights` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabianishere/udm-iptv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ufozone/ha-unifi-voucher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foospidy/HoneyPy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheHive-Project/Cortex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cypwnpwnsocute/RedisHoneyPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrheinen/lophiid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qeeqbox/honeypots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/Python-Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freak3dot/wp-smart-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4D31/honeyku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mushorg/glutton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CHH/stack-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cymmetria/weblogic_honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UHH-ISS/honeygrove` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mushorg/snare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snooppr/snoop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frangelbarrera/OSINT-BIBLE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dfirtrack/dfirtrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mandiant/capa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dfir-iris/iris-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spender-sandbox/cuckoo-modified` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dloss/kelora` | GITHUB | IP-Datei 31d alt |
| `kacos2000/MFT_Browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morluto/rea` | GITHUB | Größe: 0 IPs |
| `clong/DetectionLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyb3rWard0g/mordor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GoogleCloudPlatform/security-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infosecn1nja/Red-Teaming-Toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbousseaden/PCAP-ATTACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `op7ic/BlueTeam.Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreatHuntingProject/ThreatHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benjeems/Presentations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hunters-forge/OSSEM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brexhq/substation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre-attack/bzar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beahunt3r/Windows-Hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahoo/rdfp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cisco/joy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neo23x0/auditd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/botsv2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StrackVibes/NRD-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rapid7/recog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmpireProject/Empire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `center-for-threat-informed-defense/adversary_emulation_library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salesforce/ja3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4D31/fatt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `draios/sysdig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasherezade/hollows_hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endgameinc/eql` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4D31/deception-as-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeeBrotherston/tls-fingerprinting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jandre/brosquery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tenzir/threatbus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FoxIO-LLC/LogSlash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salesforce/hassh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlueTeamLabs/sentinel-attack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Foundstone/ExpertInvestigationGuides` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeek/zeek-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHaggis/hunt-detect-prevent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sysinternals/ProcMon-for-Linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shuffle/Shuffle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mvelazc0/Oriana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHaggis/sysmon-dfir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chronicle/detection-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ssllabs/sslhaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arkime/arkime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endgameinc/varna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osquery/osquery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/hfinger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unfetter-analytic/unfetter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/botsv3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `austin-taylor/flare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cisco/mercury` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SuperCowPowers/zat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kolide/fleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `palantir/osquery-configuration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdsecactivebreach/SharpShooter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `A3sal0n/CyberThreatHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guardicore/monkey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4D31/detection-and-response-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdsecactivebreach/CACTUSTORCH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PowerShellMafia/PowerSploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Netflix/dispatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corelight/zeek2es` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sooshie/secrepo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sans-blue-team/DeepBlueCLI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/botsv1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `virustotal/yara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bro/bro-osquery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salesforce/jarm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brimsec/brim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trailofbits/presentations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyb3rWard0g/Invoke-ATTACKAPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dreadl0ck/netcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `palantir/alerting-detection-strategy-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sysinternals/SysmonForLinux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielbohannon/Revoke-Obfuscation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/salo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salesforce/GQUIC_Protocol_Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slackhq/go-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spectralops/preflight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zigrin-Security/CakeFuzzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpectralOps/keyscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `starkandwayne/safe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `retracedhq/retraced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RIPE-NCC/hadoop-pcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rapid7/metasploit-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GoVanguard/legion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KishanBagaria/padding-oracle-attacker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jery0843/torforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcinguy/scanmycode-ce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frida/frida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baalmor/cve-ape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simsong/tcpflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spectralops/netz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karimhabush/cyberowl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcwebbie/passpie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudsecurelab/security-acronyms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `docbleach/DocBleach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tfsec/tfsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apps/guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudflare/redoctober` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:tano-systems/meta-tanowrt` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:evlaV/srcpkg2git` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:alexs77/honeypot` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:fwijnholds/unifi-sonos` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:cipfp-ausias-march-group/rsp-ap` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:frankper/mudimodem` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:frankper/mudi7-battery-limit` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:DaveyD347/threat-intel-aggregator` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:smart-home-monitoring/traefik-unifi-dns` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:halczy/lede-docker-builder` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:wrtxtend/wrtxtend-packages` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:ochita/arcferrix-app-releases` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:rachlabxyz/rachlab-iac/opentofu/mikrotik_management` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:mkosednar/MikroTik-Scripting-Toolkit` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:oceaniagov-minitrue/minitrue-unpersons` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moritzthln/sandglass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `creatorofnotme/offertrust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcbelton/proofkin` | GITHUB | Größe: 0 IPs |
| `ccaiccie/aws-new-features` | GITHUB | Größe: 0 IPs |
| `langju123456/horizon-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OngsooLabs/agentic-development` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ccaiccie/azure-new-features` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CRM-Thunder/ZTP_POC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anshika-lamba/secpol-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `earnerbaymalay/earnerbaymalay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ccaiccie/gcp-new-features` | GITHUB | Größe: 0 IPs |
| `eepymir/W5-VA-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smsnalcrz/cafeflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-liber-primus/open-liber-primus.github.io` | GITHUB | Größe: 0 IPs |
| `lmmx/mibz2` | GITHUB | Größe: 0 IPs |
| `qomiralabs/ujira-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eshin087/gcdRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eslamifar/cisconetscanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IdleFarmHoldings/Early-Warning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jp101216/ITriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ememayyy/farsijudge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Salanto/BlockOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s3n-ops/k8s-flightsim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loysan-mendes/olvc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pichu2707/lazarobox-shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sheepyedu/LongWorkMem-Bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbhishekCisco/P4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prasangaramanpokharel/Azuta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brindiwankorpg/Brindiwanko` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LalitWagh34/ApplyTrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infodreamscapehub-bit/solarteamcore` | GITHUB | Größe: 0 IPs |
| `apms-org/design-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coyotecontuses341218/Too-Deep-To-Quit-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuyank-code/cognitive-holobiont-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nyxxxtech-ai/yt-auto-fleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Peyman-mxli/How-to-Become-a-Hacker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-oidc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `san40pan40/p5-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tom-Peters/Torn-WarStaxx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xcxcaoe/xc-v2node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linuslin-cto/Sculpt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yap2203/TraceChain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VitalPointAI/near-ai-vscode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kayitsang1/mail-blacklist` | GITHUB | IP-Datei 53d alt |
| `shimoza/tcp-awb` | GITHUB | IP-Datei 48d alt |
| `discord9/skyhook-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arjitjain40-rgb/fraud-detection-pyspark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ntmb-fb/MediaCave` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gigolajulian/juliangigola-com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paulourio/goblin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maisuradzee/bibmom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `innadav/easm-ingestion-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yukimemi/engawa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snehasishh23/grounded-financial-rag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sberex/DeFiMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sulemansaqib243342/SecureVault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ochsyp/terminal-logger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dlacksgud11111-tech/news-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yhoanes/Yhoanes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `retail-ai-inc/vulman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadDadVibe/OneMoreQuest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nekonaru/kalkulasa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickdotname/ugc-factory` | GITHUB | Größe: 0 IPs |
| `Siddharth-Jamdhade/CareLink` | GITHUB | Größe: 0 IPs |
| `mithudso/solmargintrader` | GITHUB | Größe: 0 IPs |
| `christy395/plainly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `l3sha1337/rodin-originos6-fod-fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xaorao/tapname` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHM0321/Unleak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UnknownDev2018/Kov-Sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Viox-Development/alice-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `urmydata/sjpt-master-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msulemantariq298/USB-Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SShaista/cyberwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beafn28/binoracle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-Institute/TwitterIPLists` | GITHUB | Größe: 0 IPs |
| `nordicnode/freebuff-changelog` | GITHUB | IP-Datei 58d alt |
| `artsbykriss/web3-audit-codespace-snapshot` | GITHUB | Größe: 0 IPs |
| `zekaizer/msgarc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erik-lab/eme-chat-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-Institute/LinkedInIPLists` | GITHUB | Größe: 0 IPs |
| `bazilinskyy/coupled-carla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bigrex234/bigrex234` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d-oit/do-context-shield` | GITHUB | Größe: 0 IPs |
| `edithatogo/aegisworkbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `floppa078-afk/gump` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TarunRaghav402/Anvil` | GITHUB | Größe: 0 IPs |
| `mitratnh1-jpg/RUtusDev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exactml/marginal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jikrilar/hoaxlin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deekshithkumar257-cloud/Trace-X-Dk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdmanjar/leetcode-solutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `okifirsyah404/ims-erp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-Institute/FacebookIPLists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RanaShaykhayn/semantic-llm-router-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hu3367/junqi_engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dannyspace21/Ratchet-Wrench` | GITHUB | Größe: 0 IPs |
| `hivepaas/zig-uikit` | GITHUB | Größe: 0 IPs |
| `ryanhunt/scansnipswift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MyriaGames/MyriaMonoRealm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dzaal/StingyScan-for-Plesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-Institute/Digitalocean-ASN-and-IPs-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kanthorlabs/sag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amit590590/saafhawa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nsdlshahpur-wq/Algos-5.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IbrahimHafez1/loadwise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Megatron-Prime86/Hyperion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UtshaBasak/Prohori` | GITHUB | Größe: 0 IPs |
| `jangidpranshu1989-create/cairn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akashmac2403-byte/chartink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meteoriskitalia-netizen/MeteoRisk-Light-v2` | GITHUB | Größe: 0 IPs |
| `raunakiitp/CodvianRouter` | GITHUB | Größe: 0 IPs |
| `GeraniumLabs/Trust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rosw/python_xray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leelakrishnasaisriprasadu08-afk/every_thing_here` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `go-gitsafe/gitsafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shivamwebdesigns/Shivam-Web-Designs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdulwasay4203-ds/my-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamilio/hey-boss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ker0s3ner/Lens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NVIDIA-NeMo/agent-hardener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FerretMedia/linker-edit` | GITHUB | Größe: 0 IPs |
| `kaang66/nevertwice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EthanChen5291/internship-alerts` | GITHUB | IP-Datei 152d alt |
| `lnpakllc/lnpak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LiamCarPer/enterprise-detection-lab` | GITHUB | Größe: 0 IPs |
| `zoxknez/sapice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `optimiumnexusllc/SYNDRAKON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaimzamzuri/project-own` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neelimaannamayi-sudo/real-estate-villa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhananjaypai08/cloaked` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bigbadevilaussie-hue/Moto-Mate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reunivostartup-codebase/ReUnivoPreLaunchWebsite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arunimshukla/ai-security-job-alert-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Antiz96/aps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 22,487 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist_ssh` | GITHUB | 4,172 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,824 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,447 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,873 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_http_anonymous` | GITHUB | 603 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,399 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 826 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_elite` | GITHUB | 610 | 8.5% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl_elite` | GITHUB | 537 | 9.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 292 | 12.8% | 60 | 2026-07-04 |
| `ercindedeoglu_proxies` | GITHUB | 54,974 | 0.6% | 375 | 2026-07-05 |
| `ercindedeoglu_proxies_socks4` | GITHUB | 18,974 | 1.9% | 375 | 2026-07-05 |
| `ercindedeoglu_proxies_socks5` | GITHUB | 20,600 | 2.6% | 375 | 2026-07-05 |
| `tuanminpay_live_proxy` | GITHUB | 14,322 | 1.4% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_http` | GITHUB | 6,616 | 1.9% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks4` | GITHUB | 5,194 | 2.0% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks5` | GITHUB | 7,464 | 2.9% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,379 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,501 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,586 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,636 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,207 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `bert_janp_open_source_threat_intel_feeds` | GITHUB | 4,193 | 64.3% | 938 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `stamparm_maltrail` | GITHUB | 16,845 | 2.4% | 8661 | 2026-11-22 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 509 | 42.0% | 407 | 2026-11-22 |
| `mohammedcha_proxripper` | GITHUB | 54,201 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,455 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,572 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,249 | 0.2% | 36 | 2026-07-05 |
| `telekom_security_listbot` | GITHUB | 539 | 10.4% | 22 | 2026-10-18 |
| `dinoz0rg_proxy_list` | GITHUB | 91,819 | 0.2% | 22 | 2026-07-05 |
| `dinoz0rg_proxy_list_http` | GITHUB | 1,890 | 2.6% | 22 | 2026-07-05 |
| `dinoz0rg_proxy_list_socks5` | GITHUB | 94,877 | 0.2% | 22 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,718 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,093 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 138,921 | 0.6% | 20 | 2026-05-28 |
| `bilsectr_sgb_api_bridge` | GITHUB | 16,974 | 5.7% | 9 | 2026-08-03 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 93,337 | 36.7% | 8 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_emerging_threats` | GITHUB | 577 | 36.7% | 8 | 2026-07-03 |
| `ankaboot_source_email_open_data` | GITHUB | 499,139 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 102,695 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,416 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 155,949 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 81,248 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 94,716 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 326,479 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 67,127 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 241,613 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 26,350 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 16,023 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 13,640 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,157 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_forums` | GITHUB | 14,470 | 5.5% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,789 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 639 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,318 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,242 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 14,999 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 31,371 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_attacks_bots` | GITHUB | 1,514 | 29.5% | 10 | 2026-07-06 |
| `configserverapps_service_blocklists_attacks_ssh` | GITHUB | 3,903 | 86.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_abusers_1d` | GITHUB | 5,719 | 4.1% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,073 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 485 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_attacks_imap` | GITHUB | 5,053 | 40.8% | 10 | 2026-07-09 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 2,554 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 9,044 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,225 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 151,665 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_attacks_bruteforce` | GITHUB | 788 | 47.1% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 29,294 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 5,252 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,799 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_attacks_mail` | GITHUB | 6,302 | 64.3% | 10 | 2026-10-11 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,899 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,734 | 63.0% | 10 | 2026-11-26 |
| `ian_lusule_proxies` | GITHUB | 2,858 | 2.4% | 9 | 2026-07-05 |
| `ian_lusule_proxies_socks5` | GITHUB | 1,554 | 3.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 342,368 | 22.0% | 6 | 2026-07-08 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `realizelol_torblocklist` | GITHUB | 1,351 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 112 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,988 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,418 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 102 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_malicious_ip` | GITHUB | 107,830 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,967 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,721 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 73 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,119 | 76.5% | 3 | 2026-08-09 |
| `toxyl_ossh_swarm_wordlists` | GITHUB | 32,074 | 68.4% | 1 | 2026-07-14 |
| `infosecuniversity_block_list` | GITHUB | 1,439 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 147,068 | 51.5% | 1 | 2026-10-11 |
| `klonet_it_ip_threat_lists_blocklist_apache` | GITHUB | 9,499 | 9.7% | 1 | 2026-10-11 |
| `idleadmin_threatfeed` | GITHUB | 51,860 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 77,831 | 13.1% | 0 | 2026-05-24 |
| `kraloveckey_ipsets_blocklist_dm_tor` | GITHUB | 7,077 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 144,995 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,169 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_myip_full` | GITHUB | 198,010 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 142,311 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_blocklist_net_ua` | GITHUB | 237,582 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,236 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_2` | GITHUB | 39,019 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 494 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 16,889 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_3` | GITHUB | 17,537 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_4` | GITHUB | 8,224 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 7,303 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_yoyo_adservers` | GITHUB | 6,614 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_30d` | GITHUB | 3,750 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_updated_30d` | GITHUB | 3,583 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,117 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,531 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_5` | GITHUB | 2,966 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,438 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_bds_atif` | GITHUB | 460 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_c2intel_unverified` | GITHUB | 10,461 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_gpf_comics` | GITHUB | 1,003 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_tor_exits` | GITHUB | 1,255 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 994 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 899 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 1,001 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 742 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_myip` | GITHUB | 1,099 | 65.5% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 956 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_7d` | GITHUB | 1,336 | 40.9% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_iblocklist_onion_router` | GITHUB | 595 | 41.2% | 0 | 2026-07-05 |
| `kraloveckey_ipsets_blocklist_cleantalk_7d` | GITHUB | 1,975 | 4.9% | 0 | 2026-07-31 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,459 | 46.7% | 0 | 2026-07-31 |
| `kraloveckey_ipsets_blocklist_cleantalk_updated_7d` | GITHUB | 978 | 8.1% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 13,018 | 44.4% | 0 | 2026-08-08 |
| `feezony_feezony_ip_inbound_blocklist_split` | GITHUB | 91,704 | 1.3% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_19` | GITHUB | 90,271 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_30` | GITHUB | 91,964 | 2.5% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_35` | GITHUB | 93,305 | 1.4% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_20` | GITHUB | 88,188 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_28` | GITHUB | 93,528 | 1.4% | 0 | 2026-08-09 |
| `taylored_itmail_blacklists` | GITHUB | 111,145 | 5.9% | 0 | 2026-08-09 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,667 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 38,663 | 49.2% | 0 | 2026-08-09 |
| `hezhidong_scanguard` | GITHUB | 323 | 91.3% | 0 | 2026-08-10 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,753 | 2.7% | 0 | 2026-08-10 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_7d` | GITHUB | 1,000 | 5.7% | 0 | 2026-08-11 |
| `theseuss_usom_siber_edl` | GITHUB | 16,420 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,790 | 23.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_all_feed` | GITHUB | 17,208 | 53.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_honeypot_feed` | GITHUB | 10,851 | 46.6% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_nginx_feed` | GITHUB | 3,011 | 71.1% | 0 | 2026-08-12 |
| `zgzyh_malicious_website_detection` | GITHUB | 33,747 | 3.1% | 0 | 2026-08-15 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,540 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,032 | 9.3% | 0 | 2026-09-13 |
| `brandontroidl_blocklist` | GITHUB | 2,846 | 67.4% | 0 | 2026-09-24 |
| `brandontroidl_blocklist_all_30d` | GITHUB | 3,579 | 69.2% | 0 | 2026-09-24 |
| `brandontroidl_blocklist_all_7d` | GITHUB | 1,318 | 61.7% | 0 | 2026-09-24 |
| `brandontroidl_blocklist_all_24h` | GITHUB | 489 | 65.2% | 0 | 2026-09-24 |
| `brandontroidl_blocklist_standard` | GITHUB | 227 | 52.5% | 0 | 2026-09-24 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split` | GITHUB | 95,012 | 0.2% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 96,560 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 94,926 | 1.9% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_31` | GITHUB | 92,620 | 2.2% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_22` | GITHUB | 97,124 | 2.1% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 44,658 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc` | GITHUB | 6,798 | 84.6% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 6,730 | 84.4% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_ai_infra` | GITHUB | 2,374 | 76.9% | 0 | 2026-09-25 |
| `brandontroidl_blocklist_all_90d` | GITHUB | 6,083 | 61.9% | 0 | 2026-10-11 |
| `brandontroidl_blocklist_aggressive` | GITHUB | 68 | 80.9% | 0 | 2026-10-11 |
| `helio4k_bad_ip` | GITHUB | 1,213 | 43.3% | 0 | 2026-10-25 |
| `verkombr_block_list_firewalls` | GITHUB | 958 | 46.9% | 0 | 2026-10-25 |
| `blawoblowa_blackened` | GITHUB | 1,766 | 56.0% | 0 | 2026-11-01 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | GITHUB | 7,097 | 13.1% | 0 | 2026-11-08 |
| `kraloveckey_ipsets_blocklist_secops_tor_exits` | GITHUB | 1,217 | 69.7% | 0 | 2026-11-08 |
| `claudiusdecimius_ioc_ipsets_firehol_level4` | GITHUB | 156,052 | 1.6% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level2` | GITHUB | 14,642 | 19.8% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 583 | 32.4% | 0 | 2026-11-22 |
| `1birdo_lyrebird_intel` | GITHUB | 6,924 | 67.1% | 0 | 2026-11-29 |
| `nawabs11_terrarium` | GITHUB | 19,176 | 66.3% | 0 | 2026-11-29 |
| `nawabs11_terrarium_ssh_bruteforce` | GITHUB | 8,609 | 80.7% | 0 | 2026-11-29 |

---
*Generiert: 2026-11-29 13:21 CET (Europe/Berlin)*