# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-13 20:29 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 5 |
| Kandidaten gesamt | **11519** |
| davon GitHub (Topics+Code) | **11316** |
| davon GitLab | **203** |
| davon Awesome-Lists | **2419** |
| Tools/Libraries vor Eval gefiltert | **1025** |
| davon Hard-Reject (awesome-Liste etc.) | **174** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3223** |
| Vorfilter: DI-/IoC-Bibliotheken | **2** |
| EVAL-Kandidaten (nach Stratifizierung) | **962** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **934** |
| davon angenommene Repositories | **10** |
| davon abgelehnte Repositories | **924** |
| Neu angenommene Feed-Dateien | **10** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **159** |
| Abgelehnte Repositories (dieser Run) | **924** |
| davon GitLab abgelehnt | **3** |
| Feeds gesamt (aktiv) | **169** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (7 Quellen) | **478734** |
| SQLite-Refresh-Cache-Hits | **54/166** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **710** |
| Repo zu alt (>30d) | **87** |
| Falsche Größe (<30 / >2,000,000 IPs) | **77** |
| IP-Datei veraltet (>21d, Proxy >5d) | **47** |
| Overlap mit HQ-Feeds zu gering (<20%) | **2** |
| Sonstige | **1** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `liderredcro_ip_black_list` | 46,950 | 64 % | 0.0 % | 2 T | 2,511 | 2/14 | ❌ nur an 2 von 14 Tagen geaendert |
| `liderredcro_ip_black_list_argus_ips_threat` | 43,485 | 55 % | 0.0 % | 2 T | 8,322 | – | ❌ Overlap 55 % < 55 % |
| `redinheaven_ssh_tarpit_blocklist` | 11,321 | 49 % | 0.0 % | 1 T | 2,110 | – | ❌ Overlap 49 % < 55 % |
| `felixforsman_honeynet_threat_hunting` | 7,334 | 67 % | 0.0 % | 2 T | 738 | 1/14 | ❌ nur an 1 von 14 Tagen geaendert |
| `lithographic_communications_pfsense_blocklist` | 5,955 | 24 % | 0.0 % | 1 T | 1,274 | – | ❌ Overlap 24 % < 55 % |
| `itsecops_groms_external_blocklist_feeds` | 5,062 | 4 % | 0.0 % | 1 T | 3,764 | – | ❌ Overlap 4 % < 55 % |
| `kubehive_net_blocklists` | 956 | 85 % | 0.0 % | 0 T | 31 | – | ❌ wirkt wie Kopie (kaum eigene IPs) |
| `ps1985sw_blocklists` | 211 | 24 % | 0.0 % | 0 T | 49 | – | ❌ Overlap 24 % < 55 %; wirkt wie Kopie (kaum eigene IPs); nur 211 IPs |
| `chezokid44_ip_block_list` | 62 | 94 % | 0.0 % | 0 T | 3 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 62 IPs |
| `teohumble1_teohumble` | 51 | 72 % | 0.0 % | 6 T | 7 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 51 IPs; Datei 6 Tage alt |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `redinheaven_ssh_tarpit_blocklist` | [redinheaven/ssh-tarpit-blocklist](https://github.com/redinheaven/ssh-tarpit-blocklist) | GITHUB | 11,321 | 49.3% | 0.0% | 0 | 🆕 NEU |
| `chezokid44_ip_block_list` | [chezokid44/ip-block-list](https://github.com/chezokid44/ip-block-list) | GITHUB | 62 | 93.5% | 0.0% | 0 | 🆕 NEU |
| `ps1985sw_blocklists` | [PS1985SW/blocklists](https://github.com/PS1985SW/blocklists) | GITHUB | 211 | 24.2% | 0.0% | 0 | 🆕 NEU |
| `lithographic_communications_pfsense_blocklist` | [Lithographic-Communications/pfsense-blocklist](https://github.com/Lithographic-Communications/pfsense-blocklist) | GITHUB | 5,955 | 24.1% | 0.0% | 0 | 🆕 NEU |
| `itsecops_groms_external_blocklist_feeds` | [itsecops-groms/external-blocklist-feeds](https://github.com/itsecops-groms/external-blocklist-feeds) | GITHUB | 5,062 | 4.2% | 0.0% | 0 | 🆕 NEU |
| `liderredcro_ip_black_list` | [liderredcro/IP_Black_List](https://github.com/liderredcro/IP_Black_List) | GITHUB | 46,950 | 64.4% | 0.0% | 0 | 🆕 NEU |
| `liderredcro_ip_black_list_argus_ips_threat` | [liderredcro/IP_Black_List](https://github.com/liderredcro/IP_Black_List) | GITHUB | 43,485 | 54.8% | 0.0% | 0 | 🆕 NEU |
| `teohumble1_teohumble` | [teohumble1/teohumble](https://github.com/teohumble1/teohumble) | GITHUB | 51 | 72.5% | 0.0% | 1 | 🆕 NEU |
| `kubehive_net_blocklists` | [kubehive-net/blocklists](https://github.com/kubehive-net/blocklists) | GITHUB | 956 | 85.3% | 0.0% | 0 | 🆕 NEU |
| `felixforsman_honeynet_threat_hunting` | [felixforsman/honeynet-threat-hunting](https://github.com/felixforsman/honeynet-threat-hunting) | GITHUB | 7,334 | 66.7% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZappaBoy/vuln-scanner` | GITHUB | IP-Datei 145d alt |
| `EG-ETCS/Incidents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `collinbarrett/FilterLists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrjackyliang/pfsense-sinkhole` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakobhellermann/hk-fsms` | GITHUB | IP-Datei 78d alt |
| `aaronaxvig/firewallissues` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipfabric/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qianbinbin/transmission-block` | GITHUB | IP-Datei 175d alt |
| `studyfranco/simply_ip_exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owl234/ARL-Next` | GITHUB | IP-Datei 226d alt |
| `pfsensible/pfblockerng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dirpyth/agentic-attack-detections` | GITHUB | Overlap zu gering: 3.6% |
| `tatsuikeda/pfsense-audit-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zdmilot/unifi-additive-blocklist` | GITHUB | Größe: 0 IPs |
| `cdi-net/suru-foss` | GITHUB | IP-Datei 170d alt |
| `buildplan/csdp-caddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fredinni/Proyecto-Portafolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MostlyWithinSpec/Goblin-Gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aifred0729-TW/Minerva` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SenEriaSas/log-investigator` | GITHUB | Größe: 0 IPs |
| `piyushsinghania108/Hold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metril/pfsense-backups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ssl/SecCollection` | GITHUB | IP-Datei 26d alt |
| `resistezauxhackeurs/cyberlab-setup` | GITHUB | IP-Datei 29d alt |
| `vigildas05/honeypot-security-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoesssLR/Botnet_Cibersecurity` | GITHUB | IP-Datei 58d alt |
| `eshlomo1/Microsoft-Sentinel-SecOps` | GITHUB | Zu alt: 142d |
| `PacktPublishing/Implementing-and-Administering-Cisco-Solutions` | GITHUB | Zu alt: 549d |
| `rigspark/rigspark` | GITHUB | IP-Datei 75d alt |
| `pswalia2u/Pentest_Commands` | GITHUB | IP-Datei 1174d alt |
| `ninalx/table2vec-lideng` | GITHUB | Zu alt: 2968d |
| `T1M3-30M3/RootNotes` | GITHUB | Zu alt: 240d |
| `mowenQWQ/SilverFox-Detector` | GITHUB | Zu alt: 44d |
| `bdemir97/bugi_binance_bot` | GITHUB | Zu alt: 896d |
| `MarkO-555/CoCoIO-NIC-Base-Code` | GITHUB | Zu alt: 1366d |
| `sarthakmhatre2005/Autonomous-Cyber-Defence-system` | GITHUB | Zu alt: 135d |
| `reza-mohammadvand/Chat_Bot` | GITHUB | Zu alt: 444d |
| `telsy-cyberops/research` | GITHUB | Zu alt: 2189d |
| `CyDefOps/project-killchain` | GITHUB | Zu alt: 848d |
| `BRANDEFENSE/IoC` | GITHUB | Zu alt: 51d |
| `likekabin/CyberMonitor-APT_CyberCriminal_Campagin_Collections` | GITHUB | Zu alt: 3037d |
| `ThreatMon/ThreatMon-Reports-IOC` | GITHUB | Zu alt: 481d |
| `whichbuffer/Conti-Ransomware-IOC` | GITHUB | Zu alt: 1739d |
| `intell917/indicators_of_compromise` | GITHUB | Zu alt: 282d |
| `pakaplace/ICO-whitepaper-analysis` | GITHUB | Zu alt: 3233d |
| `ar005/mal-rev` | GITHUB | Zu alt: 90d |
| `Los-merengue/CloudSec_Scripts` | GITHUB | Zu alt: 758d |
| `Oyupa/Evidencias-TFG` | GITHUB | Zu alt: 170d |
| `Jaysenso/CZ3004-MDP` | GITHUB | Zu alt: 988d |
| `duke421/trickbot-pcap-threat-investigation` | GITHUB | Zu alt: 274d |
| `ALLAKORI/Linux-Server-Compromise-Forensic-Investigation-Lab` | GITHUB | Zu alt: 245d |
| `ibrahim-mukhtar-saidu/cybernova-malware-analysis-sandbox` | GITHUB | Zu alt: 94d |
| `cyber-evangelists/threat-mon-rag` | GITHUB | Zu alt: 305d |
| `KaiLiu-Leo/TTPDrill-0.5` | GITHUB | Zu alt: 2389d |
| `virochanmourya/grid-fault-isolator-asic` | GITHUB | Größe: 0 IPs |
| `Falsimane/collecting-cti-sources` | GITHUB | Zu alt: 40d |
| `netwrkspider/malwareSample` | GITHUB | Zu alt: 292d |
| `WiredPulse/BlueSpectrum` | GITHUB | Zu alt: 3631d |
| `mtnmunuklu/alterix` | GITHUB | Zu alt: 686d |
| `mchyasn/Cybersecurity-Home-Lab` | GITHUB | Zu alt: 519d |
| `Qc-TX/node_detection` | GITHUB | Zu alt: 1116d |
| `T-SecLab/SideWinder` | GITHUB | Zu alt: 2038d |
| `slaclab/ATEF_timing_config` | GITHUB | Zu alt: 50d |
| `cschneider4711/quick-npm-module-scanner` | GITHUB | Zu alt: 382d |
| `almondshawarma/TAMUTRAP-timing` | GITHUB | Zu alt: 89d |
| `nguyenchicong035/Code` | GITHUB | IP-Datei 38d alt |
| `akamai/esg-secops` | GITHUB | Zu alt: 852d |
| `clementfvrl/STM32_Projet` | GITHUB | Zu alt: 535d |
| `firstwatchcyber/Malware-TTP-IOC` | GITHUB | Zu alt: 1220d |
| `DawnEve/txtBlog` | GITHUB | Zu alt: 211d |
| `codyave/WhiteHat` | GITHUB | Zu alt: 90d |
| `yzaguirre/alexandria` | GITHUB | Zu alt: 958d |
| `misterkrittin/Scripts-MikroTik` | GITHUB | Zu alt: 1022d |
| `Phoenix-CS02-Cybersecurity-project/Phoenix-CS02-CyberSecurity_Project` | GITHUB | Zu alt: 1639d |
| `Zusyaku/Termux-And-Kali-Linux-V3` | GITHUB | Zu alt: 1638d |
| `Ajqx255/OSCP` | GITHUB | Zu alt: 2247d |
| `shipcod3/IRC-Bot-Hunters` | GITHUB | Zu alt: 1379d |
| `evilc0deooo/PentesterSpecialDict` | GITHUB | Zu alt: 544d |
| `stromwise/Ethical-Hacking` | GITHUB | Zu alt: 1089d |
| `Rolexsir420/-moderation-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RedWolfLabs/cyber-threat-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Juliaa50/threat-watch-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KDN-07/AsyncRAT-Malware-Analysis` | GITHUB | Größe: 2 IPs |
| `dodog/sk-cz-fakenews-blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Echo2Niner/ip-blocklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `MOHAMMAD-BADOL/MCS-TG-CORE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3VwVnts/mikrotik-adlist-ru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scsds-red/blacklist_sources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svitorbryan-source/nyvox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dryaf/dnsfilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gncnpk/nemesiis-honeypot` | GITHUB | Größe: 0 IPs |
| `jcliff01/quantum-threat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KontikiOS/edl-discovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orjanj/NemesIIS_threat_hunter` | GITHUB | Overlap zu gering: 13.2% |
| `kgsensei/AnonymousExtension` | GITHUB | Größe: 0 IPs |
| `DmytroSava/network-attack-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dfault-user/CVM-Sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MojoJojoSK/TCL_GoogleTV_BlockList` | GITHUB | Größe: 0 IPs |
| `hogum/blocklist` | GITHUB | Größe: 0 IPs |
| `cyberpascal1101/linux-malware-research` | GITHUB | Größe: 7 IPs |
| `mosterme/mediathek-blacklist` | GITHUB | Größe: 0 IPs |
| `blsssdsavip/ai-trading-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1337isnot1337/solved-conjectures` | GITHUB | IP-Datei 22d alt |
| `UNIITY-Team/SEDAP-Express` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0liverFlow/HookPhish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splorp/wordpress-comment-blocklist` | GITHUB | Größe: 0 IPs |
| `rainbowdashlabs/reputation-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirsayed303/samsung-android-mtp-tft-unlock-tool-2026-mavelin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ansh-Vortex/Vortex-Advance-RAT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shmakov/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `regantemudo/dfir-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `palahsu/DDoS-Ripper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isometriks/IsometriksSpamBundle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhyrzt/xrat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmwengxing/CFPilot` | GITHUB | IP-Datei 26d alt |
| `KKloudTarus/synapse-ce` | GITHUB | IP-Datei 79d alt |
| `crazy-max/docker-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wiresage/mikrotik-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danikf/tik4net` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2GT-Media-Group-LLC/mikrotik-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FingerlessGlov3s/OPNsensePIAWireguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaymzh/iptstate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FoobarOy/foomuuri` | GITHUB | IP-Datei 257d alt |
| `zsazsa-project/zsazsa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreatRecall/zettelforge` | GITHUB | IP-Datei 242d alt |
| `gripebomb/ThreatDeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ytkoka/impersonate-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sazabi/cve.now` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caswaf/caswaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bruneaug/DShield-SIEM` | GITHUB | IP-Datei 198d alt |
| `depalmar/ai_for_the_win` | GITHUB | IP-Datei 358d alt |
| `maxDcb/C2Implant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tempesta-tech/tempesta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirceanton/external-dns-provider-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wagga40/LogsTotal` | GITHUB | IP-Datei 77d alt |
| `shgew/cs-firewall-bouncer-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wolffcatskyy/crowdsec-blocklist-import` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahuisme/vps-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/Bug-Bounty-Tampermonkey-Scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtheuma/epson2paperless` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BestBcz/BiliURL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webishdev/fail2ban-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JavierOlmedo/Fridagate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Karib0u/rustinel-rules` | GITHUB | Größe: 0 IPs |
| `BLuef0x27/IIS2Bleed-Nemesiis-detection-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agit8or1/OPNMGR` | GITHUB | Größe: 0 IPs |
| `jboneng/pyopticfilm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxDcb/C2Core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fstubner/netscli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Am0rphous/Dark-Net-Collection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `K3ysTr0K3R/CamTRON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cnbatch/junctionsocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nofly-org/agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tzeentchnet/BruteForce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxDcb/C2LinuxImplant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emjjkk/beat-detection` | GITHUB | IP-Datei 314d alt |
| `XiaoHuang-DEV/VioletToolBox-Plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zpdldhkdl/honeypot-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrM8BRH/Defensive-Security-Hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Juwon1405/agentic-dfir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paepckehh/opnborg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AuvaLabs/threatwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karlonovak/whosthat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Armswithinkindle/Active-Port-Socket-Inspector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `C0oki3s/veilgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bozhouDev/ipqc-toolkit` | GITHUB | Größe: 0 IPs |
| `xqtrai/irtex` | GITHUB | Größe: 0 IPs |
| `afernandes/GlobalKeyboardCapture.Maui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxDcb/PowershellWebDelivery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valystrum/Valystrum-NemesIIS-Hunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PeekAndPoke/ultra` | GITHUB | IP-Datei 244d alt |
| `aegoroff/hc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefgo/ha-crowdsec-integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prophecy1345/termchat.app` | GITHUB | Größe: 0 IPs |
| `secwexen/security-playbooks` | GITHUB | IP-Datei 160d alt |
| `boringtools/git-alerts-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `egberts/vim-syntax-nftables` | GITHUB | IP-Datei 405d alt |
| `klar-im/engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guidegram/guidegram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AkbarWiraN/my-rep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fooHQ/foojank` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VulnRadar/vulnradar.dev` | GITHUB | IP-Datei 123d alt |
| `narrowin/networka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `provrb/react` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utsanjan/LockURL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev2k6/nginora` | GITHUB | Größe: 0 IPs |
| `xIBBAx/clayvoyant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sapo-17/Midra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `konstruktor1/unifi-stubd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Varunpoojari/Adaptive_AI_Honeypot_System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nirholas/x402-reputation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DarkNikGr/openwrt-capsman-v2-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SUmidcyber/Malware-Analysis-Reports` | GITHUB | Größe: 8 IPs |
| `link-society/krouter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agentnameservice/trust-index-spec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chrisvgt/ansible-rathole-webguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nirholas/reputation-fee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dadevel/http-spray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AjayBThorat-20/devcompass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kripersi/RAT-tg-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gilbertorconde/x2000-extras` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marlboro62/opnsense-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Highfivery/zero-spam-for-wordpress` | GITHUB | IP-Datei 340d alt |
| `deimos-hq/wardlatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GinCz/Linux_Server_Public` | GITHUB | IP-Datei 120d alt |
| `jenkinsmichpa/coconut_crab` | GITHUB | IP-Datei 594d alt |
| `VolkanSah/BatConsole` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/arango_taxii_server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naravid19/php2shell-ioc` | GITHUB | IP-Datei 22d alt |
| `Luzifer/named-blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodeClarityCE/deployment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balongbesuk/MikhPay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luciano-veiga/quarta-do-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PHPCraftdream/tor-socks5` | GITHUB | IP-Datei 26d alt |
| `fabriziosalmi/wafcontrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markusjupe/F5-iRule-Editor-NG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZafranYusof/CryptoJackMonero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahsanulhaqueromman/VAULT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tikoci/centrs` | GITHUB | IP-Datei 124d alt |
| `sreehariworks8471-star/ShadowTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `md-irohas/rcap-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samma-io/guide` | GITHUB | IP-Datei 75d alt |
| `Leproide/Ring-Intercom-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DonMorpheus/maelstrom-c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x5070/Skidnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5kidRo0t/VenomStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ex-cal1bur/CVE-2026-88965` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igovindkadam/ai-cyber-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dadevel/krb-spray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andriyze/shakerscan` | GITHUB | Größe: 0 IPs |
| `flyingwebie/wordpress-coolify-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/php-remediation-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Viktor45/meowkrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vitorhmina/QoSI_TP3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeo/iris` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guxiaokang91-del/bt-waf-pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahilshajahan/NetCutix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anushbamane/soc-wazuh-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sable-Research/CVE-2026-145717` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reworkio/rework-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `batuhnzdmr/magento2-catalog-search-spam-filter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesccupps/NetSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ludocius/creep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erneywhite/aapanel-crowdsec` | GITHUB | Größe: 0 IPs |
| `dalcorsogabriel/routerscope` | GITHUB | Größe: 0 IPs |
| `account-IlIl/AZUL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unerror/security` | GITHUB | Größe: 0 IPs |
| `razzchy777/Automated-SOC-Threat-Intel-SOAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasontitus/metal-xray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `relayshield/relayshield-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `R0N1N9/cti` | GITHUB | Größe: 0 IPs |
| `nzrmohammad/Remnabot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ModiManan808/rootkit-c2-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cannykorea102030-wq/best-v2ray-sub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `palindsay/glkvm-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doctena/octorules-google` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mar0ls/shodan_go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SyncodeX7/MeThor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1nc0gn30/NullAI-HexStrike-AI-Terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xamisnet/mitre-threatboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `traptech132/ratagram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmirHesamNiami/Abuse-IP-Blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bnomei/towershield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azeth-protocol/cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `commonworld-one/agentreach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azeth-protocol/agent-commerce-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azeth-protocol/agent-starter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InversionStudios/davinci-auto-marker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mengoulajonathan82-create/NetSecOps-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DarkGlitchLegion/zhask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netstar-labs/unmask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bookantna/phishMe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VAROIndustries/LinkGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JavierOlmedo/ARES` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infosec4tc-hub/cs365-sarab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NAXD-naxd/CyberNetGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RUTHRAN-SEC/SOC-Hands-on-Investigation-and-Challenges` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msdbg/msdbg.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thesocnotebook/soc-notebook-kql` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobdcook/wazuh-ransomware-early-warning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PipinoMat/McDoss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eemhamzaunsal-droid/iec61850-digital-substation-testbed` | GITHUB | Größe: 0 IPs |
| `ethoic-inc/php-vuln-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Solvik/cs-envoy-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrjackyliang/pfsense-actions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FrankG65/wire-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fzyt/ghost-firewall` | GITHUB | IP-Datei 62d alt |
| `miiiladiii244/webproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SparklyBird/AetherEDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nervi0z/splunk-blue-team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sahme24/catphish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neph3w/phish-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pluseight8/keystone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcogiannini/boxsentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marsh-Edge/PortWatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `j-dahl7/llm-prompt-injection-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonhadfield/azwaf` | GITHUB | IP-Datei 1117d alt |
| `Nancyk57/php2shell-ioc` | GITHUB | IP-Datei 52d alt |
| `thakivagyok/blacklister` | GITHUB | Größe: 0 IPs |
| `davimoreira0/KoreSec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjatla/threat-informed-defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emipiar/wazuh-soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Satwik105/cyber-ai-lab` | GITHUB | Größe: 0 IPs |
| `prizma0718/blueteam-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aabel3/IPFire-Virtual-Firewall-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/firec2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nizartuanku/ruleforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cylentd/seat-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `altariann/transpeed-mx10-research` | GITHUB | Größe: 0 IPs |
| `bibichannel/prisma-threat-investigator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hckr-zahid/pseb-deploy-bootcamp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArraisFilho/vigia-DDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctrlaltdean/flintek-sigma-rules` | GITHUB | Größe: 20 IPs |
| `salticidae-io/owl` | GITHUB | Größe: 0 IPs |
| `0xsan-z/greenbone-manual-feed-update` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rschiefer/EspDomo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberagha0/operation-silkloom-threat-hunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ravishkarathnayaka/Automated-Malware-Analysis-Sandbox-with-Memory-Forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kagias/nemesIIS-IOCs` | GITHUB | Größe: 4 IPs |
| `angelospapoutsis/CTI-Casework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Corey-rp/job-feed-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webinstudio-plugins/webin-x402-mcp-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mimor-glitch/waynetech-firewall-simulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SethBodine/REDProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farfarfun/funroute` | GITHUB | Größe: 0 IPs |
| `rxmii6z/SA.Randomizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jianghua-888/timecode-blacklist` | GITHUB | Größe: 0 IPs |
| `BoxingOctopusCreative/SquirrelBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `musa-mureithi/Intel-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabogara/phishing-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrShery/security-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shrulex/chain2wire-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stratosphereips/SCL-Federation-Experiment-Runner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alvarofraguas/waf.ad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neutrinobuilder/neutrino` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NON-OS/lonewolf-wallet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4zhmv6zvj2-afk/essay-writer` | GITHUB | Größe: 0 IPs |
| `Eugene9D/apify-public-api-actors` | GITHUB | Größe: 0 IPs |
| `wanglei-startup/n8n-nodes-clipxml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GuiXavier/ze552kl-edl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HakimDev-tech/cutscript` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyb3rtus/nemesiis-ioc-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valystrum/Valystrum-IIS2Bleed-Hunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tharuka-dilum-tech/SOC-IOC-Threat-Intelligence-Automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mal-theone/Spider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imtiaz2207015/SentinelIQ-Laptop-NIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vishva-ghetia/phishing-email-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayus1n9/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caomengxuan666/IP-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nachi065/Phishing-URL-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hlbkomer/YouTube-Timestamps-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1507134492/ip-purity-crosscheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alessiobravi/rpm_improved` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samanthabrown6769/Umbreon-Bot-Master` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JCVERSA/nebula-p` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielguillaumont/case-zero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nephilus/portstamp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valystrum/Valystrum-CVE-2026-105519-Hunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maile456/pqvet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maile456/mcpseal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `allhusen/glitchshift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caina94/desafio-bruteforce-kali-linux-dio-me` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fsis21/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omarhesham1010/SecureVoice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rlazarus1/ssh-attack-analysis-r` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rlazarus1/log-attack-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leo-Y-Zhang/Splitbrain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bhumi192/Cybersecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deg85/ssh-bruteforce-splunk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michaelrajkumar/wazuh-ssh-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `R4z1xx/log-generator` | GITHUB | Größe: 0 IPs |
| `MicroHealthLLC/threat-signatures` | GITHUB | Größe: 0 IPs |
| `nikbhtt/log-anomaly-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n1nh0zk/dio-medusa-bruteforce-senhas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bushraali12770/ssh-bruteforce-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socanalystnikola/BTLO-DFIR-BTL1-Exam-Preparation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S12413171/BankShield-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pseudosu/nemesiis-iocs` | GITHUB | Größe: 20 IPs |
| `AZERINVEST/linksentry-pi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GitJump/NemesIIS-Triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Broshan1337/agent77-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jenshinaebal-creator/x64sandbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rutup06/AI_Botnet_Prediction_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhistorm/iot-botnet-flow-fingerprint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y5b76/Malware-Hash-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leticia-pontes/gnn-drift-botnet-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yadavrkpacheriya/network-doctor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manganjokean/computer-security-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyz-domo/ssh-guard-cti` | GITHUB | Klon-Verdacht: 100.0% |
| `tyzrex/khata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anakx1/firefox-my-ip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Inception-Engine-Systems/aegis-bot-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaryak0111/ScamShield-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shubhamhude-gif/PhishGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prabhakar0007/phishguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MPT-EaaS/x402-agentic-data-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syemador/lynceus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kashifameen/resell-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Olariu-Al/honeypot-env` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hodlmateo/sovereign-m` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Softpaws-3104/Softpaws-3104` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rvleij/dokimasia` | GITHUB | Größe: 0 IPs |
| `Pawanborkar04/Phishing-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maschellings/mikrotik-suricata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XirGabby/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anujxkumar/azure-firewall-hub-spoke` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EricZaw/azure-hub-spoke-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TitanHold/cloudflare-edge-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jhuntinfosec/thrunterdaily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasan-Adibara/malware-analysis-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zenmesh/zen-meerkat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harctik/PhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agnivesh/ai-hack-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dmitriy-Nalivaiko/Argus-MultiVirusTester` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dotbinKing/vast-ether-extensions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2workly/ioc-reports` | GITHUB | Größe: 2 IPs |
| `jeonghanlee/snmp3` | GITHUB | Größe: 0 IPs |
| `jxroot/BlackWire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasan-Adibara/c2-infrastructure-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noth1ng-real/VanHeckeVision` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badwolf1972/modernbots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheBam1990/modbus-explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dobrishinov/uvk1-kscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xuange-hu/secretsweep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thegridbase-ai/wcag-crawler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `10YAR/brother-portable-scanner-macos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rasanfe/ScannerWia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nowo-tech/BarcodeInputBundle` | GITHUB | IP-Datei 108d alt |
| `ManoelVictorD/mcp-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thingzio/devradar` | GITHUB | IP-Datei 161d alt |
| `ethoic-inc/pqscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neph3w/wazuh-active-response-ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thewzrdz/fortifisecure-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheFortuneGroup/soc-ip-reputation-orchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tousepremium3-ops/Apex-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dcaste/wp-buyer-blacklist` | GITHUB | IP-Datei 95d alt |
| `DatJavaClass/VictoryReputations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/stackexchange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `commandku/agent-trust-passport-genlayer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeltraxGT/diplomacy-protocol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vibhornaryani/local-review-requests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bellannieth/agentworks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabrielmahia/sifa-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shaun-wei-ly/documentary-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proshiv85-byte/edl-autoboot-ze520kl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asterix4848/nubia-z60-ultra-arch-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vkarach/beatpin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HammadY2346/ZeroARB-Toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glassman2u/PA-Release` | GITHUB | IP-Datei 430d alt |
| `Fox-Anywhere/netsan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/rustfortimcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoaoVictorKarline/fortiaudit-showcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jclee941/splunk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nizartuanku/rulehawk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marklinn423/network-design` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anujxkumar/fortigate-aruba-temp-vlan-case-study` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anujxkumar/branch-firewall-remote-prestaging` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anujxkumar/azure-fortigate-nva-ha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LazyAutomatar/Firewall-Rule-Review` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LazyAutomatar/Firewall-Configuration-Tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yonguncho/apo-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheSyndicateVC/computer-hack-and-protection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hegzabyte/ransomware-jpeg-recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nabla-build/malware-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kenzorix/AI-Assisted-Email-Phishing-Analysis-Investigation-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ManoelVictorD/entrega-verificada` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netstar-labs/normie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinayak-30-debug/Phishing-Email-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sysadmin-labs/mailyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `instax-dutta/PhishTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lechnio/dezipper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JonathanSalwan/ROPgadget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fashionproof/UglyEXe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eversinc33/Banshee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IppSec/Kali-Customizations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xRadi/OWASP-Web-Checklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `36hours/idaemu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/commando-vm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fare9/PBA_Analysis_Tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threathunters-io/laurel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mattiasgeniar/php-exploit-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geohot/qira` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s3rvac/vim-syntax-yara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hashicorp/vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FiloSottile/mkcert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S1ckB0y1337/PatternAnalyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gaasedelen/lighthouse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/SA-ctf_scoreboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r3vn/badKarma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lc/gau` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m1nl/pompa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ticarpi/jwt_tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nettitude/ShellcodeMutator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:und3r_b1t/Projeto_VNC` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:esevellec/xivo-frontend` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:brlin/h4-openwrt-ai-assisted-optimization-investigation` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacksonfdam/atalaia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kandotrun/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YasuoBey32/AlperSec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kurumitokisaki12666/AvenRoute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kartikgajjar/pfARM` | GITHUB | Größe: 0 IPs |
| `MikeTag/wazuh-ad-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErkinTunc/TCP-Reset-Injection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YousefMO17/5G-Honeypot-Tarpit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seeburginrun/markLaniscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hiarni/Gimbo-Wall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/rustopnsmcp` | GITHUB | IP-Datei 22d alt |
| `cybagard/cyba-phantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jburnleycyber/Operation-Shadow-Identity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erentopuoglu/home-network-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PeltSortHearth/Amnesia-Rebirth-Cheats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mr-Aurevo-X/Hub-Dev-Linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Im044/sentinel-ledger` | GITHUB | Größe: 0 IPs |
| `Baker/open-deliverability` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `candradea0310/honeywatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RachdiMedAmine/mcp-moat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arslanahmedbhutto/ransomware-intrusion-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umair-sec/cybersecurity-journey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WebDecoy/botrange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LukeEvansTech/external-dns-opnsense-webhook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `didilor/zero-trust-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `didilor/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenXiRang/tinyqv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenXiRang/croc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `polarvapourer/Grid-Switcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhdfauzanmus99/netcalc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdulbaset-ks/depdelta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tharikaleet06/NetworkIntrusionDetectionSystem_EDA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emkay-voice/ovos-PHAL-plugin-netpolicy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaemoxCP/DaemoxCP-mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piranhap/linuxir-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paidtrickbyrizwan-sudo/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adriangc0/logsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakseungchoe/roa-rose-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kkk73/DiICT2026-Phytium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dankezo/zeront` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smanedn/AegisInfra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidginer6g/linux-server-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alistair-lamb/flowloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhmtkcn/kalkan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kpoon1234/Homelab_CyberSecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `talhamohammeddoffice/SOC-Incident-Response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `logtriage-cyber/security-log-samples` | GITHUB | IP-Datei 33d alt |
| `AvrahamAdvisory/safetocall-demo-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-retlaw/ssdp-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `01rabbit/Azazel-Knowledge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doppelops/aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PeltSortHearth/MassEffect-Cheats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mandal-suman/blue-team-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarabelinformatika/sarabelinformatika` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swirlgate/swirlgate` | GITHUB | Größe: 0 IPs |
| `ademmrewind/honeylog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gamma9899/jitongsil-ai-plague-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rofaiq/Ros2_Intrusion_Detection` | GITHUB | Größe: 0 IPs |
| `api-evangelist/trellix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karim-bourchkak/Linux-Server-Hardening-and-Security` | GITHUB | Größe: 0 IPs |
| `themalikfahid/leakage-aware-attack-classification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/shodan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TefaMSL/blue-team-security-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anemon-ai/ghostwire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iam1980/agent-trap` | GITHUB | Größe: 0 IPs |
| `eleven-it-lab/isp-client-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ifekri/fwGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seraphimhub/shellsweep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JA77TT/SOC-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cassem96-arch/Microsoft-Sentinel-KQL-Threat-Hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhhdev/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zayron-x/mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelrahman147/saturation-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `project-mud-kr/project-mud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EashweaverGames/VotePass-QQNotify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `btwnglxs/pwds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krabisko/homelab-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ojo51/pscan-bounded` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niezhicheng/suricata-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shubhangi-abeynayaka/hybrid-wazuh-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AboeJunayd/proxmox-homelab-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cinnamoonster/filmdesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kalyan870/spamshield-email-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amirgz-83/windows-endpoint-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noahv10fox-byte/attack-path-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulbscys015/ai-ids-cyber-law-mapping` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Camilo-Alvarez1/dpe-ad-network-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohithbaggu56-dot/rohithbaggu56-dot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredchilada/cyfar-detections` | GITHUB | Größe: 0 IPs |
| `rohithbaggu56-dot/Windows-Linux-Security-Controls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lugosidomotor/cloudflare-honeypot-wordpress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `libre-devops/terraform-msgraph-xdr-hunting-functions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dr20Ervin/205hlab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7queue/opnsense-disasterrecovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `calmwall-org/calmwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcortez056-spec/email-threat-detection-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garypleasantjr-projects/Active-Directory-Kerberos-SIEM-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mubsir-Team/Mubsir-Showcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `musalem/easyvouch-mini` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tecno-consultores/mtk-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sinfallas/mikrotik_tor_container` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elenwo-Excellence-E/email-phishing-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dirmedmr-alt/wazuh-k8s-security-pack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SalmanAhmed148/portdrift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MohamedYassineAbid/twinsite-ha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahdiAsadolahzade/agent-net` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vespxr/on-premises-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernando-jimenezh/Cybersecurity-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Root0ne/aoqin-ransomware-data-recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ptkthg/perito` | GITHUB | Größe: 0 IPs |
| `PortafolioSor0/pfsense-wazuh-segmentation-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LucasPaton/telemetria-mikrotik-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Caddinsk/NetPulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tlmtiger117/Vulnerability-Management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sriramdhanwada/Network-Threat-Detection-IDS-MITRE-ATTACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saidhamidovic/network-watchdog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RemigiuszKrzys/Cybersecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sajidhussainraza/multi-agent-ransomware-propagation-tracer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgbarreiros/Port-Scan-Multithread` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lilspvce/Riposte-Frontline-Source` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nellwar/ids-siem-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Matthew-Garay/WeftScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grymm-sys/vps-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gbot9/SocketDock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcospaulotheodoro/soc-lab-wazuh-ssh-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ainventor-dev/kql-range` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirmueezakhtar/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swater2k/ha-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HashamMobeen/ai-edr-triage-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ModoCMS-Plugins/plugin-modo-comments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliottkennedy52-ux/linux-edr-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JamithNimantha/wordpress-automaton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quantumcluse/mirage-adaptive-deception-honeypot` | GITHUB | Größe: 0 IPs |
| `Max1232/ssh-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rachida-saroui/cti2technique` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmaLau/truenas-homelab-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `targaxyz/targa-testdata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sajidhussainraza/ransomware-early-warning-signal-scorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcsventures/magento2-cms-script-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `targaxyz/targa-wording-js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `targaxyz/targa-wording-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `targaxyz/targa-wording-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sentakuc7/mamorai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `targaxyz/targa-finding-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `targaxyz/targa-finding-js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `figueiroaiago-dev-cs/attack-threat-informed-grc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wpformation/login-armor-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shipnines/reachable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YoussefBerrissoul1/M352-G1-Isolation-Durcissement-multiVM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `web3-ai-game/oece-x-blue-sh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ryannodine/Lazarus_Group_CTI_Report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fsantos094tmc/posgrabber-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cirsec/spec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dphipps4/aegisforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rayhanhanaputra/hacktor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asocialpsihopat/ru-split-tunnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OdilonLuccas/projeto-bruteforce-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/greynoise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proars/mikrotik-firewall-basic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/cyberthreatexchange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kelm-noplayergame/advanced-sage-password-recovery-windows-utility` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JEESAN2225/login-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NIGHTCREW-CL/CTI` | GITHUB | Größe: 0 IPs |
| `tharun-infosec/wazuh-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mosi1910/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NandSkie/WIFI-JAMMER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vernizus/threatfeed` | GITHUB | Größe: 0 IPs |
| `BanroxArt/machine-pace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gible02/hardened-dmz-game-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3447nazmul/skill-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FrancescoStabile/numasec` | GITHUB | Zu alt: 219d |
| `TransparencyToolkit/dataspec-sii` | GITHUB | Zu alt: 3630d |
| `CoreStory-Frontier/corpus-pli-zowe-samples` | GITHUB | Zu alt: 142d |
| `SYNgularity1/HTTP-STATUS-CODE-INJECTION-CW` | GITHUB | Zu alt: 1215d |
| `osintph/darkweb-observatory` | GITHUB | Zu alt: 272d |
| `NullException0/Basic-Penetration-Testing` | GITHUB | Zu alt: 2266d |
| `networkupstools/nut-archive` | GITHUB | Zu alt: 5054d |
| `tom1422/nut-local` | GITHUB | Zu alt: 239d |
| `kosta-hiveradar/HR-IoT-UPS_NUT` | GITHUB | Zu alt: 389d |
| `hhool/zspace_ups` | GITHUB | Zu alt: 1148d |
| `hhool/nut` | GITHUB | Zu alt: 1124d |
| `Electronlibre2012/NUT-Esp32-S3` | GITHUB | Zu alt: 177d |
| `dgok50/nut` | GITHUB | Zu alt: 291d |
| `k-kaki/cybersecurity` | GITHUB | Zu alt: 654d |
| `yao8839836/WE-LDA` | GITHUB | Zu alt: 3416d |
| `SourceCodeBackup/exploits-backup` | GITHUB | Zu alt: 2146d |
| `fleamyth/ML_PostProcess` | GITHUB | Zu alt: 40d |
| `Starvinci/BadUsb-Library` | GITHUB | Zu alt: 457d |
| `handlersyss/Mikrotik-Scripts` | GITHUB | Zu alt: 419d |
| `shankarsharma507/Cybersecurity-Projects` | GITHUB | Zu alt: 830d |
| `omarijalagania/uber-react-native` | GITHUB | Zu alt: 1763d |
| `ArunKBhaskar/PineScript` | GITHUB | Zu alt: 623d |
| `Vexvain/Bashlite-ELF` | GITHUB | Zu alt: 2216d |
| `Jackysi/advancedtomato` | GITHUB | Zu alt: 1447d |
| `Mezantrop74/MAILTRAIL` | GITHUB | Zu alt: 1925d |
| `rkks/notes` | GITHUB | Zu alt: 2133d |
| `Pythunder/maltrail` | GITHUB | Zu alt: 2238d |
| `yao8839836/ProbaseLDA` | GITHUB | Zu alt: 3030d |
| `catalinpop92/Portfolio` | GITHUB | Zu alt: 39d |
| `Vexvain/Tartarus` | GITHUB | Zu alt: 2228d |
| `indoushka/vulnerabilities` | GITHUB | Zu alt: 296d |
| `sharathc213/HoneyDs` | GITHUB | Zu alt: 1843d |
| `arjunkishannohal/Mylab` | GITHUB | Zu alt: 332d |
| `DeMoorJasper/Maltrail` | GITHUB | Zu alt: 2929d |
| `bdunlap9/Arceus` | GITHUB | Zu alt: 2608d |
| `tomatofirmware/tomato` | GITHUB | Zu alt: 3328d |
| `semicontinuity/embedded` | GITHUB | Zu alt: 96d |
| `AlexandrGanitev/MIFIIB` | GITHUB | Zu alt: 830d |
| `nomanamir20/plant-disease-devops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prajwalgurnule/IT-Infrastructure-Systems-Security-Repository` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `altepop/keso-gamble` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KeNNy09527/Socks5_list` | GITHUB | Größe: 0 IPs |
| `cloud-cve/cloud-cve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kolezka/tg-viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `safak-tamses/qualityagent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TimothyAnirwoth/relaydesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Vibe-Company/Super-Orto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dkkang94/home-lab-status` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaksimShakavin/flux-homelab` | GITHUB | IP-Datei 88d alt |
| `RapidFuge/onzoku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Onlineraider/Captivehotspot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VarunKesarwani/EnterpriseSecurityGuardrailAuditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yakushevhk/Cut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CoinCeylon/zsh-uni-hack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InfinitumCorp/flower-pollen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Timbukto/TeSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hinky-dev/lignite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nocturneONS/referral-exchange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebauer/nfsse-reloaded` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xyu3032-commits/roblox-ai-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rashmih35/Deep-Learning-NLP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robang74/busybox-zig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reporium/reporium.github.io` | GITHUB | Größe: 0 IPs |
| `Dicklesworthstone/franken_engine` | GITHUB | Größe: 0 IPs |
| `ben0kay/Nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UnicornsMap-com/UM-Radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wewinjps/nighthawk-command` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skausky/cybersecurity-portfolio` | GITHUB | IP-Datei 195d alt |
| `darren-lin-eng/tendies-alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shivarai28/youtube-connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TMHSDigital/Spackle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amiriteorg/alchemi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AragornTseng/basalt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DarkSailas/luci-app-podkop-autoadd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RobertGonzales1/Arr_Auto_Search_and_Sync_AIVibeCoded` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kAbdleghafar/cg-hea-tpms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DarkSailas/luci-app-dns-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Santosh-Redemption/aparajeyo-bangla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d-oit/do-context-shield` | GITHUB | Größe: 0 IPs |
| `hgn/leitwerk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trenth0/blank-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dighitay/SentinelIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prabhatg/no-time-physics` | GITHUB | Größe: 0 IPs |
| `vanzaragaurav8/edge-gids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juaandominguez/receipt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nightloom-dev/scry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kamegrazi56/BoLeryos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dnncha/papercve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uniqu3-us3r/Detections` | GITHUB | Größe: 0 IPs |
| `iseg-pg-ai/AAI-6ed-group-4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oichkatzelesfrettschen/gororoba-math` | GITHUB | IP-Datei 26d alt |
| `stephenkregg/onsloai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `irislogic0/cyclone-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sanzhar196/css-3008` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReyesKevinJ/JesusEsRey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanchezmartin093-code/ara-meteo-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahora8019/Sakura-Ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GuinnesCoder/sec_s` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rexsystems/rexmail` | GITHUB | Größe: 0 IPs |
| `710Wizard/techquest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theGOODguy-debug/purple-team-lab` | GITHUB | Größe: 0 IPs |
| `aadrianvv/kiwi-math-slopdrop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lilothestitch16/Pokemon-FSYS-Viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a-h-i/autark8s` | GITHUB | Größe: 0 IPs |
| `oopisani/ceu-tropical` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RobertGonzales1/Homelab_Public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josehelioaraujo/rosetta-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgw0915/AFS-RGMNB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SagarKarmoker/stablerent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `koiralagopalpd/Gshoping` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kitukuside48-sys/solana-liquidity-half-life` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daddyg88/Starling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ifenuel/cardwatch-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zargarfaizan/jarvis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asaaaanmyrza/AppSec-Final-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `forgewright-ai/spark-shell` | GITHUB | Größe: 0 IPs |
| `ewanc26/atmospheric-pumpkin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ta-vroom/rooster` | GITHUB | Größe: 0 IPs |
| `vendurepos/app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jerom80/arc-h` | GITHUB | Größe: 0 IPs |
| `Soumyadeep143/agentguard-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devantler-tech/ksail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MPBarreto/role-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phxrus/subshim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ava-works/poolscout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesccupps/IDS-Pi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wking53214/SIGNET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitty93-lang/NULLIFY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asimov-agent/llgenie` | GITHUB | IP-Datei 31d alt |
| `leonardwzhu/f1-street-circuit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BierDav/prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MohamadHasanin/pitchline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Unfooly/CyberSecElearnig` | GITHUB | Größe: 0 IPs |
| `NihalMishra3009/PRAVAHA-Platform-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piyushkumarjiit/arch-indexer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dillanshez/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgbec/AgentCore-Testing-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maximedeprince/variance` | GITHUB | Größe: 0 IPs |
| `Suricate-fr14/model_annuaire_Free` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andie33/hunter-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EverestLabsLLC/Arbor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KanjutBadag69/NeneBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Manojislearning/law-learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bobbyjohn95/Airscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARYEZ/Paragon-PR7-VE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spike787/xdp-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-oidc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n0hupsec/egress` | GITHUB | Größe: 0 IPs |
| `XiaoHuaV587/dsh-purge-ultra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aptly-dev/aptly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maiaantelo/phi-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InfinitumCorp/eidetic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sroberts/outpost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stoatworks-labs/wyvern` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Willzman/Farsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darek23u/pondview-pickleballl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glassboxlab/cloud-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `georgegiam/Calx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yangw9182-del/relay-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `extraneus9/superpack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krak86/carplates-v2` | GITHUB | Größe: 0 IPs |
| `MakersMCP/easybrandkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fractaal/councilcraft-s3` | GITHUB | IP-Datei 32d alt |
| `Phydran6/RIMPERIO-App` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafamonster777-sketch/carteira-digital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D18hr-uv/Demo-provider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ApoorvRusia/pocket-retro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChromeSwimmerTally/TheTalosCheats-Companion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedqassimtv-commits/qassimz-draft-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sourav-dhar/gemma-4-local-m6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-outbound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MenachemErps/CamDeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oumarsow7779-png/ethical-hacking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bedasprenger/Akkorderkennung` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zapplyjobs/Spain-Jobs-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AytekAy/developer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jcpalma29/aysha-personal-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kikonen/harness_test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GOJOTN85/deflect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kvzsolt/cipher-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mweinbach/apple-silicon-port-factory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strmt7/VulnerabilityScreener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DiprajMitra/TV.pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qwertyuiop8899/prisynx_cs3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justindd2017/iSCSI-Bridge-Win` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ljalbinson/orphera-pkg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErasmusAndre/erasmus.works` | GITHUB | IP-Datei 274d alt |
| `kozimovo170-lang/Uzkino.net` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwisenezanadjim0-create/aslan-supermarket-pos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rs6739171-hash/E-Commerce_Microservices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Donnie2444/kebena-roasters` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matijazezelj/quill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhagu99/BSPlayer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bekzat05/DS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RealSarveshh/GhostChat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kelvien/kopi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Breakwell92/GitSwabbed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shelinwalace/strawhats-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebastian-hanisch/order-batch-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aventiq2026/eduvault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msoehl/vereinskantine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Midnight-Abyss/9R0JE6T-R10T` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daveseltz-collab/rticonnextdds-gateway-lattice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AZhanQu/tetcn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Excoriate/lockjaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webocu/webocu-shades` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `changs0899-stack/beymo-creator-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cvaldess/kicad-placement-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `irfan420x/orion-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CloudLLM-ai/mentischat` | GITHUB | Größe: 0 IPs |
| `SATVIKsynopsis/satvik-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nabour-labs/specjutsu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `georgewitchley-dot/buzzhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitsparklabs/bitsparklabs.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `201dev/curvis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/bromium-com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `martinambrus/clipmonger` | GITHUB | IP-Datei 36d alt |
| `RamyRedaM/ORAN-ISAC-Sensing-Via-NVIDIA-GPU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arslankhan9000/ShipCraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adegacitta-ux/rh-citta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nsarosh/gaspass` | GITHUB | Größe: 0 IPs |
| `LU9DI/zion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erwinkn/bb-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gitmealez/sky-dome` | GITHUB | Größe: 0 IPs |
| `qiick-io/laravel-access` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hardy649/Best_Login_Complete` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Julminus/llm-evalkit` | GITHUB | Größe: 0 IPs |
| `mustmm/cxrush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dancinglumberjack/pcmc` | GITHUB | Größe: 0 IPs |
| `CipherxHub/CaptchX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohammad-Mirasadollahi/auditd_modular` | GITHUB | Größe: 0 IPs |
| `triet4p/ai-incident-commander-databricks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thibmonier/sylius-platform-health-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oumayma-allani/docker-security-hardening-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RaphaelC4/pesaroute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uivicky/it-support` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aarmenia10/AgentLemon` | GITHUB | Größe: 0 IPs |
| `derblub/dictate` | GITHUB | Größe: 0 IPs |
| `Supertee003/NIDs_Windows` | GITHUB | Größe: 0 IPs |
| `Brandon3334/tienda-juegos-mesa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricey-uk/sc-RiceyHUB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `georgepauna/Flexoid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zoetgebaar/website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaisor/SNAP_Power_Controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThinkHao/dns-alternative-prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ejazzegham/sultanbahutrust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tirumaleshn2458/rivalarc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitty93-lang/TryHardToxin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `etonedemid/pa2q-pmos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apskis/detection-remediation-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ifreqs/realticker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kunfahrizalmuha/mintseer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adityaakr/accord` | GITHUB | Größe: 0 IPs |
| `abin-actionfi/Laptop-Security-Audit-Monitoring-Tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stym0111/Focus-Guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UIT-student-ThuanTrung/bf-backend-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pankaj837/multimodal-integrity-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,828 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 2,589 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 2,746 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 868 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,589 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 219,042 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,352 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,674 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,839 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,795 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,158 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 304 | 12.8% | 109 | 2026-11-29 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | GITHUB | 18,600 | 0.4% | 133 | 2026-12-08 |
| `telekom_security_listbot` | GITHUB | 551 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,145 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 116,601 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 115,302 | 0.2% | 36 | 2026-07-05 |
| `proofsoc_iocs` | GITHUB | 2,465 | 55.5% | 8 | 2026-12-08 |
| `cbuijs_accomplist` | GITHUB | 110,744 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 9,070 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 496,065 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 171,518 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 76,099 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 342,444 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 253,036 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 278,017 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 32,521 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 18,128 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 16,426 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 35,724 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,030 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 168,595 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | GITHUB | 15,647 | 0.4% | 10 | 2026-12-08 |
| `pourih_pfs_servers_list` | GITHUB | 2,994 | 4.9% | 10 | 2026-12-06 |
| `lycosa9527_mindgraph` | GITHUB | 8,985 | 30.9% | 4 | 2026-12-08 |
| `ian_lusule_proxies` | GITHUB | 2,977 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 401,094 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 235,236 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 317,642 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 774 | 14.1% | 5 | 2026-11-29 |
| `bgrimm_github_cybersec_ioc` | GITHUB | 25,332 | 48.5% | 3 | 2026-12-08 |
| `blu_teams_bloqueos` | GITHUB | 9,236 | 24.9% | 1 | 2026-12-09 |
| `aptwatcher_aptwatch` | GITHUB | 596,846 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,896 | 1.1% | 5 | 2026-11-29 |
| `mehdi_hexing_http_proxy` | GITHUB | 12,988 | 94.6% | 3 | 2026-12-10 |
| `mehdi_hexing_http_proxy_raw_http_tls` | GITHUB | 8,551 | 23.8% | 3 | 2026-12-10 |
| `turntuptechnologies_iocs` | GITHUB | 2 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,464 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 66 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 72 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 41 | 71.2% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `lokadns_tik` | GITHUB | 355,068 | 16.5% | 1 | 2026-12-09 |
| `risaro_checkrkn` | GITHUB | 417,746 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 365,426 | 14.0% | 2 | 2026-12-06 |
| `secopsovl_ioc` | GITHUB | 16,832 | 13.9% | 0 | 2026-12-09 |
| `infosecuniversity_block_list` | GITHUB | 1,462 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 84,745 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 178,456 | 28.5% | 1 | 2026-11-29 |
| `dhrinkino_honeysec` | GITHUB | 59,015 | 31.8% | 1 | 2026-12-08 |
| `teohumble1_teohumble` | GITHUB | 51 | 72.5% | 1 | 2026-12-13 |
| `openprx_prx_sd_signatures` | GITHUB | 154,958 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,166 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,239 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 494 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,333 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,118 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 656 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 543 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 614 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 475 | 13.1% | 0 | 2026-07-04 |
| `cercatrova21_blocklist` | GITHUB | 12,330 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,966 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 35,257 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,257 | 9.3% | 0 | 2026-09-13 |
| `claudiusdecimius_threatfox` | GITHUB | 55,999 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,801 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,818 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 237 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,831 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,085 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 15,069 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 613 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 19,087 | 0.9% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 6,025 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 376 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 47,490 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 54,516 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,167 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,157 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 407,343 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,821 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 12,274 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 429 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,880 | 2.0% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 58 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,076 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 15,033 | 2.4% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 208 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 932 | 55.0% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 4,667 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,774 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,727 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 2,045 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 147 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 8,746 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 42,661 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 396 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 655 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,715 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 50,965 | 39.6% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 831 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 330 | 58.1% | 0 | 2026-12-07 |
| `axians_support_fw_blocklist` | GITHUB | 1,794 | 11.3% | 0 | 2026-12-08 |
| `oneoncologyit_palo_alto___blocklist` | GITHUB | 6,787 | 12.5% | 0 | 2026-12-08 |
| `facialwash_repot` | GITHUB | 722 | 33.7% | 0 | 2026-12-08 |
| `germanyague_blocklist` | GITHUB | 75 | 39.0% | 0 | 2026-12-08 |
| `araskargo_ioas` | GITHUB | 5,462 | 80.6% | 0 | 2026-12-08 |
| `socwexler_iocswexler` | GITHUB | 997,568 | 11.1% | 0 | 2026-12-08 |
| `socwexler_iocswexler_ioc_no_catalogado` | GITHUB | 10,681 | 58.0% | 0 | 2026-12-08 |
| `kpnsec_iplist` | GITHUB | 7,974 | 26.7% | 0 | 2026-12-08 |
| `l4ys0n_my_public_blacklist` | GITHUB | 9,407 | 18.7% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list` | GITHUB | 2,785 | 40.9% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | GITHUB | 2,171 | 48.0% | 0 | 2026-12-08 |
| `redblue232_threat_feed_publisher` | GITHUB | 140 | 83.9% | 0 | 2026-12-08 |
| `malwareontap_malwareontap_iocs` | GITHUB | 3,160 | 63.6% | 0 | 2026-12-08 |
| `lffdll_mikrotik` | GITHUB | 528 | 77.3% | 0 | 2026-12-08 |
| `carebigon_threat_feeds_iocs` | GITHUB | 253 | 74.1% | 0 | 2026-12-08 |
| `goredhell_blacklisted_ips` | GITHUB | 4,323 | 72.5% | 0 | 2026-12-08 |
| `agp_inf_rst_public` | GITHUB | 22,577 | 49.8% | 0 | 2026-12-08 |
| `proshiba_research_bench` | GITHUB | 7,980 | 2.7% | 0 | 2026-12-09 |
| `si_infra_blocklist` | GITHUB | 8,807 | 4.5% | 0 | 2026-12-09 |
| `infra_infinetworks_badip` | GITHUB | 747 | 21.1% | 0 | 2026-12-09 |
| `monitorapp_aicc_feed_attacker_ip` | GITHUB | 200 | 36.0% | 0 | 2026-12-09 |
| `tkolaski_ans_blocked` | GITHUB | 1,355 | 41.7% | 0 | 2026-12-09 |
| `globus_intr_lists` | GITHUB | 4,590 | 5.1% | 0 | 2026-12-10 |
| `ozuedu_blacklist_txt` | GITHUB | 5,875 | 20.8% | 0 | 2026-12-10 |
| `bnlktm_ipblock` | GITHUB | 4,209 | 7.6% | 0 | 2026-12-10 |
| `enapor_fortigate_feeds` | GITHUB | 12,688 | 25.8% | 0 | 2026-12-11 |
| `redinheaven_ssh_tarpit_blocklist` | GITHUB | 11,321 | 49.3% | 0 | 2026-12-13 |
| `chezokid44_ip_block_list` | GITHUB | 62 | 93.5% | 0 | 2026-12-13 |
| `ps1985sw_blocklists` | GITHUB | 211 | 24.2% | 0 | 2026-12-13 |
| `lithographic_communications_pfsense_blocklist` | GITHUB | 5,955 | 24.1% | 0 | 2026-12-13 |
| `itsecops_groms_external_blocklist_feeds` | GITHUB | 5,062 | 4.2% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list` | GITHUB | 46,950 | 64.4% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list_argus_ips_threat` | GITHUB | 43,485 | 54.8% | 0 | 2026-12-13 |
| `kubehive_net_blocklists` | GITHUB | 956 | 85.3% | 0 | 2026-12-13 |
| `felixforsman_honeynet_threat_hunting` | GITHUB | 7,334 | 66.7% | 0 | 2026-12-13 |

---
*Generiert: 2026-12-13 20:29 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| GitHub Discovery | 0.1 min |
| GitHub Fresh Discovery | 2.1 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 5.6 min |
| Code-/Commit-Suche | 0.5 min |
| Code-Treffer | 0.4 min |
| Kandidaten bewerten | 5.4 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,514 |
| 2-Kandidat | 9 |
| 3-Vorfilter | 8,428 |
| 4-Pruefplatz | 2,109 |
| 5-Bewertung | 965 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 338 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 235 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 180 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 108 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 106 |
| 1-Suche | Ausschluss-Stichwort 'country' | 75 |
| 2-Kandidat | - | 9 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,218 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 3,032 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 851 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 465 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 267 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 265 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 2,109 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 710 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 87 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 77 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 47 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 22 |
| 5-Bewertung | ANGENOMMEN | 9 |