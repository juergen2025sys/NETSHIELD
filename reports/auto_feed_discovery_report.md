# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 09:00 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 11 |
| Kandidaten gesamt | **11843** |
| davon GitHub (Topics+Code) | **11665** |
| davon GitLab | **178** |
| davon Awesome-Lists | **2438** |
| Tools/Libraries vor Eval gefiltert | **604** |
| davon Hard-Reject (awesome-Liste etc.) | **168** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6114** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **550** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **546** |
| davon angenommene Repositories | **18** |
| davon abgelehnte Repositories | **528** |
| Neu angenommene Feed-Dateien | **15** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **104** |
| Abgelehnte Repositories (dieser Run) | **528** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **119** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **181897** |
| SQLite-Refresh-Cache-Hits | **41/109** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **210** |
| Repo zu alt (>30d) | **198** |
| IP-Datei veraltet (>21d, Proxy >5d) | **76** |
| Sonstige | **28** |
| Falsche Größe (<30 / >2,000,000 IPs) | **24** |
| Overlap mit HQ-Feeds zu gering (<20%) | **13** |
| Klon-Verdacht (Overlap >95%) | **3** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `reportedip_reportedip_blacklist` | 9,127 | 88 % | 0.0 % | 0 T | 450 | 14/14 | 🏅 **HQ-Kandidat** |
| `arnsec_cti_feed_black_list` | 387,542 | 46 % | 0.0 % | 0 T | 115,759 | – | ❌ Overlap 46 % < 55 % |
| `arnsec_cti_feed_black_list_level1` | 321,967 | 40 % | 0.0 % | 0 T | 115,471 | – | ❌ Overlap 40 % < 55 % |
| `arnsec_cti_feed_black_list_part1` | 130,000 | 42 % | 0.0 % | 0 T | 51,537 | – | ❌ Overlap 42 % < 55 % |
| `arnsec_cti_feed_black_list_part2` | 130,000 | 47 % | 0.0 % | 0 T | 33,343 | – | ❌ Overlap 47 % < 55 % |
| `arnsec_cti_feed` | 127,542 | 50 % | 0.0 % | 0 T | 30,879 | – | ❌ Overlap 50 % < 55 % |
| `mead_informatica_ioc` | 53,809 | 37 % | 0.0 % | 0 T | 21,466 | – | ❌ Overlap 37 % < 55 % |
| `akedasbt_ioc` | 39,258 | 8 % | 0.0 % | 0 T | 7,152 | – | ❌ Overlap 8 % < 55 % |
| `bancodebogotaint_blacklist` | 35,753 | 6 % | 0.0 % | 1 T | 26,007 | – | ❌ Overlap 6 % < 55 % |
| `tuckernet_blocklists_tor_ip` | 11,406 | 10 % | 0.0 % | 1 T | 3,443 | – | ❌ Overlap 10 % < 55 % |
| `zenmorro_scanner_list` | 3,037 | 33 % | 0.0 % | 0 T | 1,168 | – | ❌ Overlap 33 % < 55 % |
| `tastydoorian_amazonbot_edl` | 1,293 | 33 % | 0.0 % | 0 T | 856 | – | ❌ Overlap 33 % < 55 % |
| `assisnet_solucoes_ips_suspeitos_assisnet` | 200 | 72 % | 0.5 % | 2 T | 14 | – | ❌ wirkt wie Kopie (kaum eigene IPs); FP 0.5 %; nur 200 IPs |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | 141 | 35 % | 0.71 % | 1 T | 61 | – | ❌ Overlap 35 % < 55 %; wirkt wie Kopie (kaum eigene IPs); FP 0.71 %; nur 141 IPs |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | 49 | 20 % | 0.0 % | 0 T | 0 | – | ❌ Overlap 20 % < 55 %; wirkt wie Kopie (kaum eigene IPs); nur 49 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `akedasbt_ioc` | [akedasbt/ioc](https://github.com/akedasbt/ioc) | GITHUB | 39,258 | 8.0% | 0.0% | 0 | 🆕 NEU |
| `mead_informatica_ioc` | [Mead-Informatica/IOC](https://github.com/Mead-Informatica/IOC) | GITHUB | 53,809 | 37.4% | 0.0% | 0 | 🆕 NEU |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | [JourneyOver/ip_blacklists](https://github.com/JourneyOver/ip_blacklists) | GITHUB | 49 | 20.4% | 0.0% | 0 | 🆕 NEU |
| `reportedip_reportedip_blacklist` | [reportedip/reportedip-blacklist](https://github.com/reportedip/reportedip-blacklist) | GITHUB | 9,127 | 88.2% | 0.0% | 0 | 🆕 NEU |
| `tastydoorian_amazonbot_edl` | [tastydoorian/amazonbot-edl](https://github.com/tastydoorian/amazonbot-edl) | GITHUB | 1,293 | 33.4% | 0.0% | 0 | 🆕 NEU |
| `zenmorro_scanner_list` | [zenmorro/Scanner-List](https://github.com/zenmorro/Scanner-List) | GITHUB | 3,037 | 33.3% | 0.0% | 0 | 🆕 NEU |
| `arnsec_cti_feed` | [arnsec/cti-feed](https://github.com/arnsec/cti-feed) | GITHUB | 127,542 | 50.4% | 0.0% | 0 | 🆕 NEU |
| `arnsec_cti_feed_black_list_part1` | [arnsec/cti-feed](https://github.com/arnsec/cti-feed) | GITHUB | 130,000 | 41.7% | 0.0% | 0 | 🆕 NEU |
| `arnsec_cti_feed_black_list_level1` | [arnsec/cti-feed](https://github.com/arnsec/cti-feed) | GITHUB | 321,967 | 39.5% | 0.0% | 0 | 🆕 NEU |
| `arnsec_cti_feed_black_list_part2` | [arnsec/cti-feed](https://github.com/arnsec/cti-feed) | GITHUB | 130,000 | 47.4% | 0.0% | 0 | 🆕 NEU |
| `arnsec_cti_feed_black_list` | [arnsec/cti-feed](https://github.com/arnsec/cti-feed) | GITHUB | 387,542 | 46.5% | 0.0% | 0 | 🆕 NEU |
| `bancodebogotaint_blacklist` | [bancodebogotaint/blacklist](https://github.com/bancodebogotaint/blacklist) | GITHUB | 35,753 | 6.5% | 0.0% | 0 | 🆕 NEU |
| `tuckernet_blocklists_tor_ip` | [TuckerNET/BLOCKLISTS](https://github.com/TuckerNET/BLOCKLISTS) | GITHUB | 11,406 | 9.8% | 0.0% | 0 | 🆕 NEU |
| `assisnet_solucoes_ips_suspeitos_assisnet` | [Assisnet-Solucoes/ips-suspeitos-assisnet](https://github.com/Assisnet-Solucoes/ips-suspeitos-assisnet) | GITHUB | 200 | 72.5% | 0.5% | 0 | 🆕 NEU |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | [Assisnet-Solucoes/ips-suspeitos-assisnet](https://github.com/Assisnet-Solucoes/ips-suspeitos-assisnet) | GITHUB | 141 | 34.8% | 0.71% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clanto/DNS` | GITHUB | IP-Datei 54d alt |
| `helio4k/Bad-IP` | GITHUB | Bekannter Mirror-/Klon-Feed |
| `hoardcti/c2-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spac3gh0st00/Cybersecurity-Threat-Intelligence-Dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mayur710/nids-app` | GITHUB | IP-Datei 190d alt |
| `yogsec/Hacking-Tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Managed-Solution-LLC/IP-Security` | GITHUB | IP-Datei 318d alt |
| `SHAdd0WTAka/Zen-Ai-Pentest` | GITHUB | IP-Datei 274d alt |
| `Defensive-Networks/ARTEX_IOC_FEED` | GITHUB | Overlap zu gering: 0.6% |
| `arcjet/arcjet-js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybershujin/Threat-Actors-use-of-Artifical-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UmarFarooqueJi/SafeSignal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NethServer/nethsecurity` | GITHUB | Größe: 0 IPs |
| `amayer1983/docksentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlmasters02/AEGIS-threat-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AffPapa/neantik` | GITHUB | IP-Datei 36d alt |
| `profullstack/threatcrush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samugit83/redamon` | GITHUB | Größe: 0 IPs |
| `Dev-Lahrani/Thor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khanh0209q/NextDNS-Config-Set-And-Forget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-netreport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fr9rx/PackGuard` | GITHUB | IP-Datei 41d alt |
| `Saurav-Kumar-Tripathi01/KittyGuard` | GITHUB | Größe: 0 IPs |
| `0xelikhan/threat-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReuxM13/prefixopt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TRXAlpha/ghost-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersheepdog/Adversary-Hunter` | GITHUB | Overlap zu gering: 0.8% |
| `rigspark/rigspark` | GITHUB | IP-Datei 68d alt |
| `cloudfieldcz/shieldoo-gate` | GITHUB | IP-Datei 247d alt |
| `A3sal0n/FalconGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdulrahim-ramadan/oranovix-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rookiestar28/ComfyUI-OpenClaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mthamil107/prompt-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SAdvaita/Darkweb_Watchdog_Threat_Intel_Platform` | GITHUB | IP-Datei 27d alt |
| `mthcht/ThreatHunting-Keywords` | GITHUB | IP-Datei 591d alt |
| `utkarshsingh23-byte/iot-anomaly-detection-rag` | GITHUB | IP-Datei 14d alt |
| `Entware/entware-packages` | GITHUB | IP-Datei 879d alt |
| `pswalia2u/Pentest_Commands` | GITHUB | IP-Datei 1167d alt |
| `thenudasahas2008/sentinel-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HuffmanMainNode/OIF-Cyber-Intelligence` | GITHUB | Größe: 0 IPs |
| `ssl/SecCollection` | GITHUB | IP-Datei 19d alt |
| `resistezauxhackeurs/cyberlab-setup` | GITHUB | IP-Datei 22d alt |
| `LoesssLR/Botnet_Cibersecurity` | GITHUB | IP-Datei 51d alt |
| `HimaruMuthuhansa-Dora/privacy-soc-pipeline` | GITHUB | IP-Datei 24d alt |
| `archit7-beep/URBANTIS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadhumithraaTS/adaptive-zero-day-honeypot` | GITHUB | IP-Datei 24d alt |
| `helixmap/sigwood` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SwagataGhosh7/TrustGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbrahy/nexguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackorbird/APT_REPORT` | GITHUB | IP-Datei 1807d alt |
| `telsy-cyberops/research` | GITHUB | Zu alt: 2182d |
| `CyDefOps/project-killchain` | GITHUB | Zu alt: 841d |
| `BRANDEFENSE/IoC` | GITHUB | Zu alt: 44d |
| `likekabin/CyberMonitor-APT_CyberCriminal_Campagin_Collections` | GITHUB | Zu alt: 3030d |
| `ThreatMon/ThreatMon-Reports-IOC` | GITHUB | Zu alt: 474d |
| `whichbuffer/Conti-Ransomware-IOC` | GITHUB | Zu alt: 1732d |
| `intell917/indicators_of_compromise` | GITHUB | Zu alt: 275d |
| `pakaplace/ICO-whitepaper-analysis` | GITHUB | Zu alt: 3226d |
| `Tobapuww/Flash-Script-Audit` | GITHUB | Größe: 4 IPs |
| `ar005/mal-rev` | GITHUB | Zu alt: 83d |
| `Los-merengue/CloudSec_Scripts` | GITHUB | Zu alt: 751d |
| `Oyupa/Evidencias-TFG` | GITHUB | Zu alt: 163d |
| `Jaysenso/CZ3004-MDP` | GITHUB | Zu alt: 981d |
| `duke421/trickbot-pcap-threat-investigation` | GITHUB | Zu alt: 267d |
| `ALLAKORI/Linux-Server-Compromise-Forensic-Investigation-Lab` | GITHUB | Zu alt: 238d |
| `SyedHanzilaHatim/PhishEmail_analysis` | GITHUB | Größe: 1 IPs |
| `RsaLMBR/upload_ioc_lmbr` | GITHUB | Größe: 0 IPs |
| `ibrahim-mukhtar-saidu/cybernova-malware-analysis-sandbox` | GITHUB | Zu alt: 87d |
| `plume-design/security-labs` | GITHUB | Größe: 1 IPs |
| `JohnAtheism/yara` | GITHUB | Größe: 0 IPs |
| `cyber-evangelists/threat-mon-rag` | GITHUB | Zu alt: 298d |
| `KaiLiu-Leo/TTPDrill-0.5` | GITHUB | Zu alt: 2382d |
| `JPCERTCC/Contagious-Interview-IoCs` | GITHUB | Overlap zu gering: 0.0% |
| `Falsimane/collecting-cti-sources` | GITHUB | Zu alt: 33d |
| `netwrkspider/malwareSample` | GITHUB | Zu alt: 285d |
| `WiredPulse/BlueSpectrum` | GITHUB | Zu alt: 3624d |
| `mtnmunuklu/alterix` | GITHUB | Zu alt: 679d |
| `mchyasn/Cybersecurity-Home-Lab` | GITHUB | Zu alt: 512d |
| `Qc-TX/node_detection` | GITHUB | Zu alt: 1109d |
| `raffaeledf9/ReHY320` | GITHUB | IP-Datei 35d alt |
| `DFAewala/Ip-indicadores` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `RIX-IT/fg_internal_blocklist` | GITHUB | IP-Datei 333d alt |
| `NethServer/toulouse-bl-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imatixofficel/Scanner-matix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jifengwind/HHP-cf-ips` | GITHUB | Overlap zu gering: 0.0% |
| `dewdmadbro/ip-blocklist-dewd` | GITHUB | Größe: 2073645 IPs |
| `tntclouds/mikrotik-blocklist` | GITHUB | Größe: 1 IPs |
| `h1de0x/transmission-blocklist` | GITHUB | Klon-Verdacht: 99.1% |
| `ondrej-cloud/azure-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucacanonica/unifi-blocklist-mirror` | GITHUB | Klon-Verdacht: 95.7% |
| `t11z/pan-edl` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `NavonLi/EDL` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `habitant5830/Thal-DeSlop-Blocklist` | GITHUB | Größe: 0 IPs |
| `hzzmonetvn/blacklist` | GITHUB | Overlap zu gering: 0.0% |
| `B1l0/Threat-Sec` | GITHUB | IP-Datei 281d alt |
| `lu-lingyun/CloudflareST` | GITHUB | Overlap zu gering: 0.0% |
| `zachlagden/Pi-hole-Optimized-Blocklists` | GITHUB | Größe: 0 IPs |
| `jinwangong/cf-ip` | GITHUB | Overlap zu gering: 0.0% |
| `alpha9295/ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `obarve-rr37/malicious-ip-blocklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `JourneyOver/ip_blacklists` | GITHUB | Sammel-Kopie: nur 0.1% eigene IPs (min. 2%) |
| `JourneyOver/ip_blacklists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `JourneyOver/ip_blacklists` | GITHUB | Sammel-Kopie: nur 0.9% eigene IPs (min. 2%) |
| `JourneyOver/ip_blacklists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `mehdichitsaz/blockguard-lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skyshield-Corp/intelligence-feeds` | GITHUB | Feed-Datei zu gross |
| `snove999/emby-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csdznwrk/profiling-blocklist` | GITHUB | IP-Datei 161d alt |
| `ExtazY75R/instagram-ip-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DDViDI/invizible-youtube-blocklist` | GITHUB | Größe: 0 IPs |
| `csdznwrk/telemetry-blocklist-plus` | GITHUB | IP-Datei 156d alt |
| `reportedip/reportedip-blacklist` | GITHUB | Identischer Inhalt wie reportedip_reportedip_blacklist |
| `reportedip/reportedip-blacklist` | GITHUB | Identischer Inhalt wie reportedip_reportedip_blacklist |
| `reportedip/reportedip-blacklist` | GITHUB | Identischer Inhalt wie reportedip_reportedip_blacklist |
| `oldavery/iplist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zengge99/iplist` | GITHUB | Overlap zu gering: 0.0% |
| `scsds-red/blacklist_sources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DXC-0/github-ip-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmussini/IOC_test_SOC` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `PistachioTaro/hagezi-blocklists-yaml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oldfartguy/Blocklist_minimal_1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Taylored-ITMail/Blacklists` | GITHUB | Bekannter Mirror-/Klon-Feed |
| `bibicadotnet/blocklist_minimal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kgoode517/abuseipdb-blacklist` | GITHUB | Klon-Verdacht: 99.9% |
| `iberi22/github-sentinel-radar` | GITHUB | Größe: 0 IPs |
| `tinect/general-ip-blocklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `tinect/general-ip-blocklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `tinect/general-ip-blocklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `tonyliving/ip-blacklist` | GITHUB | Sammel-Kopie: nur 0.2% eigene IPs (min. 2%) |
| `csdznwrk/ai-blocklist` | GITHUB | IP-Datei 128d alt |
| `maxim-yource/AzureConnectors.IpRange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SeanChengN/ip-blacklist` | GITHUB | IP-Datei 601d alt |
| `Kotleta3000/kzapret` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exp4sky/routeros-cnip-cidr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rphaley/palo-edl-feeds` | GITHUB | IP-Datei 39d alt |
| `nilabsent/ipset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veilleio/ip-reputation-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kawintan/panos-edl-stevenblack` | GITHUB | Größe: 0 IPs |
| `Daniel3752/shmiras-blocklists` | GITHUB | IP-Datei 150d alt |
| `supreme-selva/Elide-threat-intelligence` | GITHUB | Größe: 0 IPs |
| `TuckerNET/BLOCKLISTS` | GITHUB | Sammel-Kopie: nur 1.5% eigene IPs (min. 2%) |
| `TuckerNET/BLOCKLISTS` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `TuckerNET/BLOCKLISTS` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `for1lord/zapret-lan-bridge` | GITHUB | Overlap zu gering: 0.0% |
| `acquiredsecurity/shodan-c2intel-feed` | GITHUB | Overlap zu gering: 0.3% |
| `Cyzah/DongDa-ipset-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chvp-miac/blacklists` | GITHUB | Overlap zu gering: 2.7% |
| `cameronm77/mikrotik` | GITHUB | IP-Datei 863d alt |
| `sudofox/mojang-blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitchellkrogza/apache-ultimate-bad-bot-blocker` | GITHUB | Overlap zu gering: 0.4% |
| `xPloits3c/vortex` | GITHUB | IP-Datei 6d alt |
| `mir-ashiq/canvix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `testcompupa-sketch/avast-premium-security-fadalan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `8damon/Blackbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenFilters/internet-scanners` | GITHUB | IP-Datei 177d alt |
| `qcod/laravel-gamify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashif4354/StreamStorm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v2macapp/v2mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tokyoxpa3/5G-Proxy-Pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `divinelabio/Aegis` | GITHUB | IP-Datei 68d alt |
| `wokhan/WFN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opnsense/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aqr325/BaiZe` | GITHUB | Overlap zu gering: 1.0% |
| `awesx/battlefield-1-talvana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/cti-transmute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SSStingg/SSSing-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maglane-io/maglane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edgenative/mikrotik-irrupdater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zilleali/mikrotik-laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaencn/safeline-helmchart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenairforces/NGL-SPAMMER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhamenator/ai-scraping-defense` | GITHUB | IP-Datei 494d alt |
| `openprx/prx-sd` | GITHUB | IP-Datei 259d alt |
| `taoq-ai/ziran` | GITHUB | IP-Datei 297d alt |
| `weisshorn-cyd/gocti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peterhanily/maccrab` | GITHUB | IP-Datei 204d alt |
| `Rosa-Luxemburgstiftung-Berlin/ansible-opnsense-facts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `castle/disposable-phone-numbers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrpash89/rulescope-fortigate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ViktorJp/IOCMON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProjectNu11/Eric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iziedking/Karwan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solproxy/sol-free-proxy-list` | GITHUB | IP-Datei 6d alt |
| `CyberViewTools/CyberView` | GITHUB | Größe: 0 IPs |
| `exactml/marginal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lopes/lantana` | GITHUB | IP-Datei 34d alt |
| `ethibox/ansible-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `staack/the-other-dude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `captainobvious-sec/wazuh-field-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salitress/palantir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prox0959/OmniTriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hal-c2/hal-c2` | GITHUB | IP-Datei 27d alt |
| `mani-moh/pattn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Semazz/SYB-Android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awei-robot/SwiftBan-Community` | GITHUB | IP-Datei 15d alt |
| `WSandwitch/nginx_xproxy_module` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opena2a-org/a2a-security-examples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lalipa2003-arch/YourFavoriteProxies` | GITHUB | IP-Datei 12d alt |
| `doctena-org/octorules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikuteto-dev/xgomi` | GITHUB | IP-Datei 105d alt |
| `vile/ofac-sdn-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tc4dy/support-tor-for-freedom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahialjaber/investigation-casefiles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Buffetbarko/Universal-Proxy-Config-Parser-` | GITHUB | Größe: 0 IPs |
| `WhyAlllOfThemTaken/NLGEP-Wisp-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Synapsecom/aggregated-blacklist-netset` | GITHUB | IP-Datei 24d alt |
| `twsh0305/wxs-go-redirect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.3% eigene IPs (min. 2%) |
| `MFSGA/Chimera_Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomka700/Minimal-path` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gen0sec/example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AIops-tools/Firewall-AIops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ourostack/housesitter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohithbaggu56-dot/CrowdStrike-Investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-rust-scanner-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgrofsky/winnie-the-agent` | GITHUB | IP-Datei 7d alt |
| `adbm3664-bot/school-discipline-system..` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UwUiSky/iYokai-DS-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RohanRastogi1/FRAUDGUARD-AI-Powered-Fraud-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SaiKaligotla/Cyberpulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RitualDev-Lab/DBShield` | GITHUB | IP-Datei 43d alt |
| `wbtnvt2/ipv4-lease-pricing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inkrbn67/us-residential-ip-vps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guampuser/RootSentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `louisbelot/mm-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jaisev-Sachdev/qready` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuntazirMushtaq07/SOC-Attack-Detection-and-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahkash-javed/paksafe-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heyang1743/ZeroWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TomTomCoder/orchestre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harperaa/ai-cyber-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rivalsxninjax1/sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErTapanJatakia/ORVIKA` | GITHUB | IP-Datei 20d alt |
| `soumik34343434434/kql-detection-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamuelLarsson/kql-custom-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataKnifeAI/unifi-network-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewtryder/unifi-netwatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ingrid-Francis-dfcs/security-investigation-log-analyser` | GITHUB | IP-Datei 24d alt |
| `Dreamdancer100/GLX-Mail-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-rust-scanner-guard-cloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-rust-scanner-guard-aws-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siriron/palimpsest` | GITHUB | Größe: 0 IPs |
| `ConfortiAngelo/log-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `extreme-russian-dsh-fandom/dsh-ssh-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chri-hoff/homelab-showcase` | GITHUB | IP-Datei 37d alt |
| `ShinyColorsWiki/mediawiki-extensions-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rusty4444/crowdsec-dsm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mietzen/OPNware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waelGM/wazuh-soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hatamiarash7/ipset-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Univers42/invisibility-cloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gpplabs/threat-actor-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VandyckLN/mandacaru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doral-Ciberseguridad/Analisis-de-malware-Phishing-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `micahp2/NetworkScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emadol/NetProbe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-zabbix-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `probonopd/china-android-tv-deshittify` | GITHUB | IP-Datei 42d alt |
| `T-SecLab/SideWinder` | GITHUB | Zu alt: 2031d |
| `slaclab/ATEF_timing_config` | GITHUB | Zu alt: 43d |
| `cschneider4711/quick-npm-module-scanner` | GITHUB | Zu alt: 375d |
| `almondshawarma/TAMUTRAP-timing` | GITHUB | Zu alt: 82d |
| `shyche/-` | GITHUB | Zu alt: 1579d |
| `amosfar/Threat-Hunter-Toolkit-Automated-SOC-Investigation-Framework` | GITHUB | IP-Datei 27d alt |
| `akamai/esg-secops` | GITHUB | Zu alt: 845d |
| `clementfvrl/STM32_Projet` | GITHUB | Zu alt: 528d |
| `firstwatchcyber/Malware-TTP-IOC` | GITHUB | Zu alt: 1213d |
| `OpenClovis/SAFplus-Availability-Scalability-Platform` | GITHUB | IP-Datei 5065d alt |
| `DawnEve/txtBlog` | GITHUB | Zu alt: 204d |
| `codyave/WhiteHat` | GITHUB | Zu alt: 83d |
| `JCHB00/STM32_Remote-AirPlane-base-on-CRServoF-Club-IDE-version` | GITHUB | IP-Datei 30d alt |
| `networkupstools/nut` | GITHUB | IP-Datei 56d alt |
| `yzaguirre/alexandria` | GITHUB | Zu alt: 951d |
| `panel-zeus/Z-E-U-S` | GITHUB | IP-Datei 29d alt |
| `misterkrittin/Scripts-MikroTik` | GITHUB | Zu alt: 1015d |
| `Phoenix-CS02-Cybersecurity-project/Phoenix-CS02-CyberSecurity_Project` | GITHUB | Zu alt: 1632d |
| `zowe/zowe-pli-language-support` | GITHUB | IP-Datei 887d alt |
| `Zusyaku/Termux-And-Kali-Linux-V3` | GITHUB | Zu alt: 1631d |
| `Ajqx255/OSCP` | GITHUB | Zu alt: 2240d |
| `shonumi/gbe-plus` | GITHUB | IP-Datei 352d alt |
| `shipcod3/IRC-Bot-Hunters` | GITHUB | Zu alt: 1372d |
| `W00t3k/mainframe-ai` | GITHUB | IP-Datei 305d alt |
| `evilc0deooo/PentesterSpecialDict` | GITHUB | Zu alt: 537d |
| `stromwise/Ethical-Hacking` | GITHUB | Zu alt: 1082d |
| `FrancescoStabile/numasec` | GITHUB | Zu alt: 212d |
| `openfoodfacts/openfoodfacts-androidapp` | GITHUB | IP-Datei 979d alt |
| `MarkUsProject/Markus` | GITHUB | IP-Datei 301d alt |
| `TransparencyToolkit/dataspec-sii` | GITHUB | Zu alt: 3623d |
| `CoreStory-Frontier/corpus-pli-zowe-samples` | GITHUB | Zu alt: 135d |
| `SYNgularity1/HTTP-STATUS-CODE-INJECTION-CW` | GITHUB | Zu alt: 1208d |
| `NullException0/Basic-Penetration-Testing` | GITHUB | Zu alt: 2259d |
| `networkupstools/nut-archive` | GITHUB | Zu alt: 5047d |
| `tom1422/nut-local` | GITHUB | Zu alt: 232d |
| `kosta-hiveradar/HR-IoT-UPS_NUT` | GITHUB | Zu alt: 382d |
| `hhool/zspace_ups` | GITHUB | Zu alt: 1141d |
| `hhool/nut` | GITHUB | Zu alt: 1117d |
| `Electronlibre2012/NUT-Esp32-S3` | GITHUB | Zu alt: 170d |
| `dgok50/nut` | GITHUB | Zu alt: 284d |
| `k-kaki/cybersecurity` | GITHUB | Zu alt: 647d |
| `yao8839836/WE-LDA` | GITHUB | Zu alt: 3409d |
| `SourceCodeBackup/exploits-backup` | GITHUB | Zu alt: 2139d |
| `fleamyth/ML_Robocal` | GITHUB | Zu alt: 33d |
| `s7ck-Team/exploit-db` | GITHUB | Zu alt: 1796d |
| `Starvinci/BadUsb-Library` | GITHUB | Zu alt: 450d |
| `handlersyss/Mikrotik-Scripts` | GITHUB | Zu alt: 412d |
| `dev4210/search` | GITHUB | Zu alt: 56d |
| `shankarsharma507/Cybersecurity-Projects` | GITHUB | Zu alt: 823d |
| `omarijalagania/uber-react-native` | GITHUB | Zu alt: 1756d |
| `ArunKBhaskar/PineScript` | GITHUB | Zu alt: 616d |
| `Vexvain/Bashlite-ELF` | GITHUB | Zu alt: 2209d |
| `Jackysi/advancedtomato` | GITHUB | Zu alt: 1440d |
| `Mezantrop74/MAILTRAIL` | GITHUB | Zu alt: 1918d |
| `rkks/notes` | GITHUB | Zu alt: 2126d |
| `Pythunder/maltrail` | GITHUB | Zu alt: 2231d |
| `yao8839836/ProbaseLDA` | GITHUB | Zu alt: 3023d |
| `paliparsa/Z-E-U-S` | GITHUB | Größe: 0 IPs |
| `zuckung/endless-sky-plugins` | GITHUB | IP-Datei 597d alt |
| `catalinpop92/Portfolio` | GITHUB | Zu alt: 32d |
| `Vexvain/Tartarus` | GITHUB | Zu alt: 2221d |
| `Hecter94/EndlessSky-PluginArchive` | GITHUB | IP-Datei 35d alt |
| `indoushka/vulnerabilities` | GITHUB | Zu alt: 289d |
| `sharathc213/HoneyDs` | GITHUB | Zu alt: 1836d |
| `arjunkishannohal/Mylab` | GITHUB | Zu alt: 325d |
| `DeMoorJasper/Maltrail` | GITHUB | Zu alt: 2922d |
| `bdunlap9/Arceus` | GITHUB | Zu alt: 2601d |
| `site5329-hue/sky-panel` | GITHUB | IP-Datei 19d alt |
| `tomatofirmware/tomato` | GITHUB | Zu alt: 3321d |
| `semicontinuity/embedded` | GITHUB | Zu alt: 89d |
| `AlexandrGanitev/MIFIIB` | GITHUB | Zu alt: 823d |
| `marchuk-b/krkm-labs` | GITHUB | Größe: 0 IPs |
| `oyinlola-tech/Sentinelx` | GITHUB | Zu alt: 82d |
| `malek-alhu/marketplace-phaas-tracker` | GITHUB | IP-Datei 65d alt |
| `jazzautomations/oci-agent-skills` | GITHUB | IP-Datei 88d alt |
| `therealnagia/twitchbanfromlist` | GITHUB | Zu alt: 1724d |
| `jcstryker/eldewrito-maps` | GITHUB | Zu alt: 993d |
| `Dentora/MiniGameSeverFiles` | GITHUB | Zu alt: 3127d |
| `trailofbits/vsix-audit` | GITHUB | IP-Datei 302d alt |
| `adibirzu/openclaw-security-monitor` | GITHUB | IP-Datei 231d alt |
| `modbender/skill-library-mcp` | GITHUB | Zu alt: 69d |
| `spideyctf/Clawdetect` | GITHUB | Zu alt: 237d |
| `adibirzu/hermes-security-monitor` | GITHUB | Zu alt: 78d |
| `qinian11/TGSEC-Qtzuu` | GITHUB | Zu alt: 77d |
| `johnalbertini14-glitch/openclaw-skills` | GITHUB | Zu alt: 284d |
| `TreasureBoy99/cve-2026-poc-collection` | GITHUB | Zu alt: 122d |
| `kbarbel640-del/skills` | GITHUB | Zu alt: 105d |
| `marcoamu/openclaw-workspace` | GITHUB | Zu alt: 202d |
| `meghal86/stacksignal` | GITHUB | Zu alt: 203d |
| `shayu1314/ARTEX` | GITHUB | Größe: 0 IPs |
| `baneeishaque/ljt-520_openclaw-backup` | GITHUB | Zu alt: 63d |
| `ipanalytics/DNS-Threat-Intelligence-dataset` | GITHUB | IP-Datei 170d alt |
| `Y0ungS/TGSEC-Qtzuu` | GITHUB | IP-Datei 69d alt |
| `huasheng505/TGSEC-Qtzuu` | GITHUB | Zu alt: 74d |
| `xivvixen/TGSEC-Qtzuu` | GITHUB | Zu alt: 65d |
| `j2580133-wq/TGSEC-Qtzuu666` | GITHUB | Zu alt: 59d |
| `a15846/TGSEC-Qtzuu10-12` | GITHUB | Zu alt: 55d |
| `th1nk3rrr-dev/TGSEC-Qtzuu` | GITHUB | Zu alt: 35d |
| `Yufeifeio/TGSEC` | GITHUB | Zu alt: 35d |
| `ksamabir980-svg/TGSEC-Qtzuu` | GITHUB | Zu alt: 45d |
| `a15846/TGSEC-Qtzuu11-17` | GITHUB | IP-Datei 69d alt |
| `Trompetilla/Skills` | GITHUB | Zu alt: 298d |
| `Finaris/6857-malware-analysis` | GITHUB | Zu alt: 2407d |
| `grayddq/GScan` | GITHUB | Zu alt: 1582d |
| `PaloAltoNetworks/Unit42-timely-threat-intel` | GITHUB | IP-Datei 122d alt |
| `wpsec/Emergency-response-notes` | GITHUB | Zu alt: 1151d |
| `Mingcharun/Linux_safescan` | GITHUB | Zu alt: 254d |
| `MJ12358/dnsbl-ipbl-archive` | GITHUB | Zu alt: 706d |
| `JustF0rWork/malware` | GITHUB | Zu alt: 3981d |
| `baibaic1/Emergency-response-toolset` | GITHUB | Zu alt: 1060d |
| `uni-tue-kn/MalFIX` | GITHUB | Zu alt: 622d |
| `DFrZ9K4RRay/EmergencyRocketPackage` | GITHUB | Zu alt: 1462d |
| `dhiggins19/IR-Playbooks` | GITHUB | Zu alt: 746d |
| `a-belard/maltrail` | GITHUB | Zu alt: 193d |
| `rodanmaharjan/ThreatIntelligence` | GITHUB | Zu alt: 445d |
| `Prabesh01/maltrail-0.53` | GITHUB | Zu alt: 253d |
| `Liaguone/trail` | GITHUB | Zu alt: 226d |
| `Abhiijit-06/Secops-guardai` | GITHUB | Zu alt: 33d |
| `INT2ECALL/BlueTeamSecTools` | GITHUB | Zu alt: 1534d |
| `uBlockOrigin/uAssets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BrowserWorks/waterfox` | GITHUB | IP-Datei 817d alt |
| `up_the_irons/arpnet-toolbox` | GITHUB | Zu alt: 3839d |
| `archnexus707/CHOMBEZA-Bug-Bounty-Pro` | GITHUB | Zu alt: 98d |
| `NecroticPublic/Necrotic-Server` | GITHUB | Zu alt: 1724d |
| `goastian/midori-desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Morax212/SystemZen-main` | GITHUB | Zu alt: 1245d |
| `EvilAres/ShellScan` | GITHUB | Zu alt: 2305d |
| `msyamsula/cloud-developer-certification` | GITHUB | Zu alt: 1383d |
| `yassine-ramla/malicious-url-detection` | GITHUB | Zu alt: 197d |
| `mbarnes-code/expert-dollop` | GITHUB | Zu alt: 338d |
| `mbarnes-code/modular-monolith-2` | GITHUB | Zu alt: 66d |
| `abhinawtiwari/dissertation-public-resources` | GITHUB | Zu alt: 1206d |
| `Xu22Web/tech-study-node` | GITHUB | Zu alt: 1102d |
| `QuYuanJun/Maltrail` | GITHUB | Zu alt: 1478d |
| `bytesenseidk/Network-Study` | GITHUB | Zu alt: 252d |
| `b01lers/bootcamp-training-2020` | GITHUB | Zu alt: 2242d |
| `hankrsps/Levincia-Server-MASTER` | GITHUB | Zu alt: 104d |
| `basilalex/blocklists` | GITHUB | Zu alt: 845d |
| `b01lers/bootcamp-2020-rev` | GITHUB | Zu alt: 2277d |
| `OSSMalta-Open-Source-Society-Malta/OSS356-DNS-Blacklists` | GITHUB | Zu alt: 32d |
| `deltamolfar/PublicE2` | GITHUB | Zu alt: 770d |
| `mikeizbicki/metahtml` | GITHUB | Zu alt: 1398d |
| `karlkanhai/privacyExtension` | GITHUB | Zu alt: 1207d |
| `leaky-forms/leaky-forms` | GITHUB | Zu alt: 333d |
| `doomlab/Word-Norms-2` | GITHUB | Zu alt: 2097d |
| `arnt/freemail` | GITHUB | Zu alt: 46d |
| `bolucat/rules` | GITHUB | Format: 6.1% |
| `standardgalactic/quadrivium` | GITHUB | Zu alt: 119d |
| `sonu-gupta/tosdr-terms-of-service-corpus` | GITHUB | Zu alt: 1363d |
| `SYNgularity1/mitel-exploits` | GITHUB | Zu alt: 1188d |
| `milkandginnn/Syxx-Dimensions` | GITHUB | Zu alt: 41d |
| `willyros01/hermes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `privacyone/supporting-extensions` | GITHUB | Zu alt: 1807d |
| `nyancodeid/kitabisa-api` | GITHUB | Zu alt: 1374d |
| `Jarviswang94/MTTM` | GITHUB | Zu alt: 1395d |
| `ekoontz/logs2iptables_block` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seth127/DSI-Religion-2017` | GITHUB | Zu alt: 3496d |
| `abdullahsorwar/shelter_for_mind` | GITHUB | Zu alt: 145d |
| `ClarityNLP/Utilities` | GITHUB | Zu alt: 1255d |
| `usaidm666/uBlockFilters` | GITHUB | Zu alt: 1123d |
| `emtee40/uBlockOrigin_uAssets` | GITHUB | Zu alt: 1297d |
| `Jemteddy/gaillacsec` | GITHUB | Zu alt: 4031d |
| `restreamer/restreamer` | GITHUB | Zu alt: 1447d |
| `rajlivee/End-point-detection-and-Response-` | GITHUB | Zu alt: 161d |
| `Parthprogramming/Deep-Packet_Inspection` | GITHUB | Zu alt: 237d |
| `VictorHJesusSantiago/PerSourceAntivirus` | GITHUB | Zu alt: 90d |
| `Ununp3ntium115/AbuseBlacklist` | GITHUB | Zu alt: 45d |
| `zencefilefendi/zencefil-sentinel-soc` | GITHUB | Zu alt: 311d |
| `gtriggiano/envoy-authorization-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ameesha-ui/-Threat-intelligence-aggregator` | GITHUB | Zu alt: 34d |
| `lukaszbb/apt-analysis` | GITHUB | Zu alt: 4246d |
| `aiforsec/LADDER` | GITHUB | Zu alt: 313d |
| `jylee425/mobilesafetybench` | GITHUB | Zu alt: 312d |
| `Intevation/intelmq-mailgen` | GITHUB | Zu alt: 211d |
| `mikeckennedy/python_bytes_show_notes` | GITHUB | Zu alt: 138d |
| `nandisecurity/blocklists` | GITHUB | Zu alt: 54d |
| `BekaValentine/c2_wiki_recovery` | GITHUB | Zu alt: 1509d |
| `petikvx/vx-ezine` | GITHUB | Zu alt: 1545d |
| `Arnoise/SOC-Automatizado` | GITHUB | Zu alt: 570d |
| `UMBC-Onramp/CyEnts-Cyber-Blog-Dataset` | GITHUB | Zu alt: 1622d |
| `phainlen/DNS-Hunting` | GITHUB | Zu alt: 3989d |
| `mnyethecyberguy/pi-hole-lists` | GITHUB | Zu alt: 1292d |
| `lukeanoel/redAI` | GITHUB | Zu alt: 2082d |
| `Phoenix-999/IRAN-Routing-Ruleset-Client-Apps` | GITHUB | Zu alt: 315d |
| `HahmDY/causal-influence-prompting` | GITHUB | Zu alt: 61d |
| `EnergizedProtection/mirror` | GITHUB | Zu alt: 2700d |
| `Erisa/Cliptok` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nan3r/myspider` | GITHUB | Zu alt: 2807d |
| `LukasHromadnik/CVUT` | GITHUB | Zu alt: 1037d |
| `LiamRandall/BroMalware-Exercise` | GITHUB | Zu alt: 4869d |
| `RestuWibisonoo/Kuliah` | GITHUB | Zu alt: 236d |
| `r0x5r/notes` | GITHUB | Zu alt: 1962d |
| `sansan777/MalKG` | GITHUB | Zu alt: 2117d |
| `next-suvo/file` | GITHUB | Zu alt: 856d |
| `VictorCovalski/exehda-sa` | GITHUB | Zu alt: 2904d |
| `ABlack-git/uni-1st-semester` | GITHUB | Zu alt: 2476d |
| `eugcar1986/test` | GITHUB | Zu alt: 778d |
| `nacheteam/charla-ransomware` | GITHUB | Zu alt: 3323d |
| `ritvox-solutions/CyberLLM` | GITHUB | Zu alt: 46d |
| `Fah-Rezki/apt-entity-extraction` | GITHUB | Zu alt: 528d |
| `kcflexigbo/higt-bot-code` | GITHUB | Zu alt: 54d |
| `standardgalactic/kitbash` | GITHUB | IP-Datei 344d alt |
| `CarlosAyala1989/laboratorio-seguridad-semana7` | GITHUB | Zu alt: 58d |
| `gabrir99/LADDER_final` | GITHUB | Zu alt: 762d |
| `stereotypicaldev/pi-hole` | GITHUB | Zu alt: 504d |
| `ian056/cybersecurity` | GITHUB | Zu alt: 1144d |
| `anuraagkansara/SecureNLP` | GITHUB | Zu alt: 1695d |
| `2024110046sssssaaaa/gui` | GITHUB | Zu alt: 213d |
| `jessek/hashdeep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `merces/aleph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ch3k1/squidmagic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monnappa22/Limon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mateuszk87/PcapViz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ANSSI-FR/polichombr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `9b/pdfxray_lite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devttys0/binwalk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Visgean/Zeus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmersonElectricCo/fsf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberShadow/RABCDAsm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guelfoweb/peframe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbremer/sflock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InQuest/python-sandboxapi` | GITHUB | IP-Datei 1144d alt |
| `aim4r/VolDiff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pidydx/SMRT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NationalSecurityAgency/ghidra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airbnb/binaryalert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `season-lab/bluepill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre/multiscanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diogo-fernan/malsub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MITRECND/chopshop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vmt/udis86` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `504ensicsLabs/DAMM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiddenillusion/IPinfo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uppusaikiran/generic-parser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `malwaremusings/unpacker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `programa-stic/barf-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbertayMachineLearningGroup/CryptoKnight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vivisect/vivisect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `horsicq/Nauz-File-Detector` | GITHUB | IP-Datei 635d alt |
| `idaholab/Malcolm` | GITHUB | IP-Datei 111d alt |
| `quark-engine/quark-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keithjjones/cuckoo-modified-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NtQuery/Scylla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevthehermit/VolUtility` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msuhanov/regf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raxwqx/STYX-VEIN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QikseekDev/Mc-ai-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adommo-networking/mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dlacksgud11111-tech/news-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `desilva23/scam-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dashaun-tanzu/recent-cve-news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `21xthSerenade/wp-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `J-A-R-N-I-S/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hamse-Bosskar/Syntecxhub_Port_Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vaishnavi3640/threat-detection-and-security-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rdrouche/ngx-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Llunatics/sanctum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noorhussamnh-tech/Kijamii-Saudi-Cultural-Intel` | GITHUB | Größe: 0 IPs |
| `JotaQC/fail2ban-ip-observations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openbashok/attack-vectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JAReyes86/stalker-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soldiers222/quant-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HiyokoSauna37/honeypot-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chen-gjy/abusech-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maildoctor/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elsultanibrahim/unmasking-suspicious-files-virustotal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anudhali/prohori-threat-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clorisXchin/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balu-0555/cloud-honeypot-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForexRobotics/pqc-compass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RitualDev-Lab/FinePrintAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcaigrp/cipher-toolbox` | GITHUB | IP-Datei 7d alt |
| `yvyvyvbing/PortViewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sifatanwar-1812887642/MISP-Threat-Intelligence-Integration-with-Wazuh-SIEM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarkartanmay684/incident-response-rdp-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yeegz/signal-room` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichaelOkere30/ga4-ecommerce-conversion-funnel-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichalisSingh/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robhunter-labs/local-model-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ali-salloum6/zoo-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wegdangamil2022-oss/MANARATAK-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrummDrumm/ProtogenVirtualDisplays` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeshu1161-tech/sentinelpot-honeypot-simulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `denwilliams/seneschal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucky-edgelord/aio-vector-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `humsik018/phishguard-phishing-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rajendra-rathod06/Microsoft-Sentinel-SIEM-Implementation-and-Threat-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nisanbudhathoki21/soc-noc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 2,724 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 3,288 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 730 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,075 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,349 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,669 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,042 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,371 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,200 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 313 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 860 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `mohammedcha_proxripper` | GITHUB | 53,218 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,085 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,871 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,463 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,731 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,174 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 498,783 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 174,306 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 78,243 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 331,252 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 248,510 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,485 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,223 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,687 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,592 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 33,191 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,139 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 804 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 158,121 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,944 | 2.4% | 9 | 2026-07-05 |
| `nwiecz_c2intelfeedsfgt` | GITHUB | 23,724 | 0.9% | 9 | 2026-12-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 367,968 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,660 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 314,251 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 762 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 595,543 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 7 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 74 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,753 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 73 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 82 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 63,775 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 155,947 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,511 | 48.5% | 1 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,937 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 183,649 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,104 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,236 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,332 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,116 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,155 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 656 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 576 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 653 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 500 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 798 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,469 | 46.7% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 9,218 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,649 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,749 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,027 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,361 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,094 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 727 | 32.4% | 0 | 2026-11-22 |
| `edanwong_ip_list` | GITHUB | 206 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,806 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 990 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,116 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 471 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,741 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 346 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 39,258 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 53,809 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,127 | 88.2% | 0 | 2026-12-06 |
| `tastydoorian_amazonbot_edl` | GITHUB | 1,293 | 33.4% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,037 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed` | GITHUB | 127,542 | 50.4% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list_part1` | GITHUB | 130,000 | 41.7% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list_level1` | GITHUB | 321,967 | 39.5% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list_part2` | GITHUB | 130,000 | 47.4% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 387,542 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,753 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,406 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | GITHUB | 200 | 72.5% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 141 | 34.8% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 09:00 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| Discovery-Graph | 6.3 min |
| GitHub Fresh Discovery | 2.2 min |
| GitLab Discovery | 2.3 min |
| Bestehende Feeds refreshen | 4.5 min |
| Code-Treffer | 0.4 min |
| Kandidaten bewerten | 4.3 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,353 |
| 3-Vorfilter | 8,329 |
| 4-Pruefplatz | 2,949 |
| 5-Bewertung | 550 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 287 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 232 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 149 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 133 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 116 |
| 1-Suche | Ausschluss-Stichwort 'country' | 72 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,105 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,308 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 436 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 171 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 166 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 70 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 2,949 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 210 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 198 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 76 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 24 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 13 |
| 5-Bewertung | ANGENOMMEN | 9 |