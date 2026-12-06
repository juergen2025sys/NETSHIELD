# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 20:19 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 9 |
| Kandidaten gesamt | **11798** |
| davon GitHub (Topics+Code) | **11599** |
| davon GitLab | **199** |
| davon Awesome-Lists | **2441** |
| Tools/Libraries vor Eval gefiltert | **630** |
| davon Hard-Reject (awesome-Liste etc.) | **171** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6079** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **1180** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1167** |
| davon angenommene Repositories | **4** |
| davon abgelehnte Repositories | **1163** |
| Neu angenommene Feed-Dateien | **1** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **126** |
| Abgelehnte Repositories (dieser Run) | **1163** |
| davon GitLab abgelehnt | **2** |
| Feeds gesamt (aktiv) | **127** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182746** |
| SQLite-Refresh-Cache-Hits | **113/126** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **867** |
| IP-Datei veraltet (>21d, Proxy >5d) | **133** |
| Repo zu alt (>30d) | **85** |
| Falsche Größe (<30 / >2,000,000 IPs) | **67** |
| Sonstige | **11** |
| Overlap mit HQ-Feeds zu gering (<20%) | **4** |
| Klon-Verdacht (Overlap >95%) | **3** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **1** |
| Download fehlgeschlagen | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `imuek_isp_security_advisories` | 998 | 91 % | 0.0 % | 8 T | 19 | – | ❌ wirkt wie Kopie (kaum eigene IPs); Datei 8 Tage alt |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `imuek_isp_security_advisories` | [iMuek/isp-security-advisories](https://github.com/iMuek/isp-security-advisories) | GITHUB | 998 | 90.8% | 0.0% | 1 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pipelab-org/pipelock` | GITHUB | IP-Datei 140d alt |
| `OrderofChaos33/SINCOR2` | GITHUB | IP-Datei 55d alt |
| `Mohammad-Mirasadollahi/Attack-Explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MobSF/Mobile-Security-Framework-MobSF` | GITHUB | IP-Datei 4106d alt |
| `pengelana/blocklist` | GITHUB | Größe: 0 IPs |
| `Darknode-Official/darknode-web` | GITHUB | Klon-Verdacht: 100.0% |
| `reg-chen/clash-resources` | GITHUB | Größe: 0 IPs |
| `steponeerror/ip-radar` | GITHUB | IP-Datei 97d alt |
| `stratosphereips/StratosphereLinuxIPS` | GITHUB | IP-Datei 1404d alt |
| `klonet-it/ip-threat-lists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `klonet-it/ip-threat-lists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `redhat-best-practices-for-k8s/telco-bot` | GITHUB | IP-Datei 324d alt |
| `altunelyusuf/SEN0401` | GITHUB | IP-Datei 52d alt |
| `Aetherinox/csf-firewall` | GITHUB | IP-Datei 429d alt |
| `curbengh/botnet-filter` | GITHUB | Identischer Inhalt wie criticalpathsecurity_zeek_intelligence_feeds |
| `x-o-r-r-o/Pi-Hole-Block-Lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vu1nT0tal/yarb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nickspaargaren/no-google` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yogsec/Hacking-Tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `everythings-gonna-be-alright/Hostwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a-oneil/IntelFeed` | GITHUB | IP-Datei 66d alt |
| `alaz/legitbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `honeydbio/honeydb-python` | GITHUB | IP-Datei 59d alt |
| `cisco-ai-defense/mcp-scanner` | GITHUB | IP-Datei 316d alt |
| `bhengubv/CircleAI` | GITHUB | IP-Datei 61d alt |
| `meddle-connect/jev-fault-diagnosis-poc` | GITHUB | IP-Datei 72d alt |
| `lenny-ts/caddy-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/warden` | GITHUB | Größe: 3 IPs |
| `shizukutanaka/Muten` | GITHUB | IP-Datei 148d alt |
| `noobkun034-oss/MiniGuard` | GITHUB | Größe: 0 IPs |
| `PaloAltoNetworks/Unit42-timely-threat-intel` | GITHUB | IP-Datei 122d alt |
| `martidu4/honey-ai` | GITHUB | IP-Datei 170d alt |
| `mukeshdani/Dev` | GITHUB | IP-Datei 72d alt |
| `aiwaf-project/aiwaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeamStarWolf/TeamStarWolf` | GITHUB | IP-Datei 25d alt |
| `djkurlander/knock-knock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahdiHedhli/vedetta` | GITHUB | IP-Datei 150d alt |
| `iam-py-test/my_filters_001` | GITHUB | IP-Datei 718d alt |
| `cladkins/SIEMBOX` | GITHUB | IP-Datei 131d alt |
| `carbon-evolution/osiris` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i2p/i2p.website` | GITHUB | IP-Datei 41d alt |
| `Deipedra34/NetSentry` | GITHUB | IP-Datei 84d alt |
| `Alex8791-cyber/cognithor` | GITHUB | IP-Datei 219d alt |
| `tomkabel/tomabel.ee` | GITHUB | IP-Datei 60d alt |
| `rhamenator/ai-scraping-defense` | GITHUB | IP-Datei 494d alt |
| `tomkabel/google-botguard-security-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `bastivanconsulting/Nexashield-Abuse-IP` | GITHUB | Sammel-Kopie: nur 1.2% eigene IPs (min. 2%) |
| `panguard-ai/panguard-ai` | GITHUB | IP-Datei 176d alt |
| `jacobyoby/honeypot-blocklist` | GITHUB | Format: 20.4% |
| `sdesalas/community-rules-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Johnng007/Live-Forensicator` | GITHUB | Größe: 0 IPs |
| `garethcheyne/ghostwire-proxy` | GITHUB | IP-Datei 38d alt |
| `ronakgupta03/dns-sinkhole` | GITHUB | IP-Datei 24d alt |
| `charlestephen/dns-ip-list-chunker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doker367/Deception-Dystopia` | GITHUB | IP-Datei 37d alt |
| `programmingGod-byte/AETHON` | GITHUB | IP-Datei 85d alt |
| `Prashant9998/AI-Gardian-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `desienkz-slp/unbound` | GITHUB | IP-Datei 50d alt |
| `wolffcatskyy/crowdsec-unifi-parser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `breachnode/log-triage-tool` | GITHUB | IP-Datei 25d alt |
| `Magisk-Modules-Alt-Repo/StevenBlock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikropsoft/StevenBlock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rom/tarpit-honeypot` | GITHUB | IP-Datei 30d alt |
| `arelove/goliath-siem` | GITHUB | IP-Datei 70d alt |
| `gmbgustavo/Adlist` | GITHUB | IP-Datei 27d alt |
| `TXT0Law/OrbiCheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamNet-dev/MTProxyMax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ganesh030106/LIL_FIREWALL` | GITHUB | IP-Datei 43d alt |
| `masaleem-oss/Fengard` | GITHUB | IP-Datei 58d alt |
| `Wok3b/openwrt-secure-gateway` | GITHUB | Zu alt: 62d |
| `rsyuzyov/rdpkeeper` | GITHUB | Zu alt: 108d |
| `sfeakes/ipfire-scripts` | GITHUB | Zu alt: 1768d |
| `plabayo/rama` | GITHUB | IP-Datei 59d alt |
| `julioliraup/Antiphishing` | GITHUB | Größe: 0 IPs |
| `firehol/update-ipsets` | GITHUB | Zu alt: 56d |
| `timfprogs/ipfblocklist` | GITHUB | Zu alt: 2042d |
| `OISF/suricata-intel-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WilsonHuha/cbr-doc` | GITHUB | Zu alt: 2761d |
| `christophe0/nft-block` | GITHUB | Zu alt: 44d |
| `EliasMarine/NetTap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Unnho/opd2403-edl-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitchellkrogza/apache-ultimate-bad-bot-blocker` | GITHUB | Overlap zu gering: 0.4% |
| `h4lo-void/bageo-call` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wokhan/WFN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `8damon/Blackbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenFilters/internet-scanners` | GITHUB | IP-Datei 177d alt |
| `qcod/laravel-gamify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `40net-cloud/fortinet-azure-solutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v2macapp/v2mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tokyoxpa3/5G-Proxy-Pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `divinelabio/Aegis` | GITHUB | IP-Datei 68d alt |
| `MISP/cti-transmute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-fsh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SSStingg/SSSing-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maglane-io/maglane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edgenative/mikrotik-irrupdater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/cs-haproxy-spoa-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaencn/safeline-helmchart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenairforces/NGL-SPAMMER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ollioddi/crowdsec-local-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zyth45/squidbots-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `insomnimus/seo-garbage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-sd` | GITHUB | IP-Datei 259d alt |
| `peterhanily/maccrab` | GITHUB | IP-Datei 204d alt |
| `Rosa-Luxemburgstiftung-Berlin/ansible-opnsense-facts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `castle/disposable-phone-numbers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prophecy1345/termchat` | GITHUB | Größe: 0 IPs |
| `mrpash89/rulescope-fortigate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iankulani/rebellion_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProjectNu11/Eric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iziedking/Karwan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lopes/lantana` | GITHUB | IP-Datei 34d alt |
| `ethibox/ansible-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `staack/the-other-dude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solproxy/sol-free-proxy-list` | GITHUB | IP-Datei 6d alt |
| `captainobvious-sec/wazuh-field-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prox0959/OmniTriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/xgs-image-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `movray/meles` | GITHUB | IP-Datei 42d alt |
| `Semazz/SYB-Android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opena2a-org/a2a-security-examples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Altonomega/NexoShield` | GITHUB | IP-Datei 39d alt |
| `lalipa2003-arch/YourFavoriteProxies` | GITHUB | IP-Datei 12d alt |
| `doctena-org/octorules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `happylippo/traefik-authentik-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yepinggu66/crisis-rehearsal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikuteto-dev/xgomi` | GITHUB | IP-Datei 105d alt |
| `vile/ofac-sdn-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Data-Unix/MCP-MALTEGO` | GITHUB | IP-Datei 35d alt |
| `17-of-12/fleet-filter` | GITHUB | IP-Datei 11d alt |
| `subhajitajodhya-dotcom/cloudguard-aws` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Synapsecom/aggregated-blacklist-netset` | GITHUB | IP-Datei 24d alt |
| `twsh0305/wxs-go-redirect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shangdi178/xiaomi-9008-recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MFSGA/Chimera_Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomka700/Minimal-path` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AIops-tools/Firewall-AIops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lord1Egypt/proxy-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tim-ip-check/iphone-socks5-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohithbaggu56-dot/CrowdStrike-Investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberanchor/ScannersDB` | GITHUB | IP-Datei 13d alt |
| `UwUiSky/iYokai-DS-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SaiKaligotla/Cyberpulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `migz-0day/hivenode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skydog288/node64-ha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nabilboubakri23-del/NEO-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `engziyad/RASD` | GITHUB | IP-Datei 53d alt |
| `hvalero2001-commits/ARE` | GITHUB | IP-Datei 12d alt |
| `soumik34343434434/kql-detection-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamuelLarsson/kql-custom-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataKnifeAI/unifi-network-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewtryder/unifi-netwatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ingrid-Francis-dfcs/security-investigation-log-analyser` | GITHUB | IP-Datei 24d alt |
| `Dreamdancer100/GLX-Mail-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siriron/palimpsest` | GITHUB | Größe: 0 IPs |
| `ConfortiAngelo/log-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ismailaydemiriu/lomp` | GITHUB | IP-Datei 44d alt |
| `extreme-russian-dsh-fandom/dsh-ssh-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chri-hoff/homelab-showcase` | GITHUB | IP-Datei 37d alt |
| `ShinyColorsWiki/mediawiki-extensions-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rusty4444/crowdsec-dsm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marlboro62/ha-crowdsec-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waelGM/wazuh-soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hatamiarash7/ipset-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Univers42/invisibility-cloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gpplabs/threat-actor-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VandyckLN/mandacaru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ar4bnet-MK/interworx-secureworx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doral-Ciberseguridad/Analisis-de-malware-Phishing-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `micahp2/NetworkScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emadol/NetProbe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-zabbix-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Duygu844i/login-security-review` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mustafakayaaslann/clickfix-fnv1a-dga-cti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stevencoutts/hearth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theshion/edit-guard-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omrankesh2-cmd/DroidBPF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voluhar-hub/blocklists-public` | GITHUB | Klon-Verdacht: 99.6% |
| `JotaQC/fail2ban-ip-observations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kayitsang1/mail-blacklist` | GITHUB | IP-Datei 60d alt |
| `hiez1337/booruplane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `J-coder003/phishing-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scarfacemarka/cveprofessor-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wywwwwei/agent-key-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adityaaa124/Web-Application-FIrewall-Home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aastha1506/CyberSleuth-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hawk0x1337/HumoHunt` | GITHUB | Größe: 0 IPs |
| `Pritheesh10/rialto-syndicate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `revaworkspk-dot/ai-reels-bot` | GITHUB | IP-Datei 9d alt |
| `ARMANA06FR/EDL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arc-depth/arc-depth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openbashok/attack-vectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cocofabio/scan-before-you-buy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abhijeet34/gates` | GITHUB | IP-Datei 43d alt |
| `dsurace27/python-security-automation2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `riefer02/railgate` | GITHUB | IP-Datei 24d alt |
| `businessboard30-ship-it/PRIME-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `digfoot22222/splunk-sysmon-endpoint-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/tufty-recon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zackbear/DB-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alvinxsonny/the.binge.library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhed-IT/Cybersecurity-Threat-Intelligence-Analysis-Level-3-Certification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafaelmoreiraal/-tcc-cti-misp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riyadh1734/ShieldPress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProAdmin007/Poland-Energy-Attack-Visualizer-2025-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberxperts29-sudo/sophos-wazuh-integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dheeraj880/sentinel-detection-as-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MikeRiveira/unifi-network-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tayyabmasood911/aws-wafv2-bot-control-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alienpentest5963/AlienRACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6r33z3/ros-abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ao3575911/botproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alantgoff/aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RocX-Network/rocx-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moritz-poth/CineMosaic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taygos818/fortigate-copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephen-barron-cloud/FortiTLDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RowShack/MonStack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juanjatib-byte/analizzatore-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umairhaider-dev/hookline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1243353366/sentryvane` | GITHUB | IP-Datei 36d alt |
| `JustAundre/shellcam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codingseeker/ravelin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deivermperniah/cyberguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hymzh945-hash/inboxready` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Timikana/rootwarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErenOzgu/asterisk-gcp-iac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saizul/wp-login-limit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ewertonbsilva/Sentinela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bippsoft/othrys.nix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregorwolf1973/crowdsec-cloudflare-bouncer-addon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dongkeyKong/PurplePi` | GITHUB | Größe: 0 IPs |
| `ishaantaneja/soc-correlation-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcybershield/soc-homelab-wazuh-suricata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PriyankaDaggubati-png/siem-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ktf40858-stack/soc-firewall-ids-siem-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enak223/project-ghostnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shuaib778/mikrotik-config-templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Th3ABombs/mikr.app-homeassistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ngoviet/routeros_ha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodePagol/ISP-Billing-inventory-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zortald/netwrench-desktop-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M0NsTeRRR/octodns-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lennysh/lennysh.ip_inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awensiscc/OPNsense-Firewall-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adenjc22/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NewGenSecurity/HomeSecurityLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Roxas178/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SysriX/access_monitor_ha_integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmk82591/small-office-network-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mushfiq11235/nessus-dmz-security-hardening-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loudjeina-Rabahi/opnsense-firewall-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GUAR-NIX/ANDES-HOMELAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mietzen/OPNware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xbkh/audit-sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daimik/pfSense-Telegraf-TLS-CA-Fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nfsmw15/dns-mgr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackcharger/home-infrastructure-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gamezaa007/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mietzen/caddy-dns-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Croionxx/macos-pfsense-autologin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saintmicha3l/NetView` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wgourley/vps-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArsIS-02/zaslon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BO-RU-TA/ipset-dynamic-iptables` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EDZNET/allclear-whm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adarshmohan29/Gatekeeper` | GITHUB | Größe: 0 IPs |
| `ivanorzu/panel-zabbix-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rserag/padval-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FusionProxies/rotating-proxies-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SenseiPrincipalLabel/SenseiPrincipalLabel.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vanquisherladyjump/vanquisherladyjump.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `socks5-routing-lab/iproyal-coupon-code-pricing-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/csharphttp3viaSOCKS5UDP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Biswajit1999/lattice-radiation-twin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prox0959/ShadowTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seccontrol/seccontrol-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadaun-leo/veriguard-wazuh-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coldkernel/openedr-architecture-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kjm0719/AegisSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lipikasree/adaptive-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevji1337/Agentrouter-unified-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skand203/CyberSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OPhish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ralphare/phishing-email-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LOIC-only-one/gonc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/a10-networks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zarguell/tia-n-list` | GITHUB | Größe: 0 IPs |
| `unheaded/unheaded` | GITHUB | Größe: 0 IPs |
| `siosios/RPZ-Blocklists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LucasFaudman/honeypot-ai` | GITHUB | Zu alt: 1033d |
| `JoseLArantes/detew` | GITHUB | Zu alt: 43d |
| `Reston2024/local-ai-soc` | GITHUB | IP-Datei 265d alt |
| `TheImortalimp/GEM-OS-MALWARE-DECOMPILE-REVERSE-ENGENEER-HARDENING` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TRogato/pi-hole-blocklist` | GITHUB | Zu alt: 1134d |
| `rodanmaharjan/ThreatIntelligence` | GITHUB | Zu alt: 445d |
| `hiroeorz/kunato` | GITHUB | Größe: 0 IPs |
| `Rani-Maman/Adora` | GITHUB | Zu alt: 91d |
| `Zeeeepa/EmbedXPL-Forge` | GITHUB | Zu alt: 208d |
| `mariot/doc-to-stix` | GITHUB | Zu alt: 50d |
| `mia-nguyen0411/Design03_MalwareDetectionThurTeam02` | GITHUB | Zu alt: 549d |
| `krishlodha12/cyber-intel-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhotonBounce/libaix3` | GITHUB | Zu alt: 153d |
| `masx200/network-speed-dashboard-Cloudflare-preferred-IP-address` | GITHUB | Zu alt: 156d |
| `UnionAkwilogbe/Threat-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexica00/claude-code-ultimate-guide` | GITHUB | Zu alt: 185d |
| `TurtleMcTurtle/claude-code-ultimate-guide` | GITHUB | Zu alt: 148d |
| `oshezaf/sentinelninja` | GITHUB | Zu alt: 33d |
| `pranshxc/KB_BB` | GITHUB | Zu alt: 161d |
| `bdmorin/custom-n8n-rackspace` | GITHUB | Zu alt: 460d |
| `dlamb0/f5-llm-visibility` | GITHUB | Zu alt: 83d |
| `opnsense/lang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ravishkarathnayaka/Automated-Threat-Intelligence-Aggregator-Feed-Scoring-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aarohasapkota/threat-hunt-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GreyNoise-Intelligence/gn-research-supplemental-data` | GITHUB | IP-Datei 422d alt |
| `nishu2402/HEAVEN-Autonomous-Penetration-Testing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javierDAW/detection-diary` | GITHUB | IP-Datei 101d alt |
| `fr3dux/dark-threat-radar` | GITHUB | Zu alt: 51d |
| `binaryninja/Malware-Knowledge-Graph` | GITHUB | Zu alt: 1096d |
| `Flecksis/rkn-guard` | GITHUB | Größe: 0 IPs |
| `jhon2f/fortnite-ac-reversal` | GITHUB | Größe: 0 IPs |
| `Aurora-Viewer/Aurora-Viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darkmaniac7/cmp170hx-8gb-vfi-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helalaou/AeroTizen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lxe/ferrite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rehan-remade/universal-modder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bounty020299/GSM-Server-Companion-Desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Almamu/gtasa-pc-matching` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dolev31/lasagna` | GITHUB | IP-Datei 51d alt |
| `TheUnboundDeveloper/AM-Reaper` | GITHUB | IP-Datei 126d alt |
| `sandbox-quantum/switch` | GITHUB | Größe: 0 IPs |
| `BrowserWorks/waterfox` | GITHUB | IP-Datei 817d alt |
| `vox-browser/vox` | GITHUB | IP-Datei 40d alt |
| `MrPunyapal/laravel-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `holdmysocks/SixNG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FleetingEcho/lazygitGo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `novaspivack/eos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmed-Abousaif/Omnidroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skulitom/Pixelbolt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaklang/OpenXDR` | GITHUB | IP-Datei 47d alt |
| `sorsama/wabcut` | GITHUB | IP-Datei 52d alt |
| `reloop-labs/reloop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onedr0p/cluster-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `budimanjojo/home-cluster` | GITHUB | IP-Datei 303d alt |
| `anthr76/infra` | GITHUB | IP-Datei 371d alt |
| `hcloud-k8s/terraform-hcloud-kubernetes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CarterPerez-dev/Cybersecurity-Projects` | GITHUB | IP-Datei 301d alt |
| `The-Art-of-Hacking/h4cker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adoyle-h/my-development-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cporter202/API-mega-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipv64net/node64` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GhostESP-Revival/GhostESP` | GITHUB | IP-Datei 98d alt |
| `wdhdev/free-for-life` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matijazezelj/sib` | GITHUB | IP-Datei 318d alt |
| `demisto/content` | GITHUB | IP-Datei 276d alt |
| `Cybersight-Security/OSINT-Toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bst04/CyberSources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PatchMon/PatchMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `banodoco/VibeComfy` | GITHUB | IP-Datei 90d alt |
| `openshift/lightspeed-rag-content` | GITHUB | IP-Datei 209d alt |
| `Crosstalk-Solutions/unifi-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apache/apisix-ingress-controller` | GITHUB | IP-Datei 517d alt |
| `samboy/MaraDNS` | GITHUB | IP-Datei 2317d alt |
| `ChiefGyk3D/siem-docker-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ghost-in-the-droid/android-agent` | GITHUB | IP-Datei 148d alt |
| `MicrosoftDocs/windows-ai-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `craigmccaskill/posthorn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `picatz/doh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harvester57/Security-ADMX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aneasystone/github-trending` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aiden0rchad/oonfeeWRT` | GITHUB | IP-Datei 87d alt |
| `bashrc2/epicyon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BruceFeIix/picker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruohong2018/ruohong2018.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jeffery186/newifi3-d2-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lenyu2020/Actions-OpenWrt-x86` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x7780/immortalwrt-Actios` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/rustsploit` | GITHUB | IP-Datei 23d alt |
| `svetlovtech/capsa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geekcastradio/altered-audio-editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TimStewartJ/lululemon-mirror-repurpose` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zacheryph/k8s-gitops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uchkunr/unifi-best-practices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ksn38/freelance-tag-trends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Seafoam-Labs/devario-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crewforth/crewforth` | GITHUB | Größe: 0 IPs |
| `pCwOrM/fractal-neural-synthesis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Euvaz/gitops-home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sergiomelas/WayPlank` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VultureProject/vulture-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WaSQL/php` | GITHUB | IP-Datei 1581d alt |
| `MolotovCherry/stegcloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WumboSpasm/archive95-server` | GITHUB | IP-Datei 99d alt |
| `BadgerOps/terraform-provider-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dweekly/lawn-lapse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `certsocietegenerale/IRM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CIRCL/traceroute-circl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dloss/kelora` | GITHUB | IP-Datei 38d alt |
| `frikky/Shuffle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `certsocietegenerale/FIR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentralopensource/zentral` | GITHUB | IP-Datei 2100d alt |
| `AlmCo/Panorama` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diogo-fernan/domfind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `obsidianforensics/hindsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ridgelinecyberdefence/vanguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AJMartel/IRTriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `halpomeranz/lmg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airbnb/streamalert` | GITHUB | IP-Datei 2444d alt |
| `JPCERTCC/SysmonSearch` | GITHUB | IP-Datei 3014d alt |
| `keydet89/RegRipper3.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/aws-incident-response-runbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `redcanaryco/atomic-red-team` | GITHUB | IP-Datei 115d alt |
| `Netflix-Skunkworks/diffy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedkhlief/APT-Hunter` | GITHUB | IP-Datei 1309d alt |
| `log2timeline/plaso` | GITHUB | IP-Datei 1506d alt |
| `deralexxx/security-apis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kacos2000/MFT_Browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreatResponse/margaritashotgun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diogo-fernan/ir-rescue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `byt3smith/CIRTKit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mandiant/capa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SigmaHQ/sigma` | GITHUB | IP-Datei 375d alt |
| `0x4D31/detection-and-response-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeeBrotherston/tls-fingerprinting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ocsf/ocsf-schema` | GITHUB | Größe: 0 IPs |
| `zeek/zeek-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benjeems/Presentations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GoogleCloudPlatform/security-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `palantir/alerting-detection-strategy-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:valtersit/threat-ip-blocklist` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:kikinovak/rh_setup_fail2ban` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiaoqwwewq/yx-tools` | GITHUB | Proxy-Overlap zu gering: 0.9% / 1 IPs (min. 10% oder 100 IPs bei mind. 5%) |
| `spew1165/cf-yx` | GITHUB | Proxy-Overlap zu gering: 0.9% / 1 IPs (min. 10% oder 100 IPs bei mind. 5%) |
| `spew1165/yx-test` | GITHUB | IP-Datei 7d alt |
| `a3gh/sias` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sam-caldwell/samcaldwell-info` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nvdigitalsolutions/mcp-ai-wpoos` | GITHUB | IP-Datei 346d alt |
| `nordicnode/freebuff-changelog` | GITHUB | IP-Datei 65d alt |
| `eltonaguiar/antigravity_review_Nov192026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meteoriskitalia-netizen/MeteoRisk-Light-v2` | GITHUB | Größe: 0 IPs |
| `nikolavladimirmilicevic/ttny` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bsowers/agentsec-lab` | GITHUB | Größe: 0 IPs |
| `miarkulau94-commits/sms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jack-Gorton/Group-13-KPMG-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ai-ecoverse/slicc-kernel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sree278/sreejith-digital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Icaro-Dener/Beware-Gators` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sabourinj/Basil-Bulk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aashed2408/Lidar-Mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aarkamio/Aarkam.Kdouja` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Madhuu17/Portscan` | GITHUB | Größe: 0 IPs |
| `db9979/wibosim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6823x/snipe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreeLaneStudios/pane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tadellsworth/RoboticPlanet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pohib/us3fult00l` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syndicatec2k5-design/gossip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Balgood/Liminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hanna-hadzhyieva/Facebook-Google-Advertising-Performance-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `C360Studio/ateam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Greg-2600/netweather` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ecopoesis/tumbleweed` | GITHUB | IP-Datei 51d alt |
| `axxess-triaxis/STILL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siddiquiamir/model-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tom05919/RobotPersonFollowing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kyro105360/jellyfin-plugin-torrentstream` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesmoore/vector-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jyotirmoy-006/SecondLook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HelloAyan/huurbaken` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hayiinle1-tech/Somaliland-Intelligence-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pantheon-intelligence/website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pedroduartek/casas-iluminadas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shoaib2000857/keeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `winterofhell/grimcompare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shoaib2000857/shield-mvp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yfandev/day-zero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NON-OS/shield-core` | GITHUB | IP-Datei 66d alt |
| `SteveJaman/lumi-ai` | GITHUB | IP-Datei 68d alt |
| `farmmer938-lgtm/autonomous-zero-baht` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piyushs-05/AI-Memory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EternalGoldenBraid/adr-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EugenSleptsov/prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Saidjony/SimCCXT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kassoulet/lintlint` | GITHUB | Größe: 0 IPs |
| `ConsciousCode/holokeep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Corycc3/Delve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `knotrel/knotrel` | GITHUB | Größe: 0 IPs |
| `thekosmix/kids-scroll-assets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amina-dev26/LLM-powered-RESTful-Web-Service-for-Moroccan-Darija-Translation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tarsh81/hcrs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaiverid/myshorts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xemantic/honest-annie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mehdito-2005/homelab-security-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kepvion/relayguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VALE-SOLUTIONS/RF-WR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beethoreven/arthur-drive-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bext1998/VeriGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fkula5/ref-clips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhenheco/af` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grayhex/ID52Mod` | GITHUB | Größe: 0 IPs |
| `gene23212234/gene23212234.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hsluash/gitlab-graphrag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dereksparks1982/dkmediawindow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RononoaZoro09/OT-MODBUS-SEC-LAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheSamLePirate/black-hole-gpu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gobbuwu/SiegeKit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Himanshu-370/son-of-anton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tuns-4579-wapitis/ASCENDANT-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nolanmonier5-ui/circuit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chananagarv95-netizen/optitrack-sih26169-complete` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `estalstierna/City-9` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeepFriedDog/NAVigator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TimothyJLin/AIAnalysisPipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arpanguria68-ui/cloak-superharness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amancodit47/Spot-the-Fake-2.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArndRosemeier/Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tousif9/datacom-kudos-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `k1eu/jordglob` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lyinet/tokenglow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshuabragge/blackberry-passport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CristobalAGV/evaluacion-fullstack-psicolaboral` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadDadVibe/OneMoreQuest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BaoulyNelson/Le-Meridien-Magazine-d-actualites` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeesshhhh/HHz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silviolucasfilho-personal/agent-mux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shivangsaxena1011/Parakh-Backend-AI-Auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bamchoh/tsukuraku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marciocadev/traceAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MakersNeedMore/parakh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somebody-is-too-good-2/clan-performances` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devonflap/RYNOSCAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XidT01/Solana-Trading-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `efeorman/Slot17` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emmanuel-Coffie/mailerbackend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StealthCat/MrPatchy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codepulse-oss/CodePulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `holiuk1/orvyn-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mosesdorri-gif/us-gasoline-demand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Seif-Abdelhamid/qready` | GITHUB | Größe: 0 IPs |
| `SerdarErr/MeshImmune` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exploitcartel/boot2root-ransom-portal-writeup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NacuS23/Cybersecurity-Learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poppy53l/dns-detector-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebastianmaute/isc2aisecurityexam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dbrvsk-git/creatio-geo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Giles-de-Streel/it-news-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saurabhgulati1983/ev-charger-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunned335potion/Neverway-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dynasmon/Seagull-backend-v2` | GITHUB | Größe: 0 IPs |
| `bobo-archanjel/Coach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dog-monitor/dog-monitor.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marketscanner247/crypto-grabber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aishwarya-walimbe/aishwarya-walimbe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schancel/scrubbed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peddling-447440-mappings/BLACKFROST-Early-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `claudiafarkas/hackathon-stan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ersinkoc/Agora` | GITHUB | Größe: 0 IPs |
| `bytecoinBCN-community/bcn-stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LichIndex/Malevolent-Meat-Master` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ritvikindupuri/AgentPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mariaaesopou/smarthelix-hackathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tonsilsprimmest-45924/Primal-Survival-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbishekES/deutschmate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radesh0726/Cognisafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `relateddamage-41/DREADMOOR-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgkvibez/mgkvibez` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nighpocketed3/Sayaka-Naughty-Milf-Neighbor-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peepDPI/peepDPI-Global` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `colonels7juncoes/As-One-We-Survive-Prototype-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fink827/Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rabigupta-123/redloop` | GITHUB | Größe: 0 IPs |
| `jb-n8n/n8n-nodes-rpa` | GITHUB | IP-Datei 41d alt |
| `70S0/soc-analyst-journey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peepDPI/peepDPI-Turkey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lsb/slopshadowban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QMARTINS-LEAN/QMARTINS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EreaderSparrow/AGORA98` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shahidur60/e2ee-pq-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blastbeng/litellm-custom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dayowin123/Orbit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oto199/Ndoba-Pay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shabbirmai124/Kithkeep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neuralwiz/nyaninja` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timedwile33/Rooted-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `im-yousuf/scam_shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psewdon1m-exocortex/saturn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swingman710/battag.base1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hartj77-blip/CardPuter-OS.4ME-U` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `commends2743-pitchmen/Vindictus-Defying-Fate-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ysfplvc/sancak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bastianhenneberg/laravel-rust-authentication` | GITHUB | Größe: 0 IPs |
| `NicollasFrazao/boardwright` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AryanYadav215/saath` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `varyagnord/tbank-opencart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x0k/mem2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `org-territoires-avec-vous/app-territoires-avec-vous` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DigitVetri/MMGC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tanmay-Mhatre/rawjobs` | GITHUB | IP-Datei 55d alt |
| `buzag/poposta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamuelGaitkoski/GameStore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bahattinyunus/teknofest_savasan_iha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `namoyt123445-lang/probably-stolen-devlog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielaccarvajall/travel_triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pablomelo-inf/brasa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SoarinSkySagar/hatchery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sergiomarquina1111/KiranaOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thekannen/cartouche-mods` | GITHUB | Größe: 0 IPs |
| `IbrahimMahbub/grownish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `avwuff/safetygram3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mappings-copings-1145/Long-Gone-Prototype-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodeWithH-B/PhotoCraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pragya25bcy10187-ops/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ngoubier/StepSeq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `woutype/sweek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saddemu/SafeFTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mzsny6/organizasyonsepeti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kavyanshshakya/jlens-readwrite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mouadkennedy2001/hush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmed11102001/elzora-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Northerchild95/nexus_web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotChris144/shelf-stock-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrgyarmati/mrgyarmaticom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrDustinEdwards/devkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-mcp-oauth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `absence-1962phoneme/Pragmata-Community-Edition` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikjbi/nervus` | GITHUB | IP-Datei 6d alt |
| `nordicnode/urist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bhardwaj-Sarthak/Rocket-League` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wellavelino/province` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shubhkale154/lasionectrinseminar.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MemberTechnologies/Yes-Father` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MAKAKAIglitch/Bird-Game-3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viehgroup/credwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dukes0O/the-duel-remake` | GITHUB | IP-Datei 74d alt |
| `HephzibahBehulahHQ/AdigunControl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ttabakagroup/kodiak-cleaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MellowYAK/MellowCodex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kactus528/dragon-emperor-iv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aymenhayderhtml-pixel/rotland-rust` | GITHUB | Größe: 0 IPs |
| `jakubwichnera87-byte/SpoolPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdverserialAI/cyberseek-transparency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qashsolutions/myfinapp` | GITHUB | IP-Datei 40d alt |
| `Xore-Inc/APIARY` | GITHUB | Größe: 0 IPs |
| `ghost1412/forelock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ElevenSoul/ElevenTDX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munamoqbel/Spoof-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlueDragon4251/G5TC-Management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErBenefattore/Verdant.gg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airezito8/AmX-Corporative-Lda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `potnoddle/articles-code-samples` | GITHUB | Größe: 0 IPs |
| `geekgarage/dualmesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monsieur-peyrot/AdventOfCode2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Erduyta/ds3-mimic` | GITHUB | Größe: 0 IPs |
| `arkwarden-io/arkwarden-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fkalsasx/SabioOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kartersanamo/ViperBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SeneDaviSilva/mei-financeiro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krithik0908/sentinel-cve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elsid/openmw_mods` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `damonjess/WiFi-scanning` | GITHUB | IP-Datei 34d alt |
| `quarterso/proofs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WindingDuke77/pelican-dutc-addons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mburakmmm/nova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Idlus/idlus.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `genclass-dev/GenClass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SkillzBench/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnayNitro/study-focus-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UniteGateway/collobiz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Matt-B-007/Sluice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kumarshubhaaaam/FileXstream` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fmlab-iis/Flagged-FTEC-Protocol-Verifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wontclogpores/colab-hub-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohammad-G4D/Marketing-AB-Test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jelgorn/TAXIDO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stevewm/homelab` | GITHUB | IP-Datei 196d alt |
| `msorenss/mbl` | GITHUB | Größe: 0 IPs |
| `tstefan-ws/deaddrop-hunter` | GITHUB | Overlap zu gering: 0.0% |
| `Nandoby/LIA` | GITHUB | Größe: 0 IPs |
| `riffos-dev/pagurus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kernel86-64/android_device_lge_joan` | GITHUB | Größe: 0 IPs |
| `Rizon-Sunny/Huurbaken` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chuansuodiqiu/watch_repos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirhanayd/pazarcik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KameronCurrieEL/ai-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blandest-liner22392/Tribal-Fantasy-Orc-Girl-Romance-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gopalaakkrishna/sports-model` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ali-1a/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StellarStoic/woopod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aytac-orucova/soc-network-casebook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yannicschuller/flowplan-desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daxiongmao87/troubadour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RayAashish/creativity-with-ai` | GITHUB | Größe: 0 IPs |
| `vjayahari006/vowlee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuhammadAiez/atlas-orchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ayan-Ansari-18/NIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kiranshankar-u/Secure-Web-Development` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opsrob/laptop-image` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devbuildswithsam/opspilot-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrew2grand-lang/portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dasare/iam-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RajdeepAnandkumarSingh/VeriClaim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dharshini181/veritrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `17yyamada-tech/dealwire_dailyupdate` | GITHUB | Größe: 0 IPs |
| `pyronaid/weddingSite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `worldlofi17-web/zeram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `etalii-adp/etalii.adp.ide.plicea` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moh222salah/united-team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boOVO/1-ace5pro_rec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnrichardrinehart/sl6801-nix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sthunaivi-ai/thunaivi-voice-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idontplaydowntib/VexHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlinLucianBrb/alinlucianbrb.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jabbott-iii/Doctrina` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amber67-git/classdesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `memorocks1992/meine-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cti97/b10coincom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piyushraj111/operation-darkleaf-forensics` | GITHUB | Größe: 1 IPs |
| `Anujwahukar-code/ee-job-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trece-dev/Form-to-sheets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hassaanadil27/-PHISHGUARD_datamining` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jerinsaji299-coder/Fraud-campaign-detection` | GITHUB | Größe: 0 IPs |
| `MaiAditya/MaiAditya` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Francko0237/Ngenou_Web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankushjamdagani/shotgraph` | GITHUB | IP-Datei 23d alt |
| `ahmedgamal23/my-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nico-scheibe/xyntal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marica7731/daily-song-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ignaciojimenez/infrastructure-automation` | GITHUB | IP-Datei 386d alt |
| `Manar-M-Burqaan/MIDAD-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radimblaha/omnetic-entry-task` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wylde-dimensions/lendloop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GitMISMO/mymismo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badamsz/winget-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `celinegiang/GameRatingsProj` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jg-gutierrez-dev/teacher-management-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anuforcode-ux/profile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bobcom2/hestia-mailcraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cabezoide/cti_daily` | GITHUB | Overlap zu gering: 0.6% |
| `rajibdash/rajibdash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `albinoJimy/kamba-plataforma` | GITHUB | IP-Datei 42d alt |
| `ganyanentsiyeni-rgb/RYANAI-Automous-Reasioning-Plat-main` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Exzemie/bloop-desktop-pet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mike12806/hdctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zakker111/multiplayer_voxel_game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajoxf/MM_hft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreguard-global/CoreGuard-Verify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sehaan-1/AlertOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neutroxium/inkling-2-mini-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NiceShyGuy/Kenshokin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CryLegende/SHSlots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `musdrop/musickit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anish2804/tripwire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heinzcalderon/multimodal-video-pipeline-case-study` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShamimHosen75/Ayan-Tech-Cricket-Club` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hartj77-blip/CardPuter-Apps.4ME-U` | GITHUB | Größe: 0 IPs |
| `viaumarketing/hockeyweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stoopids/fantasy-bball` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YungRaj/hydrogen-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ariva/tools-ghh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hollingswood/nfl-win-probability` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fatenhachani/ids-explicable-showcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jpliu168/ravaflow-openmp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lewei-data/concentric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Knightwebstudio-Consulting/Knightwebstudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devagleo/cash-cleaner-coop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohdabdulhameed542/okta-security-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mehtama1234/best-speech-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bAN0NYM0US/PumpkinSpiceLatte` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `halderavik/quant_op_system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garag0l/garag0l` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frieshimself-cpu/snipetech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nassami1/tracedd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arnavpopley/rr-nuclear-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XiaoLong-Taiwan/longshang-openflare` | GITHUB | Größe: 0 IPs |
| `osadjeremalcolm-ops/Elyndra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chilkotiKartik/himyatra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rrstudioapps/tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kepvion/Kepvion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chasebuilds/chasebuilds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baelinc/map_of_lights` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daring-falcon-58/news-image-20261205-v12` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YohanVallier/VALLIERFLUX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gsomani/protocol_emulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corten-run/corten` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hannankhan203/Maze-Escape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wobo-ai/New-Grad-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `douglaz/farseed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d0n601/WordpressLabInfra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgardet/rampart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shreyvirmani/shepherd-redshift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheCosmicPattern/Rubicon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitwithmasum/Aurora-Planet-Tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jul6art/dataflow-bundle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaredreser/Sherman-Oaks-Galleria-2.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KubasiKcz/WarThunder-Map-Database` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ItsXomyak/memo-stones-zcash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffreyalie/grafana-lxd-monitoring-direct` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tordrt/agent-mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bobby-welch/fedora-bootc-niri-noctalia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harsh22428/Newsodaya` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vishwa-Pragnan2004/Vishwa-Pragnan2004` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexbrxdley/Bradley-Analytics-Software-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siedelweber/descriptor-wallet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshat0011/engineering-internship-india` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WestK25/ai201-project3-takemeter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dipesh2208/design_system_example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `szimel/the_matrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcmontecalvo/mcb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t0x0/w1700k` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `auguries-473signed/Redemption-of-the-Damned-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahya-looop/madina-scale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jindal07/PoochLo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vitals5/instructorroutepilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RyHolos/learning-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artsiukhou/Platform3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashrithabollam/03-SOC-Lab-File-Integrity-Monitoring-Report.md` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ifty77/ShieldNet-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fastsnowy/marin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aakashsiwach/oss-contributor-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stillme1/symposium-core` | GITHUB | Größe: 0 IPs |
| `benweese/home-budget-e2e` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmxb88/Bastion-Agent-Defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nebula-operation-station/nebula-operation-station` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NiklasPhabian/virtual-swath-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bittugora/idownloadpdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nnenoix/cua-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nighpocketed3/Pregnant-Roommates-Send-Help-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johndesanya/threatlens` | GITHUB | Klon-Verdacht: 98.6% |
| `sarckan/daily-ai-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mandz915/pos-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nowrap/ootbt-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bahattinyunus/sayzek-atp-pusula` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siyaskc/NetGit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arayuly/cipherlink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moislamm/MosNIC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qtnt2xxx-wq/web3-ssrf-vulnerability-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bearmeadow92/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tapetown-Audio/recall-sheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x-word-wide/openshop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsxifat/elysium-new` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andre3456-del/Studies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krisblau2007/Tarkov-Loot-Helper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhaulagani/aegis-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anuforcode-ux/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadrafifatihulihsan/seporsee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/tcpdump` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ehus33/Cookist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Durgaprasad-123/Azure-ThreatShield` | GITHUB | Größe: 0 IPs |
| `RiverKawa271828/nura-meizu-m2381` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashzade/riffle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mihalera/first` | GITHUB | Größe: 0 IPs |
| `datwalkerv/datstrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `is-hp-is-mad/fucloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teoteo1081/W02-tj-wordloop-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Locknes/ha-oob-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orchard-suite/graft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Th3BandA1d3/commander-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PuneetVerma04/Watchtower` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peterboggild/BrokildApps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xpoudy/free-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramayanam-2026/vyfoo-marketing-website-astra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elmaron1984/tollgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fensberg/homelab` | GITHUB | IP-Datei 59d alt |
| `ermi9/EDA-choreography` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `29nls/ledianovita` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cointrackr/cointrackr-connectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `squirrelosopher/nemaleba` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Play-Hosting-LTD/play-protect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NextTechCareer/verified-tech-scholarships-and-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lb-rezende/academic-article-agents` | GITHUB | Größe: 0 IPs |
| `Obijc/freemypop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `my3mahaDev/CapstoneProject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sandeepkumar706135-crypto/UPI-WITHOUT-Internet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ant0nX/argos-distribution` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rashidmanhas/SERPSpur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx` | GITHUB | IP-Datei 6d alt |
| `souravmahajan06/AI-Scam-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DiverseXL/loanshark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hpower2/iafri-x402-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhoyee/mado-braidz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sonamgupta21062003-cmyk/Amazon_Model` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DMing623/PicGalleryServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wil12Fred/agent-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesbas/foundry-m365-chargeback` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AxisAkash/Car_Rental_Management_System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-pickle-rickk/S1n` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanamang/Order-Book-Matching-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NOURHANE-EHOUARI/sentinelci` | GITHUB | IP-Datei 24d alt |
| `CyanRanye/Egg-Instant-Messaging` | GITHUB | Größe: 0 IPs |
| `coding-hermes/boardctl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyperion-lsp/hyperion-lsp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashasviadlak8-maker/liquidation-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umbyx-ai/Homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexandreparente/emi-pwa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chan-dev12/F-and-O-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EnzoVezzaro/game-composer-registry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-pickle-rickk/Patchworm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eect13/fonths` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JNDMNK/Zauberbuch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `efe-gucluturk/sec-learning-30days` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vikram0678/vigil-flood` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MorphIQ-Labs/morphiq-numerics` | GITHUB | IP-Datei 62d alt |
| `jumi-ai/jumi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devbox-zero-ops/x402-data-worker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmoral4/ProjectCharis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hemanth18gowda01-byte/SmartContractDeveloperCourse` | GITHUB | Größe: 0 IPs |
| `flatone13323/test-repository` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavitraboga/pavitraboga` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sherifelshryf/samirmachine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samiulislam09/gm-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MCVSAID/mcvsaid-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justadudeinbulgaria/MeteorBounce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kelkalot/ai-perspectives-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prodromou27/kaseya_project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UnnormalPng/UnStrata_V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Venu-exe/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brajesh31-dev/brajesh31-dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jossammil/rumb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rowan-rb/llm-agent-security-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krotR3x/project-territory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miankhizarper-ship-it/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Buwan-Films/buwan-claude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BoomNooB/clean-your-trueid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fariayasminjui-code/SOC-Analyst-Assignments_2404036` | GITHUB | Größe: 0 IPs |
| `nafandiyeva26-arch/passblinds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securityengineerd/jmarcum.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prthm-G/operator-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nuwanlwx/fieldtask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mappings-copings-1145/Enginefall-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codeandsolder/rust-review-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vile-sudo/deep-microcap-screener` | GITHUB | IP-Datei 71d alt |
| `Kikkcs/Hybrid-IDS` | GITHUB | Größe: 0 IPs |
| `iexarchos/brain` | GITHUB | Größe: 0 IPs |
| `CuttingEdgeDevelopment/swim-events-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AThrowawayJoke/Smart-Bruteforcer-MKWii` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kgasil/genesis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aicers/rulec` | GITHUB | Größe: 0 IPs |
| `Demo-Adamolekun/aletheia-proofos-commons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haprion/haprion` | GITHUB | IP-Datei 37d alt |
| `k4reon/k4reon-mihomo-rules` | GITHUB | IP-Datei 24d alt |
| `sudhamadhuri-ghub/tata-play-copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DecardCainSuite/FreeChat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sasha52653/algopipe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahmoudsalem787/DEPI-Graduation-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bacosta-d/box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgjr-73/mgjr-73` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aslan564/Petek` | GITHUB | IP-Datei 72d alt |
| `vitoradriao/stremio-dublagem-4k` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bhupi820970/pro-edit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eoo22/PROYEKAKHIR-WebsitePemesananTiketWisata-7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openbga/environmental-lims` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pollora/hornet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haanibinqaiser-afk/LogNetAnalyzer` | GITHUB | Größe: 0 IPs |
| `openasocket/NeckBeard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bijanbijane/Audiocode` | GITHUB | Größe: 0 IPs |
| `Ashin-06/Ashin-06` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Manuel-dev01/arbolito` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skonph/thai-ai-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wiroai/Wiro-Agent-Connectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morningcraft/action5_enhance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ziruiya/suzumail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `draqo2337-cmd/faultflow` | GITHUB | Größe: 0 IPs |
| `MajorPain007/Arrhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ansh-thakar/churn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnshuRajput0007/CyberSleuth-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sandeepkumar706135-crypto/YOUR-OWN-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikhildinesharora/nikhildinesharora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hansagg02/Travel-Review-Ratings` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xNoureldin/AutoHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhdadel/jaisy-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `divaor/globe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ObjPatik/ACCREDIA-ETEEAP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohan1252030019-netizen/aegis-fraud-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ayush97130/UPI-without-internet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Itachi3990/CompReBench` | GITHUB | IP-Datei 90d alt |
| `pCwOrM/pCwOrM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JordonAndersen/Junior-pentestor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MONTIKARLOS/UPI_Without_Internet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jrschat/PublicStuff` | GITHUB | Overlap zu gering: 0.1% |
| `vaibhavigosavi931-star/telco-churn-prediction-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `step1ncode/sdbx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noegng/tilt` | GITHUB | Größe: 0 IPs |
| `arrakistacos/btc-patterns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pixilnoise/pixilnoiseweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `warmada-jobs/san-francisco-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShubhangiArdad03/edlp-customer-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Drakahell/3D-presentation-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `initmartin-skills/catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dewasurya16/GUARDIAN-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oggigachad/GetYourPcFix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashaskn8/RepoLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `midsoune/mbaileys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `warmada-jobs/software-engineering-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiddhamShah972/Quant-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balfundalgo/sensex-vwap-ladder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `warmada-jobs/remote-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreeyegroup/corei-os-mini` | GITHUB | Größe: 0 IPs |
| `BajanBob/BlackSwan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misko/pluto-plus-utils` | GITHUB | IP-Datei 96d alt |
| `sunilzeus18-creator/Phising-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vestyy-app/cloud-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mundodr/ten-dollar-wallet-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `renat0z3r0/github-cyber-trends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nleins5/ig-algo-recsys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tidesift/hypercurl` | GITHUB | Größe: 0 IPs |
| `zikosalmen/chatMessage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kepvion/aegis-trap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VNerdIO/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavlovus/zone53` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AriaKianzad/ariakianzad.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruifung/rfhome-infrastructure` | GITHUB | IP-Datei 402d alt |
| `s0undy/home-ops` | GITHUB | IP-Datei 98d alt |
| `jbrodriguez/jbrio.net` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/sylvode` | GITHUB | Größe: 0 IPs |
| `shellbear/hackerbuys` | GITHUB | IP-Datei 30d alt |
| `alex-matthews/home-ops` | GITHUB | IP-Datei 199d alt |
| `chaishpish/free_server_v2ray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jdavid77/home-cluster` | GITHUB | Größe: 0 IPs |
| `MahoCommerce/maho-l10n` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenTubeX/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TuxOfValhalla/debian-update` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DArtagan/vulcanus-proxmox` | GITHUB | IP-Datei 1261d alt |
| `loucmane/gas-city-operations` | GITHUB | IP-Datei 212d alt |
| `nanachi1212/TWstockfor_tick-stock-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Santos-008/INTERVALO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rodolfoconcepcion/unifi-udm-pro-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kleinbem/openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wouterbouvy/home-ops-old` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tuanductran/nextdns-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SylphxAI/talos-images` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `floreabogdan/sentinatul` | GITHUB | Download-Fehler |
| `archivounix/homelab-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Terra-Online/Atlos-Blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vpsranklab/jfcloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HCDestroyer/horus-flow` | GITHUB | IP-Datei 59d alt |
| `wzwerch/security-now` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArtemioPanzini/stopscroll` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Protocol-Nok/stellar-tripwire-corpus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/sylvode-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pillow8/interest-watchlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michis0806/ha_ulte_sms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roldychn/nightjar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pittzhang20260507/vps-qga-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `austin2153/atlas-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `street100/chirality` | GITHUB | IP-Datei 35d alt |
| `LyricsGod/luci-app-tingshu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Canada/dmarc-spf-guardian-ca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vrajm12/PrivIoT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `j99tang/XAI` | GITHUB | IP-Datei 105d alt |
| `unmango/pulumi-talos-native` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `casperbiering/ha-unifi-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `punitmishra/punitmishra.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-voice-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/voice_talk_realtime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-voice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ericmilton711/claude-skills` | GITHUB | IP-Datei 258d alt |
| `fboiero/artex-caso-de-estudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iMannall/cine-journal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Botman221/marvelbinge-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `T-REX-XP/openwrt-packages` | GITHUB | IP-Datei 90d alt |
| `mikopbx/ModulePT1CCore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sleepinstead/CineTrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwisp/ansible-openwisp2-iptables` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ex3lite/DisplayPolish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hertn/childhood-movie-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logihertz-Systems-OPC-Pvt-Ltd/lh-logimail-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `think-now-ideas/HomeLines` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WeekAhrin/traceql` | GITHUB | Größe: 0 IPs |
| `pJijesh/incident-response-and-dr-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/NezhaEDRAndroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tradoooo/ambre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shbu/shield-cm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `23hp/immutable-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bydundar/Ulak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asciimoth/ghrepo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hanssoto-cyber/linux-hardening-ids-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pjh555/macos-appstore-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javadominic/new-idps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbkuehn/talos-proxmox-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poaspergillus/soroban-events` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moradiya-neel/securecart-aws-security-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `santenauta/iliad-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DuGengXin/Soft-Router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeoSlayer/pilot-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BPI-SINOVOIP/BPI-R4-OPENWRT-V21.02` | GITHUB | Zu alt: 1038d |
| `kyoto44/openwrt-ax6s` | GITHUB | Zu alt: 675d |
| `ioiotor/mir4-ss` | GITHUB | Zu alt: 2248d |
| `BPI-SINOVOIP/BPI-R4-MT76-OPENWRT-V21.02` | GITHUB | Zu alt: 891d |
| `SakuraFallingMad/OpenWrt_HomeLede_Ownuse` | GITHUB | Zu alt: 1402d |
| `kkstone/Actions-OpenWrt-RAX3000Q` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paniy-little/SWrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BaiqingL/OpenWRT-GL.iNet-Slate-AR750S` | GITHUB | Zu alt: 2251d |
| `Carrjiang/Actions-OpenWrt-R619AC` | GITHUB | Zu alt: 644d |
| `bobotoy/N1-Openwrt-Actions` | GITHUB | Zu alt: 2406d |
| `wukongdaily/ib-overlay` | GITHUB | Zu alt: 509d |
| `wangfeng35/OpenWrt-MT7621-Redmi-AC2100` | GITHUB | Zu alt: 2342d |
| `site-u2023/site-u2023.github.io` | GITHUB | Zu alt: 55d |
| `Eivs/jdcloud_re-cp-03-immortalwrt-24.10` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zane-E/OP-ARM` | GITHUB | Zu alt: 353d |
| `BPI-SINOVOIP/BPI-R64-openwrt` | GITHUB | Zu alt: 1232d |
| `paldier/prplwrt` | GITHUB | Zu alt: 2152d |
| `lanfenglin/OpenWrt-Xiaomi-MINI` | GITHUB | Zu alt: 370d |
| `ymfsing/Cudy_TR3000` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `13179415360/openwrt-mt6990-lg6851f` | GITHUB | Zu alt: 88d |
| `DarkGhostHunter/OpenWRT-NSS-Full` | GITHUB | Zu alt: 356d |
| `Sagit-chu/openwrt-ci` | GITHUB | Zu alt: 79d |
| `wekingchen/Actions-SFT1200` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevinCSDN/Openwrt_Ax1800pro_jdc` | GITHUB | Zu alt: 698d |
| `huilibing/OneCloud` | GITHUB | Zu alt: 2133d |
| `iamNCJ/Openwrt-NanoPi-R2S` | GITHUB | Zu alt: 574d |
| `hingbong/openwrt-r7800` | GITHUB | Zu alt: 2119d |
| `yangchuansheng/Actions-OpenWrt` | GITHUB | Zu alt: 1173d |
| `BPI-SINOVOIP/BPI-R2-OPENWRT-19.07.7` | GITHUB | Zu alt: 2013d |
| `ofmodemsandmen/SourceMaster` | GITHUB | Zu alt: 456d |
| `YoungWilliamZ/OpenWrt-build` | GITHUB | Zu alt: 2125d |
| `Gongzigao/OpenWrt-Actions` | GITHUB | Zu alt: 1930d |
| `w2xg2022/actions4ax18usb` | GITHUB | Zu alt: 1186d |
| `yaya131/RedMi-AX6-NSS` | GITHUB | Zu alt: 729d |
| `melsem/openwrt-19.07.7-spi` | GITHUB | Zu alt: 2019d |
| `393435992/Phicomm-K3-OpenWrt` | GITHUB | Zu alt: 1676d |
| `jh163888/OpenWRT-AC68U` | GITHUB | Zu alt: 2472d |
| `zzzz0317/immortalwrt-xgp-auto-build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Embstar/QCA9531_OpenWrt` | GITHUB | Zu alt: 1761d |
| `naoki66/ImmortalWrt-for-Gemtek-XG2010G` | GITHUB | Zu alt: 79d |
| `bwnqx/openwrt-rax3000m_nand` | GITHUB | Zu alt: 712d |
| `solarflows/AutoWorkFlows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LemonCrab666/Actions-ImmortalWrt_Master` | GITHUB | Zu alt: 714d |
| `Potat0000/OpenWrt` | GITHUB | Zu alt: 1503d |
| `davnozdu/OpenWrt-ax3600` | GITHUB | Zu alt: 1770d |
| `vincentmli/loongfire` | GITHUB | Größe: 0 IPs |
| `rajdeep564/api-gateway-services-wildmind` | GITHUB | Zu alt: 205d |
| `alestanalves/guia-ackercode` | GITHUB | Zu alt: 512d |
| `OISF/suricata-update` | GITHUB | Zu alt: 31d |
| `drego85/HackInBo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JonMurphy/RPZ_add-on` | GITHUB | Zu alt: 273d |
| `siosios/banish` | GITHUB | Zu alt: 501d |
| `dmbs335/the-map` | GITHUB | Zu alt: 105d |
| `armoin2018/ai-ley` | GITHUB | Zu alt: 326d |
| `ding113/surge-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emtee40/hack-in-bo` | GITHUB | Zu alt: 1170d |
| `mtxadmin/ublock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joana-Cabral/CVSS_Prediction` | GITHUB | Zu alt: 897d |
| `cerberus8484/NEXORA-SOC-Prototyp` | GITHUB | Zu alt: 93d |
| `FunwayHQ/project-aegis` | GITHUB | Zu alt: 286d |
| `FH-CrOSSD/crossd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jayden-Lind/LINDS-Ansible` | GITHUB | Größe: 0 IPs |
| `microfiche/distrowatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Seminarclass/gitdev` | GITHUB | Zu alt: 1590d |
| `qdriven/daily-radar` | GITHUB | Zu alt: 1366d |
| `CodyAirey/CVSS_Interpretability` | GITHUB | Zu alt: 291d |
| `BinhPhuongIT/personal-security-checklist` | GITHUB | Zu alt: 257d |
| `ashleyirispuppy143/ashleyirispuppy143.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sonuengineer/system-design` | GITHUB | Zu alt: 165d |
| `gcp-lopo/hacker-news-ai-pages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pgadient/VulnerabilityDBInvestigations` | GITHUB | Zu alt: 2400d |
| `SecurityTapestry-Queen/nvd-cve-api-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanhtoan1196/hiddentreasure` | GITHUB | Zu alt: 2620d |
| `JPMakesStuff/DNSRedirOSS` | GITHUB | Zu alt: 422d |
| `anvaka/map-of-github-data` | GITHUB | Zu alt: 184d |
| `selfhostr/dumbmonit` | GITHUB | Größe: 0 IPs |
| `demetrioboeira/TCC` | GITHUB | Zu alt: 1312d |
| `phreezone/LogSimv2` | GITHUB | Größe: 0 IPs |
| `SakiiR/wordlists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhl123/Airtag-2023` | GITHUB | Zu alt: 668d |
| `santiM86/86NOCConnectorCenter` | GITHUB | IP-Datei 224d alt |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,107 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,766 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,298 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,075 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,199 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,679 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,595 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,394 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,215 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 355 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 860 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `telekom_security_listbot` | GITHUB | 543 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper` | GITHUB | 54,630 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,599 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 118,857 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,846 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,731 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,174 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 498,783 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 174,290 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 78,243 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 331,605 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 248,904 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,516 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,309 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,721 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,967 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 33,362 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,122 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 804 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 158,682 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,914 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 379,184 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,660 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 314,522 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 762 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 594,641 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 7 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 74 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 78 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 82 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `risaro_checkrkn` | GITHUB | 334,449 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 307,417 | 14.0% | 2 | 2026-12-06 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 64,801 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 155,947 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,511 | 48.5% | 1 | 2026-11-29 |
| `imuek_isp_security_advisories` | GITHUB | 998 | 90.8% | 1 | 2026-12-06 |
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
| `cercatrova21_blocklist` | GITHUB | 9,945 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,651 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,749 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,121 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,391 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,104 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 828 | 32.4% | 0 | 2026-11-22 |
| `edanwong_ip_list` | GITHUB | 211 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,807 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,043 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,116 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 538 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,749 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 347 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 39,388 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 54,364 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,127 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,037 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 391,478 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,753 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,511 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | GITHUB | 200 | 72.5% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 141 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,882 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,113 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,047 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,447 | 2.4% | 0 | 2026-12-06 |
| `soc_easi_cti_ipblocklist` | GITHUB | 119,551 | 57.2% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 177,968 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 130 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 856 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,875 | 1.4% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 20:19 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| GitHub Fresh Discovery | 2.2 min |
| GitLab Discovery | 2.6 min |
| Bestehende Feeds refreshen | 4.1 min |
| Code-Treffer | 0.4 min |
| Kandidaten bewerten | 8.5 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,369 |
| 3-Vorfilter | 8,972 |
| 4-Pruefplatz | 1,632 |
| 5-Bewertung | 1,182 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 284 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 254 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 151 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 133 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 87 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 74 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,071 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,805 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 459 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 225 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 169 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 129 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 1,632 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 867 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 133 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 85 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 67 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 7 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 6 |