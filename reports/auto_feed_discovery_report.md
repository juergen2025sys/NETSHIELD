# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 15:45 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 9 |
| Kandidaten gesamt | **11911** |
| davon GitHub (Topics+Code) | **11713** |
| davon GitLab | **198** |
| davon Awesome-Lists | **2431** |
| Tools/Libraries vor Eval gefiltert | **630** |
| davon Hard-Reject (awesome-Liste etc.) | **180** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6075** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **1219** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1212** |
| davon angenommene Repositories | **3** |
| davon abgelehnte Repositories | **1209** |
| Neu angenommene Feed-Dateien | **2** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **125** |
| Abgelehnte Repositories (dieser Run) | **1209** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **127** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182477** |
| SQLite-Refresh-Cache-Hits | **102/125** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **692** |
| Repo zu alt (>30d) | **314** |
| IP-Datei veraltet (>21d, Proxy >5d) | **108** |
| Falsche Größe (<30 / >2,000,000 IPs) | **85** |
| Sonstige | **6** |
| Overlap mit HQ-Feeds zu gering (<20%) | **6** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **2** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `nrotter_hbs_asn` | 156,772 | 27 % | 0.0 % | 0 T | 78,180 | – | ❌ Overlap 27 % < 55 % |
| `ciphercortex_artex_iocs` | 4,875 | 1 % | 0.0 % | 0 T | 245 | – | ❌ Overlap 1 % < 55 % |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `ciphercortex_artex_iocs` | [CipherCortex/artex-iocs](https://github.com/CipherCortex/artex-iocs) | GITHUB | 4,875 | 1.4% | 0.0% | 0 | 🆕 NEU |
| `nrotter_hbs_asn` | [nrotter-hbs/ASN](https://github.com/nrotter-hbs/ASN) | GITHUB | 156,772 | 27.4% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itcmsgr/nftban` | GITHUB | Größe: 0 IPs |
| `steponeerror/ip-radar` | GITHUB | IP-Datei 97d alt |
| `yasirhamza/AndroDR` | GITHUB | IP-Datei 51d alt |
| `helio4k/Bad-IP` | GITHUB | Bekannter Mirror-/Klon-Feed |
| `ctaner/kobi-cti` | GITHUB | IP-Datei 46d alt |
| `hoardcti/c2-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clanto/DNS` | GITHUB | IP-Datei 54d alt |
| `spac3gh0st00/Cybersecurity-Threat-Intelligence-Dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenCTI-Platform/connectors` | GITHUB | IP-Datei 380d alt |
| `Niranjan20061907/ai-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alaz/legitbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `honeydbio/honeydb-python` | GITHUB | IP-Datei 59d alt |
| `SHAdd0WTAka/Zen-Ai-Pentest` | GITHUB | IP-Datei 274d alt |
| `Defensive-Networks/ARTEX_IOC_FEED` | GITHUB | Overlap zu gering: 0.6% |
| `arcjet/arcjet-js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lenny-ts/caddy-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybershujin/Threat-Actors-use-of-Artifical-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UmarFarooqueJi/SafeSignal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NethServer/nethsecurity` | GITHUB | Größe: 0 IPs |
| `amayer1983/docksentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlmasters02/AEGIS-threat-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AffPapa/neantik` | GITHUB | IP-Datei 36d alt |
| `profullstack/threatcrush` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khanh0209q/NextDNS-Config-Set-And-Forget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aiwaf-project/aiwaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-netreport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fr9rx/PackGuard` | GITHUB | IP-Datei 41d alt |
| `Saurav-Kumar-Tripathi01/KittyGuard` | GITHUB | Größe: 0 IPs |
| `djkurlander/knock-knock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xelikhan/threat-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReuxM13/prefixopt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TRXAlpha/ghost-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersheepdog/Adversary-Hunter` | GITHUB | Overlap zu gering: 0.8% |
| `rigspark/rigspark` | GITHUB | IP-Datei 68d alt |
| `deepfield/public-research` | GITHUB | IP-Datei 130d alt |
| `cloudfieldcz/shieldoo-gate` | GITHUB | IP-Datei 247d alt |
| `A3sal0n/FalconGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bert-JanP/Hunting-Queries-Detection-Rules` | GITHUB | IP-Datei 1238d alt |
| `abdulrahim-ramadan/oranovix-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maravento/blackip` | GITHUB | IP-Datei 523d alt |
| `rookiestar28/ComfyUI-OpenClaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mthamil107/prompt-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobyoby/honeypot-blocklist` | GITHUB | Format: 20.4% |
| `SAdvaita/Darkweb_Watchdog_Threat_Intel_Platform` | GITHUB | IP-Datei 27d alt |
| `mthcht/ThreatHunting-Keywords` | GITHUB | IP-Datei 591d alt |
| `pswalia2u/Pentest_Commands` | GITHUB | IP-Datei 1167d alt |
| `thenudasahas2008/sentinel-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HuffmanMainNode/OIF-Cyber-Intelligence` | GITHUB | Größe: 0 IPs |
| `archit7-beep/URBANTIS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadhumithraaTS/adaptive-zero-day-honeypot` | GITHUB | IP-Datei 24d alt |
| `helixmap/sigwood` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SwagataGhosh7/TrustGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbrahy/nexguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reza-mohammadvand/Chat_Bot` | GITHUB | Zu alt: 437d |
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
| `cwbae10-purdue/CTI-EACL24` | GITHUB | Zu alt: 964d |
| `JPCERTCC/Contagious-Interview-IoCs` | GITHUB | Overlap zu gering: 0.0% |
| `Falsimane/collecting-cti-sources` | GITHUB | Zu alt: 33d |
| `jianghua-888/haochen-blacklist` | GITHUB | Größe: 0 IPs |
| `alpha9295/ips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corruptnova/Unbound-DNS-Module` | GITHUB | Größe: 1 IPs |
| `PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector` | GITHUB | Größe: 1 IPs |
| `PistachioTaro/hagezi-blocklists-yaml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaximeWewer/HeimdallBlocklists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `MaximeWewer/HeimdallBlocklists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `MaximeWewer/HeimdallBlocklists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `andlsac/pf-tui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RicardoForigua264/IoC-TIR-Securix` | GITHUB | IP-Datei 333d alt |
| `socwexler/IOCs_SIEM` | GITHUB | IP-Datei 332d alt |
| `iplocate/free-proxy-list` | GITHUB | Proxy-Spiegel: 98.7% schon bekannt (max. 95%) |
| `OktayAlver/siberkapan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bratislav013666/bodycam-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `testcompupa-sketch/avast-premium-security-fadalan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GustavoBaranda/chatflow-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/patterns` | GITHUB | Größe: 0 IPs |
| `maglane-io/maglane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prophecy1345/termchat` | GITHUB | Größe: 0 IPs |
| `nottra-dev/whatsapp-digital-secretary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meSingh/polinrider-scanner` | GITHUB | IP-Datei 56d alt |
| `jin-ting2520/proxy-pool-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `murk-security/murk-seal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilanoh/cve-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eshin087/gcdRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Altonomega/NexoShield` | GITHUB | IP-Datei 39d alt |
| `lalipa2003-arch/YourFavoriteProxies` | GITHUB | IP-Datei 12d alt |
| `Asayed36/trading-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/PwnCamera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jejex0/tld-abuse-intel` | GITHUB | Größe: 0 IPs |
| `ProfeLionel/cyberwatch-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axonwall/axonwall` | GITHUB | Größe: 0 IPs |
| `JanuszPelc/my-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fuyuki0/unlimitedpipe-feeds` | GITHUB | Größe: 0 IPs |
| `jiripeterka-hub/signature-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abddell-web/soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harperaa/ai-cyber-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `L4zyK0ala/Cat-Egory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ice0306-arch/turnstile-breeze-php` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulchandra2004/ArcP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ismailaydemiriu/lomp` | GITHUB | IP-Datei 44d alt |
| `NovixProxy/Free-Telegram-Proxy-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Segurium/segurium-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dejonck/Dark-Abyss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chadmark/IoC-Feeds` | GITHUB | IP-Datei 37d alt |
| `cdragotta/cyber-attack-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/edh-bad-bots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `London44380/Phpverse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `London44380/Theday` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `London44380/Phppoint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Moustafa-Abdelmaksoud/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saurabhharshit/JalSetu-Disaster-Management-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sardrji/HTB-Threat-Hunting-DNS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CipherCortex/artex-iocs` | GITHUB | Identischer Inhalt wie ciphercortex_artex_iocs |
| `NghiaBT71/asn-shield-policy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pratham-1002-adg/fmhy-blocklists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Master-creox/scamshield-global` | GITHUB | IP-Datei 44d alt |
| `shambhushekharsinha-engg/redline-rogues` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maksimlevchenko329-creator/Aviv-Astra-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucaskeven5700-coder/Sants-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eleco/feed-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xAnbu/AI-Gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `esutwo/EdTechBlockFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/nhrrob-secure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/nullstate-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nithin07v/SOC-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sourabh7078/Splunk-SOC-Analyst-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobmentalconstruct/_ScreepsBRAIN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carbon-evolution/THOTH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JAReyes86/stalker-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `casdr/thinksmart-view-kiosk` | GITHUB | Größe: 0 IPs |
| `Clevis22/cowrie-honeypot-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snavorious/newgrounds-grab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CherrugDeveloper/omniroute-bandit-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shitoxq/SOC-Threat-feeds-News` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ds230307/MDC-AI-PROJECT-Cyber-Threat-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chiller89/cp-ioc-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhangglnuo-art/allswap-crypto-ioc-feed` | GITHUB | Größe: 0 IPs |
| `mdoh80/threat-intel-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Danish26-dev/Milkchain-asynhack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mykytovych/ftp-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rpun3889/phishing-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayush-prajapati27/tracehawk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ixs/xo-server-auth-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evanstog/Cybersecurity-SOC-Labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kataevartem-art/telegram-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baaltazar25/feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ellebeamazing/crawler-agent-signatures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shenlooook/Vigilant-Sentinel-Android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `puperkarl9-rgb/asn-ombudsman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RushiG85/Malicious_URL_Detection_System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lakshsharma968-coder/cyberguard-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boscolam/SecurityNewWeb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arc-depth/arc-depth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Medina-Telemetry-Systems/detections-public` | GITHUB | Größe: 0 IPs |
| `nognight/issue-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taniya-m11/Autonomous-Cyber-Threat-Detection-and-Mitigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alkern-Security/Alkern-NET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hymzh945-hash/inboxready` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wiltzsu/platform` | GITHUB | Größe: 0 IPs |
| `vanquisherladyjump/vanquisherladyjump.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netwrkspider/malwareSample` | GITHUB | Zu alt: 285d |
| `WiredPulse/BlueSpectrum` | GITHUB | Zu alt: 3624d |
| `mtnmunuklu/alterix` | GITHUB | Zu alt: 679d |
| `mchyasn/Cybersecurity-Home-Lab` | GITHUB | Zu alt: 512d |
| `Qc-TX/node_detection` | GITHUB | Zu alt: 1109d |
| `raffaeledf9/ReHY320` | GITHUB | IP-Datei 35d alt |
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
| `EFI-Demo/Endpoint-Forecasting-and-Interpreting` | GITHUB | Zu alt: 1208d |
| `SourceCodeBackup/exploits-backup` | GITHUB | Zu alt: 2139d |
| `fleamyth/ML_Robocal` | GITHUB | Zu alt: 33d |
| `usamaahmedsh/synthetic-data-langchain-rag` | GITHUB | Zu alt: 357d |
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
| `otakutyrant/dotfiles` | GITHUB | Größe: 0 IPs |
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
| `go-satan/laravel-risk-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `victornife/jul` | GITHUB | IP-Datei 42d alt |
| `therealnagia/twitchbanfromlist` | GITHUB | Zu alt: 1724d |
| `jcstryker/eldewrito-maps` | GITHUB | Zu alt: 993d |
| `Dentora/MiniGameSeverFiles` | GITHUB | Zu alt: 3127d |
| `daggerok/Fidelity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `MobSF/Mobile-Security-Framework-MobSF` | GITHUB | IP-Datei 4106d alt |
| `Finaris/6857-malware-analysis` | GITHUB | Zu alt: 2407d |
| `grayddq/GScan` | GITHUB | Zu alt: 1582d |
| `wpsec/Emergency-response-notes` | GITHUB | Zu alt: 1151d |
| `eyalmazuz/ThreatIntelligenceCorpus` | GITHUB | Zu alt: 2807d |
| `Mingcharun/Linux_safescan` | GITHUB | Zu alt: 254d |
| `MJ12358/dnsbl-ipbl-archive` | GITHUB | Zu alt: 706d |
| `JustF0rWork/malware` | GITHUB | Zu alt: 3981d |
| `baibaic1/Emergency-response-toolset` | GITHUB | Zu alt: 1060d |
| `uni-tue-kn/MalFIX` | GITHUB | Zu alt: 622d |
| `DFrZ9K4RRay/EmergencyRocketPackage` | GITHUB | Zu alt: 1462d |
| `Fadouse/clash-threat-intel` | GITHUB | Overlap zu gering: 0.0% |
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
| `Hackillinois2k18/FyveBot` | GITHUB | Zu alt: 3202d |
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
| `moritz-poth/CineMosaic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beliveedits/silence-cutter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajlivee/End-point-detection-and-Response-` | GITHUB | Zu alt: 161d |
| `Parthprogramming/Deep-Packet_Inspection` | GITHUB | Zu alt: 237d |
| `VictorHJesusSantiago/PerSourceAntivirus` | GITHUB | Zu alt: 90d |
| `Ununp3ntium115/AbuseBlacklist` | GITHUB | Zu alt: 45d |
| `NDY-A/malware-egress-blocklist` | GITHUB | Größe: 0 IPs |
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
| `blueteamvillage/Project-Obsidian-DC30` | GITHUB | Zu alt: 928d |
| `nox-project/nox-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AccentuSoft/LinkScope_Client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomsec8/IntelHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misiektoja/psn_monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sherlock-project/sherlock` | GITHUB | IP-Datei 626d alt |
| `misiektoja/xbox_monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alaa-abdulridha/SerpScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmusser01/Infosec_Reference` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XD-MHLOO/facebook-gql-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s0md3v/Photon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heldersepu/gmapcatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thewhiteh4t/nexfil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misiektoja/spotify_profile_monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neo23x0/Raccine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SekoiaLab/Fastir_Collector_Linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitre/caldera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vitaly-kamluk/bitscout` | GITHUB | IP-Datei 1461d alt |
| `SecurityBrewery/catalyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `libyal/winreg-kb` | GITHUB | IP-Datei 1506d alt |
| `rastrea2r/rastrea2r` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwielgoszewski/doorman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dfir-iris/iris-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radareorg/radare2` | GITHUB | IP-Datei 360d alt |
| `MagnetForensics/dumpit-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NextronSystems/APTSimulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guardsight/gsvsoc_cirt-playbook-battle-cards` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rough007/CCF-VM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OTRF/ThreatHunter-Playbook` | GITHUB | IP-Datei 1545d alt |
| `endgameinc/RTA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sandialabs/scot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForensicArtifacts/artifacts-kb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `forensicanalysis/artifactcollector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ralphje/imagemounter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SekoiaLab/Fastir_Collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utkarshsingh23-byte/iot-anomaly-detection-rag` | GITHUB | IP-Datei 14d alt |
| `youlizhao/llm-akg` | GITHUB | Zu alt: 549d |
| `adamrpah/CSSMA` | GITHUB | Zu alt: 312d |
| `mariusv/Gray-Hacker-and-PenTesting` | GITHUB | Zu alt: 1657d |
| `chamanthmvs/Phishing-Website-Detection` | GITHUB | IP-Datei 28d alt |
| `sequenceanalysis/sequenceanalysis.github.io` | GITHUB | Zu alt: 2160d |
| `eyalmazuz/AttackAttributionDataset` | GITHUB | Zu alt: 2807d |
| `epfl-ada/ada-2024-project-leszinzinsdelespace` | GITHUB | Zu alt: 716d |
| `adanna-techie/Capstone-project` | GITHUB | Zu alt: 46d |
| `nandovieira-ai/watsonx-orchestrate-agents` | GITHUB | Zu alt: 175d |
| `adanna-techie/Capstone_Project_2` | GITHUB | Zu alt: 45d |
| `slegga-archive/imap-spam-filter` | GITHUB | Zu alt: 173d |
| `Prureddy/Phishing-websites-detection-using-ML` | GITHUB | Zu alt: 556d |
| `epfl-ada/ada-2023-project-amonavis` | GITHUB | Zu alt: 1080d |
| `ViniciusCostaGrillo/-Phishing-Analysis` | GITHUB | Zu alt: 129d |
| `Dood3/tools` | GITHUB | Zu alt: 798d |
| `iRobot42/Deitels-Cpp-10e` | GITHUB | Zu alt: 800d |
| `YuvalSchwartz/llm-cloud-hunter` | GITHUB | Zu alt: 657d |
| `HKUST-Franky/MSBD5008_Social_Computing` | GITHUB | Zu alt: 581d |
| `isarmadfarooq/YoungDevInterns_Cyber-Security_Tasks` | GITHUB | Zu alt: 810d |
| `shepherd-06/Pentesting-Toolkit` | GITHUB | Zu alt: 2321d |
| `RK23-g/FUTURE_CS_02` | GITHUB | Zu alt: 151d |
| `Jeevitha-B-S/phishing-url-detector` | GITHUB | Zu alt: 306d |
| `KaranSingh-36/Semantic-Document-Search-Engine` | GITHUB | Zu alt: 37d |
| `epfl-ada/ada-2024-project-adaventure` | GITHUB | Zu alt: 454d |
| `spratikd/security-operations-toolkit` | GITHUB | Zu alt: 240d |
| `jahanvigarg238/PhishGuardAI` | GITHUB | Zu alt: 103d |
| `DevshriDole/Security-Concepts` | GITHUB | Zu alt: 527d |
| `inp2/Samples-DSSec` | GITHUB | Zu alt: 2584d |
| `SophiaHan6/BigData` | GITHUB | Zu alt: 2887d |
| `Berkkucukk/Etik-Hacker` | GITHUB | Zu alt: 1943d |
| `rjrosario-pixel/Phishing-Plugin` | GITHUB | Zu alt: 529d |
| `Reflex18/Level-effect-CTF` | GITHUB | Zu alt: 860d |
| `NecmiKural/oblivious-decision-tables-mdl` | GITHUB | Größe: 0 IPs |
| `avinashtechlvr/Phishing_Websites_Detection_with_Flask_Ui` | GITHUB | Zu alt: 1091d |
| `pathakabhi24/Website-Phishing-Detection` | GITHUB | Zu alt: 2282d |
| `AlejandroDart/phishing-url-classifier` | GITHUB | IP-Datei 106d alt |
| `inp2/Security-Plus-Data-Science` | GITHUB | Zu alt: 842d |
| `PaloAltoNetworks/Indicators` | GITHUB | Zu alt: 229d |
| `ncaq/uBlacklistRule` | GITHUB | IP-Datei 173d alt |
| `anthonyestevam/HACKING` | GITHUB | Zu alt: 731d |
| `xyz2159/zack` | GITHUB | Zu alt: 726d |
| `0xKoda/ioc-public` | GITHUB | Zu alt: 809d |
| `tales1982/PYTHON` | GITHUB | Zu alt: 56d |
| `cmdncontrol/Level-Effect-Cyber-Defense-CTF` | GITHUB | Zu alt: 851d |
| `dinhquanglam26082004/SOC-AI` | GITHUB | Größe: 0 IPs |
| `Hikaru67/url-phishing-checking` | GITHUB | Zu alt: 1616d |
| `Farru049/phishing-detection` | GITHUB | Zu alt: 1241d |
| `BVRITH-IT/2016BatchMajorProjects` | GITHUB | Zu alt: 2384d |
| `SHARVIND08/URL-link-Scanner` | GITHUB | Zu alt: 1097d |
| `Shubham-Kelkar/Detecting-phishing-websites-using-ML` | GITHUB | Zu alt: 702d |
| `00112244/Phishin_URL_detection` | GITHUB | Zu alt: 872d |
| `gryter/plentyofphish` | GITHUB | Zu alt: 1176d |
| `jimwangzx/anti-phishing` | GITHUB | Zu alt: 1353d |
| `luckenzy/Indesejaveis` | GITHUB | Zu alt: 54d |
| `adityamishra-71/Anonymity-and-Confidentiality-in-Website-using-ML` | GITHUB | Zu alt: 556d |
| `ShinyPolar/INF1002-LAB-P11-4` | GITHUB | Zu alt: 390d |
| `zgzhong/Abandon` | GITHUB | Zu alt: 3059d |
| `TJcoderman/phishing_detection` | GITHUB | Zu alt: 552d |
| `Whitebl00d/Phishing-Website-Detection` | GITHUB | Zu alt: 1179d |
| `MZAGY99/Sofware-Tools` | GITHUB | Zu alt: 1583d |
| `RS3921/AI-Driven-Pre-Transaction-Fraud-Risk-Warning-System-for-UPI-and-Digital-Payments` | GITHUB | IP-Datei 31d alt |
| `Phishing-Database/checksums` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rjrosario-pixel/Capstone-2` | GITHUB | Zu alt: 503d |
| `jaegeral/osint-timelines` | GITHUB | Zu alt: 1264d |
| `uptycslabs/threatbooks` | GITHUB | Zu alt: 1915d |
| `Pavankhadar0412/phishing_attack` | GITHUB | Zu alt: 168d |
| `BharadwajMittapelli/PAD-ai` | GITHUB | Zu alt: 175d |
| `venkavya/Spear_Phishing_Detection_System` | GITHUB | Zu alt: 619d |
| `Alex-2302/dfir-dataset` | GITHUB | Zu alt: 171d |
| `mallapalligagana/cyberchatbot` | GITHUB | Zu alt: 47d |
| `FibrinLab/Data-Collection-and-Analytics-Bounty` | GITHUB | Zu alt: 1530d |
| `Yamakai319/nhk2027_robomas_template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Minhver/MiniPay-Secure-Coding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DharunS360/cybersec-portfolio` | GITHUB | Größe: 5 IPs |
| `Behramm10/Automated-VAPT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `culish/horra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itzlucifa/itzlucifa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrandyt/AndySDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zahirah1766/Lab-4--VA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `angch/gogcbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JebetrexxMC/wagu` | GITHUB | Größe: 0 IPs |
| `jebrandao/cybermap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thesithunyein/owed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `srishti-portfolio/ai-scam-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LostRunes/ora-tray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `20chuangge/lamplit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marketscanner247/crypto-grabber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Qinjiasu/tape-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DRATRI123/openalgo` | GITHUB | Größe: 0 IPs |
| `mariaaesopou/smarthelix-hackathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZenoWangzy/zenoforge` | GITHUB | Größe: 0 IPs |
| `etyloppihacilem/qrprotec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ngoubier/StepSeq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HarshalKudale/ContactMeForReal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JosiahAlanLee/Leviathan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shoaib2000857/sleeper-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `midnightcomms/app-brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tailapps/cards` | GITHUB | Größe: 0 IPs |
| `nataliastachowiak-bit/Cirural-Sanierung` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devsoniclk/hndl-fair` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devonflap/RYNOSCAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devilcg/goggles2-android-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `C360Studio/ateam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gonshell/dsh-memory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BushidoCyb3r/Mordecai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lu-dos/veille-logement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `panoramicdata/Intruder.Api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nordicnode/freebuff-changelog` | GITHUB | IP-Datei 65d alt |
| `srujansushma8-glitch/CallShield-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hphuowc/KMAHub-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `werklade/werkterm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sureshmagnolia/rgcbreconnect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nazarbaevmaksat76-bit/chinara-style.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ora/ax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtklein/expertbook-tweaks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sorushikesh/agentic-ai-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balaji-sivasakthi/curated-mac-apps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LightspeedDMS/git-secret-guard` | GITHUB | Größe: 1 IPs |
| `meSingh/polinrider-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zkf0587-lgtm/mint-radar` | GITHUB | IP-Datei 34d alt |
| `alaaabukhamseen/kindleos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `London44380/Webverse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adilhusain01/spotcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kanakagarwal0901/Async-Hackathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyasmanav/snh26-trustchain-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wvjaganath/HomeBaseDesktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DoctorMozg/mozg-ai-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NigrumH0do/VeriNIT` | GITHUB | Größe: 0 IPs |
| `MauriceIsrael/archinex` | GITHUB | Größe: 0 IPs |
| `CoderSanket24/AI-Query-Optimiser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bredouan06400-jpg/heures-de-priere` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Supa-Media/context` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SohomMukherjee09/RetailMindAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mayflower/wortlaut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radiamahbub/radia-mahbub-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schmyga/samsung` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Code-Pause-Inc/QuackXide` | GITHUB | Größe: 0 IPs |
| `crisnct/medicina-naturista` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swatiicfai/ai-scam-shield-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sternnick/homelab-iac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coralwound/Desk_Narrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rjdunlap/neo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aakashsiwach/oss-contributor-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ALAGURAMANATHANR/Sitelens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShatteredSovereign/sovereign-mcp-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HuddleScope/huddlescope.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xalalau/sandboxd-fastmcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cti97/b10coincom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harisudhan7889/software-factory` | GITHUB | Größe: 0 IPs |
| `evanwongyf/projecthypeman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `recrof/ESP32S3_PrintServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernandogarzaaa/HERON-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markflax/CyberRR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshknnd1982/visionclaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hullashoo6/goldenfinger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaeldev55/NexChess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muyiwaomosa/crevant-prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1823774778/meshzw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshtrivedi064-tech/IOT-SECURITY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fancychleb615/Freeraria-pages` | GITHUB | Größe: 0 IPs |
| `YasinzHyper/schemafit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yubrajpajiyarnp/clothing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ViviDynamics/coordinare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `limonhassan606/pms-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gsoultan/caduceus` | GITHUB | Größe: 0 IPs |
| `donfuldauer/kilohertz-pinball` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SmartiLabIt/Mantis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `project-geas/wildside` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StellarStoic/woopod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Einse1/dsh-purge-fork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tar-ive/ML_Newgrad_2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArunkumarEkambaram/EquityScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rfontijn/moneyfast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmmarBasha2011/apl-guard_core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t0x0/w1700k` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isaev4lex/antigravity-chrome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ACESVAGE/ACESVAGE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grezoo/AI_delta-p42` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `A-Alsaffaf/SecureDeploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wetsand24/Browser_Privacy_Test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apettey/tripwire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PavitranVC/SEM-6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Keremozdemirra/news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AS76/SiteAssistant` | GITHUB | Größe: 0 IPs |
| `michaellomran-creator/NORAM-Digital-Solutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Musa-Gondal/Advgenai-pa4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s4mur4i/security-model` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dadou6942/grimoire-vitrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HussainAhammad294/Scam-Radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctsquire/uk-post-quantum-readiness-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veldra-opensource/veldra-mesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cxmpcts/ABA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashwanidwivedi356/Ai-knowledge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mukul-srv/zubaan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fatimazahraeslimani/lookia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StephenBooysen/kraalco-coza` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bladeplayz4996/NEXUS_v5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amphoralabs/amphora` | GITHUB | IP-Datei 88d alt |
| `andr-235/FamilySpace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ravichauhanindaipur-commits/rohit-clinic-digital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chinaneedM/stoneage-rebuild` | GITHUB | IP-Datei 57d alt |
| `KaustubhaKarthik-cloud/Ghost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `London44380/SecretFind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shiyuanzheng/gemini-win-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RightWayAI-Inc/Polaris-Mist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbeeswax/software-factory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexandrerodenas/a2a-broker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stoopids/fantasy-bball` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AttackOP123/agent-permission-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dake69/juniboot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohedwa1234-rgb/ai-code-security-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vatanifardin/vatanitech.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeevakumarr48/Beacon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ethan-cat-a/NEMESIS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChaitanyaGidwani/Karma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webdevphaurionsolar-admin/PASTI-CONFE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garag0l/garag0l` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `orrery-node/orrery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NareshMaddela021/NM7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ANTIKRA/UMCIHCS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrkark/Course_Project_Zinis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjunger/ham-operator-toolbox` | GITHUB | Größe: 0 IPs |
| `wadeck-app/machine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subashjaganathan/vehicle-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NexKernelSecurity/NexWarden` | GITHUB | Größe: 0 IPs |
| `Snumsi/musicplayer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `605988871/id7-apps-cn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `synchopate/llama-modchip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-mcp-oauth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `varun3264-pardeshi/yashpardeshi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `victrvondoom/QNX-TWIG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidJKTofan/cf-ai-agentic-secops-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Plantatsrophe/Plantmatics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `napoleecrypt-commits/bodyguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sourav81R/campus-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `takashi728/remnawave-panel-caddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `purunep/Stock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m4xkyy/Penetration-Testing-Metasploitable3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheMightyYoyo/nEditorCoop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Syed-Murtaza-Ali/Digital-Hisaab-Kitaab-DHK-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Felix-Dcc/verifygh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RudranshG07/some` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbiederman18-ops/TKSim` | GITHUB | Größe: 0 IPs |
| `DataVallis/pet-prep-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dafeiyu-muse/SonicRoute-Changelog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vx4500/eo-sevel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `celikfana-lab/anubis-solver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mazeduladmin/solinsys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abd-rahmen/scamless` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GoboVR/echo-show-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikjbi/nervus` | GITHUB | IP-Datei 6d alt |
| `AleonSC/Top-down-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Matantalmid/pico-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afterburn25/Adult_Core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dharshini181/veritrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vdchen/DjangoAir-ERP-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smartdoc-project/smartdoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VikasPatel22/VikasPatel22` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProWeb365Firm/CartridgeExchangeMN.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexisPac0/Tracewarden` | GITHUB | Größe: 0 IPs |
| `rubenlopes22/Ps4-hen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sss123next/llm-tool-calling-sandbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PatzzZ6655/oro-services` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakubwichnera87-byte/SpoolPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Suzikira/ASSIGNMENT-03-TRENDS-IN-SOFTWARE-ENGINEERING-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AeroBeat-Workouts/aerobeat-bsgen-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danil-mokoena/FatePilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eyupio/reet.sh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexalxandrov/NETRA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmmarBasha2011/apl-transmission_rpc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tjdawgy/Extinction-Event` | GITHUB | Größe: 0 IPs |
| `kevinelong/local-llm-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyber-winner/generalist-gaming-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PimenovV/viktr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArmadaOS-Freedom/armadaos-freedom` | GITHUB | IP-Datei 30d alt |
| `lyraei/jaran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seanrobertwright/Quay-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nonameolsson/nightjar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gamora35/nova-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Miss-G54/gguf-supply-chain-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `holdmysocks/SixNG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Remix-Media/Ether-Remix` | GITHUB | IP-Datei 27d alt |
| `imtiaz2207015/Network_Intrusion_detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iskandarnorazli/Awanfs` | GITHUB | Größe: 0 IPs |
| `sakib69-web/QRNest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bpwhite/crvscience-sar-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Unborne-Fetus/Crackshot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RoyalRockinApps/khroyals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Asif1405/huurbaken-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thekannen/cartouche-mods` | GITHUB | Größe: 0 IPs |
| `kyvo-app/kyvo-app.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LceAn/tailnet-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MbarkyLyna/secure-agentic-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shantanudhole7/RestApiFramework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TonioW-hub/projet_final` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Investorquab/Oneseat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `platfarmai/demos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Darshil-Oswal/android-nonroot-ram-optimizer` | GITHUB | Größe: 0 IPs |
| `thientranhung/astragentic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `platfarmai/platfarm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sanskriti2371/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Imagiyy/qnxStand-In--Virtual-QNX-8.0-Device-Replay---Fault-Injection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soumikbaksi18/AxionWallet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TugraKarademir/assetment` | GITHUB | IP-Datei 24d alt |
| `CloudNative-urfu/dvarp-lab` | GITHUB | Größe: 0 IPs |
| `MyckasP/agent-permit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RyouDYFZ/RecognizeMe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Phillip-England/englandsoftware.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prabhat-shw/networth-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beyond-repair/informational-flux-identity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxim91136/cyberlage.org` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kejun/ai-agent-glossary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Drag-GameStudio/immersa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishi-shah/dailybugbounties` | GITHUB | IP-Datei 24d alt |
| `Anders0nlima/recomendacao_de_musicas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arunimshukla/ai-security-job-alert-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mulosbron/AssetShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArpanMaheshwari144/Prep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vxxqv/openomicsbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jerinsaji299-coder/Fraud-campaign-detection` | GITHUB | Größe: 0 IPs |
| `jingoworld/trek-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naev/naev` | GITHUB | IP-Datei 144d alt |
| `nickdotname/ugc-factory` | GITHUB | Größe: 0 IPs |
| `harshsinghh754/CareerX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shuba666/web-security-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yousifaldousari/CODED-Capstone-Huddle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hessaalbugmi2/dfir-study-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dimassaa/durak-information-value` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bleiglanz/ghostframe` | GITHUB | Größe: 0 IPs |
| `qbrahym02-cmyk/siryan-release` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityasharma1307/pqmigrate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bamchoh/tsukuraku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pgpbase/kbfs-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `o15david/kc-tech-radio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7onez/cinematic-slides` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `curtismu7/privilege-model-fallback-LAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WARRIORXR/smartcare-hospital-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lumieregiurare-ops/newsites` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `namrata935/ai-cyber-cctv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `otomatty/stella` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lams94/gestion_sweet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QDHShamiro/Wisply` | GITHUB | Größe: 0 IPs |
| `lucass1108/ransomware-keylogger-defesa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LikemDzokoto/curator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hkopenclaw/headuck-patches` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhishekverma1996/azure-modular-vm-lb-bastion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edunelsonit/nelsonict-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thegrizzlyjs/ThreatMap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarakplaystore/cex_p2p_price_radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhavitanand/bhavitanand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kiyan12121/orion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaykk99/termux-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p12-medi-unofficial/competitorpulse-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sireenkhemesh1985-coder/spanish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raouf2ouf/insurable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kyle868-LEGIATHINH/cyberlens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev-learner-supreme/kith` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khangtruong-ui/enveda-casmi-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anandbap/bapltd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lastingchild/spark-ernie55` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dreamkinRU/drmAIcu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jhaspider/FixWise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codecoradev/tole` | GITHUB | Größe: 0 IPs |
| `CryLegende/SHFastTournament` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nileshsri2022/orielly-books-reading-order` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evhg/padel-matchup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DonyEAntony/jubileeliturgy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `water-bear86/quantum-flybrain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XidT01/Solana-Trading-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nathan-Trust/healtheplanet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirklin/skyward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RabiatuMohammed/RabiatuMohammed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Furqan131/TriageBench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atharvachauhan25/trueworth-solana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deliciousmonster/developercrew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4RIVX/TRUSTLENS-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alphallinkx/Atomy-Bangladesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deliciousmonster/employmentcrew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `storytold/filmcraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zxwmwmwm/LogLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AleksaCvele/WoW_RestedXP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asusvivobook176-svg/AI-Scam-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aisecnomad/Nexus-TatarusGate` | GITHUB | Größe: 0 IPs |
| `Amer0049/sleuthrecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamshekhark/ScamSheild` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yousefkhaled2005/yousefkhaled2005` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n1cebot/tryhackme-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Star0x00/router-bootc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cq61tech/EmojiHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NipunDhawan2009/Cyber-Trident-ST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BiNeurale/BiNeurale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vobank/claude-code-autopilot` | GITHUB | Größe: 0 IPs |
| `iahmadezzat/sfdesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m-yusufuysal/x402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lieranderl/seedpipe` | GITHUB | Größe: 0 IPs |
| `Randec123/smart-money-terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deliciousmonster/crewkit` | GITHUB | Größe: 0 IPs |
| `ccfwwm/sub2api-private` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neuralstack-hub/Bank-Marketing-Analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mozufu/pirc` | GITHUB | Größe: 0 IPs |
| `ada462790-beep/Bobcine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nurunnobejisan/BanglaTau` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ClawStackStudios/ShellGuard-Extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Onwcan/DireWolf` | GITHUB | Größe: 0 IPs |
| `madhuneash/personal-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atravis817/matchlatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benhizia/scry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarvan-2187/homingo-llm-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manojxshrestha/swarmrecon` | GITHUB | IP-Datei 45d alt |
| `VGPS/aihealthcare-showcase` | GITHUB | IP-Datei 88d alt |
| `darkautism/pc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelkarimDouadjia/HABS_Hackaton_2026_HKE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gke0op/metalbar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6718divyayadav/Meet_the_storms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sabbaghpierre/pi-config` | GITHUB | Größe: 0 IPs |
| `fotografm/reticulum-cyberdeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fotografm/pi4-openwebrx-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaushalkrishnax/flexiyo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Playback71/homelab-dashboard-starter-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anna-SAP/TubeMuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ItsParthPinjarkar/RANSOMWARE-ALERT-AUTOVAULT-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaleksandar/Sub-Etha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rwang2022/called-it` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kurdo-Hamad/Treteone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OjusSinghal/learn-music` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amiraq1/nodaroo-telegram-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PopovVA/plainbtc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fkula5/ref-clips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abhilashsinghm/my_profile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aditya-Deshwal23/GrayBench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parthpatil1234p-svg/parthpatil1234p-svg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spasysol/solana-dd-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lstoll/networkrelayprovisioner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Technoetic/semantic-crosscheck` | GITHUB | Größe: 0 IPs |
| `Sargeist/zalohomat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jrddunbr/trainmod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brindiwankorpg/Brindiwanko` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kerollosmm/church-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cr3pt/DNS-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajit-k-sahu/FraudGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TanushRaina/Scam_lens_03` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nmaster2042/OpenSpyServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabrieleviolait/starfront-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aquarius06290-ux/tuan-anh-skill-du-lich` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hulm0408/test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sushrut-B/nexus-pay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliaydemir/nfa-src` | GITHUB | Größe: 0 IPs |
| `ksusonic/dns-hostlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mysmo87/fire-arson-intelligence-navigator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msorenss/mbl` | GITHUB | Größe: 0 IPs |
| `hillnguyen528/reconpilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arjunkahar02111-alt/api-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stokacc989-lang/patchpilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mr-Hacker-2/Viora-auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `indocanadian416/CyberDetect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sourabhtilawat-jpg/Warship-command` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tidesift/hypercurl` | GITHUB | Größe: 0 IPs |
| `exploreidr-id/exploreidr-id` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KelvinNgeno/KelvinNgeno` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoravarSinghPunia/arkanine-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtsai1120/Flagged-FTEC-Protocol-Verifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i-zyk/zyk-aws-admin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanjeev0276/End-to-End-Hybrid-IAM-From-HR-to-Governance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THEabhikmaitra/bms-seo-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vesam918/clearblock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BesthaMahesh/Cybershield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ai-governance-curriculum/ai-privacy-engineer-learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fianajzah-ui/ut-sweet-device` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3gol1ft/DevSecOps-Truiteur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nattsu39/luci-app-aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HephzibahBehulahHQ/AdigunControl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naadaa87/rulerule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `komalpreet25/reconnaissance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mugabiBenjamin/installer` | GITHUB | Größe: 0 IPs |
| `PhelanDev/DUCK_MINI_TRAINING` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kaizoookak/techtitans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AntOne147C/YokaiWatch1-Archipelago` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephenfederico1/kopaGrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gaurav-singh2525/earlybird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clarion-app/plaid-integration-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dimondb1/cardthing` | GITHUB | IP-Datei 45d alt |
| `Alkur123/bastion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nabbisen/mimlys` | GITHUB | Größe: 0 IPs |
| `karthikbalaji1111-wq/Adaptive-API-Tarpit-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axstiz/Java-kinetics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `etleba/skills-for-motion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhanrajpimple/bulk_email_marketing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BOCALTD/Housy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThiagoBorzaquel/tech-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pankajkumar8709/hckprs-ps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ameritusweb/gerundelle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onewaytek/owt-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apishahin/hibav2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajaykr0905/ai-journey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Voltac209/Revio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abawer/auto-gw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmediatech/sekhmet-dist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cujud/methics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gavin-ali/d3-edge-mlx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmediatech/ostium-dist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmediatech/aegis-dist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewlimcj/canlinkmeh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alikoudar/network-intrusion-detection` | GITHUB | Größe: 0 IPs |
| `Omar-tamerr/Omar-tamerr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GlennLab/LlamaDesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iltruma/nebula-nix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zahran-kstkn/Urlchecker1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amarluqman/TRYHACKME-ROOTME-WALKTHROUGH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adish98/elisraTest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kittxoxo/Dear-Christmas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wtembundit/Turnover` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khaneilcampbell/khaneilcampbell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anishgoyal0603/ulterior` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ar4ft/dashboard-videos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Airtons18/python-appsec-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darshanpvt007-afk/deceptinet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wormholesystems/wormholesystems` | GITHUB | IP-Datei 39d alt |
| `omacom/owe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rachna-cyber18/Veylix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahya-looop/madina-scale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zazzcode/zazzles` | GITHUB | IP-Datei 11d alt |
| `brogrizzly/archon-llm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eclipse-Intelligence/orbit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sharath-B-7/Sharath-B-7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Saravanan2005real/identity-verify-mvp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `refan-edli/refan-edli.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mithukosuri-star/websitecode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ILIV007/Prime-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WishsmithAI/wishsmith-arcade` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erbolka25/api-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jfb3rg/Ingress-Atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SoarinSkySagar/hatchery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omoissy/agent-safeguard-runtime` | GITHUB | Größe: 0 IPs |
| `homelab-next/CASE` | GITHUB | Größe: 0 IPs |
| `aayush-as69/FlowForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pwyde/home-ops` | GITHUB | Größe: 0 IPs |
| `parv55555/EdgeGuard-AI` | GITHUB | IP-Datei 56d alt |
| `CambellJSmith/Oddity-Box-Trailer` | GITHUB | Größe: 0 IPs |
| `Intensive-Desire08/KAIROS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `szorfein/ellyx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UniteGateway/collobiz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manupadmanabhag/capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tivrin/global-remote-jobs-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justaFate/WISE-ML-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `louissarvin/fiduciary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yannicschuller/flowplan-desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `norandom/hyperland-forky-worker-vm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `05843326/mini-SIEM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HansGlorias/camoufox-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khadija691/AI-SOC-Triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gimandol/kikagaku-dodacampus-ds-workshop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asdmhdibcu/oneaitrick-shorts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kukrejaagirish/veronica-ransomware-defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vet402/vet402-delivery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcobettini36-cmyk/GameShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gesugao-san/scoop-bucket` | GITHUB | Größe: 0 IPs |
| `antlerboy/systemsmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chapaevv123/pulse-arc-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daddyg88/Starling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xore-Inc/APIARY` | GITHUB | Größe: 0 IPs |
| `Demo-Adamolekun/aletheia-proofos-commons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snowskeleton/snowdoku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `indiexue/judgeip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geekcastradio/altered-audio-editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sabbir420haha/link3-iptv-auto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `om-kulkarni1281/NexusRAG-Enterprise-AI-Knowledge-System-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Autumn-one/simpledir` | GITHUB | Größe: 0 IPs |
| `CuttingEdgeDevelopment/swim-events-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanguin666/INFUNION` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epicstudiohelpdesk-arch/GYMDECK` | GITHUB | Größe: 0 IPs |
| `kartersanamo/ViperBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `masterflai/pmca-re-reloaded` | GITHUB | IP-Datei 51d alt |
| `thepeakiscold/pozitron-market` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShyamXDevOps/Linux_Junction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DEEPESH-845/DEEPESH-845` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `characterstring65/4-segment-display-clock-in-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `takahirox/snes-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pabloballesteros1412/andramarkets-site` | GITHUB | Größe: 0 IPs |
| `CryptoDilis/Climboria` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marko1616/singbox-config-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `basithhalid/StockWise.ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radidim/eblocker-ru-propaganda` | GITHUB | Größe: 0 IPs |
| `siyaskc/NetGit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitrateinfosec/observatorio-bitrate` | GITHUB | Größe: 10 IPs |
| `Tusu4/CodeScope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rykwfcyd-spec/asi-receiver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kapil4457/DocIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nih-niddk-mbs/r-elegans` | GITHUB | IP-Datei 27d alt |
| `clanford06/op-price-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `achievement-scouts/game-achievement-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlibekS/apartnment-searcher` | GITHUB | Größe: 0 IPs |
| `Pelakom/ci-cd-health-run` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobtblalock3-cmd/AegorX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ICoBC/icb-p15-measuring-what-credentials-change` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ICoBC/icb-p12-privacy-design-credential-programmes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manmohanbakshi211/stockway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chr0l/AgentBugHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alvail/flow2sentence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `likhith0501/11111111` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ICoBC/icb-a13-scaling-credential-programmes-governance-operations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yu-yu-rong/full-stack-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhiram-711/abhiram-711` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhanrajmangrule/ML-Based-Real-Time-Monitoring-NIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saunters7prune/Sex-Idler-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jensonrajawali10/asean-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lewis82823-max/undertone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MegaKranuk/Open-Source-sandbox-viruschecker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nudged-5713-should/Fable-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgrugan/agenticweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `putbullet/witness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DmitriyTopka/covered` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Koitz940/AoC2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `biofade/zf-dra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gijzelaerr/lean-s7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KingGreenland/GreenCo-concierge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rayenthestrongest/wifi-spectre-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `54ikun/partydemo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sumitgoxlofficial-jpg/Medoro` | GITHUB | IP-Datei 37d alt |
| `kkone1238899/x-viral-video-editing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PushkarTalware/Automated-Security-Log-Analyzer-Anomaly-Detection-Pipeline-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UGY1412/android_device_lenovo_TB323FU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tydeptrai21042004/n-d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyperion-lsp/hyperion-lsp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jimnut/meridian-grant-operations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `le15s/Charge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hostelry-50-bristled/My-Cuckqueen-Girlfriend-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Malwa-re/JevilRAT` | GITHUB | Größe: 1 IPs |
| `breslaiv/torn-bazaar-flipper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patrykorwat/typed-decision-spec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bhupi820970/pro-edit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1406gokulshankar-png/NIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kunal9608/Kunal9608` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beechnutjaundice74065/Dungeons-And-Furry-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AzizNader1/Learning_Payment_Integration_Tutorial` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hugalafutro/Harmony3StrictCompat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hackingyseguridad/certificado` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bacoper/Mi-6-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nayan9229/hastcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shivamkr2212/Vokve-Backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `illdynamics/nuxel` | GITHUB | IP-Datei 39d alt |
| `Older-Statler/CyberDashboard` | GITHUB | Größe: 0 IPs |
| `Igor-Zolin/OpenPath` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwrt/packages` | GITHUB | IP-Datei 969d alt |
| `bxgh-team/colliecut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Darshan2648/ML-Based-Real-Time-Monitoring-NIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artguru-tech-team/factory-oss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zahin4/fivem-hwid-spoofer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moveroot7-code/ai-video-editor-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gitguy268/bumva` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `triwahyu45/ARSENAL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BigBodyCobain/Shadowbroker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elastic/integrations` | GITHUB | IP-Datei 110d alt |
| `Sakibpedia/Sakibpedia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PainQisGod/jongrai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tholinka/home-ops` | GITHUB | Größe: 0 IPs |
| `HackTricks-wiki/hacktricks-cloud` | GITHUB | IP-Datei 44d alt |
| `trackawesomelist/trackawesomelist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Azure/Azure-Sentinel` | GITHUB | IP-Datei 1363d alt |
| `matijazezelj/sib` | GITHUB | IP-Datei 318d alt |
| `larivierec/home-cluster` | GITHUB | IP-Datei 830d alt |
| `brendadeeznuts1111/project-R-score` | GITHUB | IP-Datei 202d alt |
| `nanonigit/RepoAUDT-Mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dreadl0ck/netcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tarrant64/abct` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GhostESP-Revival/GhostESP` | GITHUB | IP-Datei 98d alt |
| `nanachi1212/TWstockfor_tick-stock-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CarterPerez-dev/Cybersecurity-Projects` | GITHUB | IP-Datei 301d alt |
| `pychess/pychess` | GITHUB | IP-Datei 3208d alt |
| `analysis-tools-dev/static-analysis` | GITHUB | IP-Datei 1300d alt |
| `ipv64net/node64` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LaurensDeV/KSArmory` | GITHUB | IP-Datei 28d alt |
| `choicenew/yourcallyourrule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jarrodruggiero/opsbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bst04/CyberSources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adoyle-h/my-development-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cryoem/eman2` | GITHUB | IP-Datei 1601d alt |
| `wdhdev/free-for-life` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fwerkor/CapOS` | GITHUB | IP-Datei 261d alt |
| `Cybersight-Security/OSINT-Toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LealTiago-git/TCC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Azure/Industrial-IoT` | GITHUB | IP-Datei 901d alt |
| `davidalonsod/Dalonso-Security-Repo` | GITHUB | IP-Datei 228d alt |
| `marteinnlundi/soc-in-a-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WumboSpasm/archive95-server` | GITHUB | IP-Datei 99d alt |
| `matylerb/The-IT-Stars-KDAI-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AfterPacket/war-room` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `100-hours-a-week/KTB4-9th-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akshu1245/Rakshex-complete-codebase` | GITHUB | IP-Datei 16d alt |
| `phupham14/CIC-IDS-BigData` | GITHUB | IP-Datei 34d alt |
| `ashishb/osx-and-ios-security-awesome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cporter202/API-mega-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tekush1/narayanastra` | GITHUB | Größe: 24 IPs |
| `andybitati/Memoire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RexGuard/SentrAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Forescout/eyeExtend-Connect` | GITHUB | IP-Datei 172d alt |
| `MUsman054/retrieval-gating-nids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isms-core-project/isms-core-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keller-IO/infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iMannall/cine-journal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GChristensen/enso-portable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Botman221/marvelbinge-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oatlabs/terraform-aws-k8s-lima` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Art-of-Hacking/h4cker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hertn/childhood-movie-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Montimage/ai4soar` | GITHUB | IP-Datei 123d alt |
| `ramimac/aws-customer-security-incidents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdoufermat5/unix-and-linux-sysadmin-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wujj123456/Notes` | GITHUB | IP-Datei 26d alt |
| `OktayAlver/ai-uygulama-guvenlik-kontrol-listesi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Venkatasai6789/Sentinel-Forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `feilinlp/linear-programming-total-unimodularity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brayjin/Adaptive-AI-Based-Cyber-Deception-Framework-for-Zero-Trust-Enterprise-Networks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bougtoir/acdc_boundary_grid` | GITHUB | IP-Datei 50d alt |
| `TEAM-CHAKRA/Hackmatrix-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Devleu0/pccp-prep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RobertBoettcherSF/Ada-Algorithms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shishirkumar123/Theory` | GITHUB | Zu alt: 255d |
| `osuru/openflow_wifi` | GITHUB | Zu alt: 4826d |
| `Saiprasad-1727/devops-notes` | GITHUB | Zu alt: 306d |
| `Cancellier27/CodingBootcamp2024` | GITHUB | Zu alt: 684d |
| `KJenifergit/JENIFER_portfolio` | GITHUB | Zu alt: 731d |
| `bosprimigenious/bupt-computer-network-labs` | GITHUB | Zu alt: 38d |
| `avizway1/jan2024` | GITHUB | Zu alt: 1002d |
| `72Ion/TP3_ACSO_HARTEKER` | GITHUB | Zu alt: 571d |
| `godwillngwanah/AWS-Sol-Arch-02` | GITHUB | Zu alt: 1014d |
| `barneyhill/www` | GITHUB | Zu alt: 48d |
| `rob737/notes` | GITHUB | Zu alt: 580d |
| `avizway1/nov2023` | GITHUB | Zu alt: 1061d |
| `ajayspakcommcom/Devops-Structure` | GITHUB | Zu alt: 431d |
| `bhavikm/soda` | GITHUB | Zu alt: 4645d |
| `tiwarirst/CISCO-VIP-NETWORKING-2025` | GITHUB | Zu alt: 458d |
| `algonell/ipo-miner` | GITHUB | Zu alt: 2023d |
| `yufree/xcmsrocker` | GITHUB | Zu alt: 38d |
| `cjoakim/data` | GITHUB | Zu alt: 72d |
| `basvandorst/where-is-satoshi` | GITHUB | Zu alt: 967d |
| `cscmh/AbuseIPDB` | GITHUB | Overlap zu gering: 0.0% |
| `Grantglass/An-Adaptive-Methodology` | GITHUB | Zu alt: 379d |
| `Grantglass/grantglass.github.io` | GITHUB | Zu alt: 1522d |
| `Silver-Creative/rathnir` | GITHUB | Zu alt: 683d |
| `ooovenenoso/CHOCO-DUCKY-Software-Installation-with-Chocolatey` | GITHUB | Zu alt: 1199d |
| `truffleruby/truffleruby` | GITHUB | IP-Datei 37d alt |
| `knightmare2600/d4rkc0de` | GITHUB | Zu alt: 4152d |
| `txomon/lede-docs` | GITHUB | Zu alt: 3311d |
| `ProfessorBobeye/pentest-cheatsheet` | GITHUB | Zu alt: 1702d |
| `mrvishaljjoshi-cmyk/VJSS` | GITHUB | IP-Datei 91d alt |
| `ThreatLabz/ransomware_notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netb2c/petrwrap_sample` | GITHUB | Zu alt: 3448d |
| `hxp2k6/https-github.com-stamparm-maltrail` | GITHUB | Zu alt: 4007d |
| `alphalegionwarrior/cybersecurity` | GITHUB | Zu alt: 1460d |
| `r-kyjak/IS` | GITHUB | Zu alt: 2754d |
| `yasir27uk/maltrail` | GITHUB | Zu alt: 2113d |
| `Nel-tech/Transparex-model` | GITHUB | Zu alt: 566d |
| `RZhu04/TOS-privacy-risk-analysis-tool` | GITHUB | Zu alt: 727d |
| `henrikstengaard/eab-whdload-demos-aga-menu-package` | GITHUB | Zu alt: 1812d |
| `ijyliu/data-engineering-project` | GITHUB | Zu alt: 903d |
| `VarunC04/AI_TERMS_CHECKER` | GITHUB | Zu alt: 196d |
| `p-ai-org/p-web` | GITHUB | Zu alt: 2009d |
| `yangyuwang/wikiart_metadata` | GITHUB | Zu alt: 402d |
| `MMEM/Threatfeed` | GITHUB | Overlap zu gering: 8.0% |
| `CCDM-Transentience/CCDM-Transentience-Archive` | GITHUB | Zu alt: 447d |
| `NirNova98/Portswigger_Academy` | GITHUB | Zu alt: 505d |
| `mcdwayne/Drupal-9-drupal-check-Report-March-2019` | GITHUB | Zu alt: 2435d |
| `1homas/ISE_APIs_Ansible_Automation_Webinar` | GITHUB | Zu alt: 1665d |
| `GAME-OVER-op/ZDT-D` | GITHUB | IP-Datei 256d alt |
| `HydraDragonAntivirus/BitdefenderTrafifcLight` | GITHUB | Zu alt: 384d |
| `MoUmen-A/Lecture-to-Assessment-Study-Generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrC0001/SynteticTranscripts` | GITHUB | Zu alt: 580d |
| `MrC0001/SummarizerOrchestrator` | GITHUB | Zu alt: 595d |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,938 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,659 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 892 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,075 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,349 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,669 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,042 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,384 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,186 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 275 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 860 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `telekom_security_listbot` | GITHUB | 543 | 13.6% | 22 | 2026-12-06 |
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
| `ian_lusule_proxies` | GITHUB | 2,914 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 367,968 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,660 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 314,522 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 762 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 594,641 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 7 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 74 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 76 | 28.1% | 2 | 2026-08-02 |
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
| `cercatrova21_blocklist` | GITHUB | 9,614 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,651 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,749 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,081 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,384 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,098 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 828 | 32.4% | 0 | 2026-11-22 |
| `edanwong_ip_list` | GITHUB | 208 | 93.4% | 0 | 2026-11-29 |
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
| `blawoblowa_blackened_ip_list` | GITHUB | 2,743 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 347 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 39,330 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 54,361 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,127 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,037 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 389,872 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,753 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,511 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | GITHUB | 200 | 72.5% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 141 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,882 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,113 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,047 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,417 | 2.4% | 0 | 2026-12-06 |
| `soc_easi_cti_ipblocklist` | GITHUB | 119,551 | 57.2% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 177,968 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 130 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 855 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,875 | 1.4% | 0 | 2026-12-06 |
| `nrotter_hbs_asn` | GITHUB | 156,772 | 27.4% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 15:45 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Fresh Discovery | 2.0 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 3.2 min |
| Code-Treffer | 0.3 min |
| Kandidaten bewerten | 5.7 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,349 |
| 3-Vorfilter | 9,037 |
| 4-Pruefplatz | 1,640 |
| 5-Bewertung | 1,219 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 252 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 237 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 172 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 128 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 111 |
| 1-Suche | Ausschluss-Stichwort 'country' | 64 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,066 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,883 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 450 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 218 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 178 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 121 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 1,640 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 692 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 314 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 108 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 85 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 6 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 6 |