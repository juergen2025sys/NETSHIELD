# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-08 17:56 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **11623** |
| davon GitHub (Topics+Code) | **11428** |
| davon GitLab | **195** |
| davon Awesome-Lists | **2437** |
| Tools/Libraries vor Eval gefiltert | **613** |
| davon Hard-Reject (awesome-Liste etc.) | **154** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **5988** |
| Vorfilter: DI-/IoC-Bibliotheken | **8** |
| EVAL-Kandidaten (nach Stratifizierung) | **765** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **746** |
| davon angenommene Repositories | **3** |
| davon abgelehnte Repositories | **743** |
| Neu angenommene Feed-Dateien | **4** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **138** |
| Abgelehnte Repositories (dieser Run) | **743** |
| davon GitLab abgelehnt | **3** |
| Feeds gesamt (aktiv) | **142** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (7 Quellen) | **468811** |
| SQLite-Refresh-Cache-Hits | **46/138** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **641** |
| Falsche Größe (<30 / >2,000,000 IPs) | **66** |
| IP-Datei veraltet (>21d, Proxy >5d) | **33** |
| Overlap mit HQ-Feeds zu gering (<20%) | **2** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | 18,465 | 0 % | 0.0 % | 0 T | 0 | – | ❌ Overlap 0 % < 55 %; wirkt wie Kopie (kaum eigene IPs) |
| `oneoncologyit_palo_alto___blocklist` | 6,069 | 12 % | 0.0 % | 1 T | 2,065 | – | ❌ Overlap 12 % < 55 % |
| `axians_support_fw_blocklist` | 1,785 | 11 % | 0.0 % | 0 T | 1,110 | – | ❌ Overlap 11 % < 55 % |
| `facialwash_repot` | 722 | 34 % | 0.0 % | 0 T | 218 | – | ❌ Overlap 34 % < 55 % |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | [CriticalPathSecurity/Public-Intelligence-Feeds](https://github.com/CriticalPathSecurity/Public-Intelligence-Feeds) | GITHUB | 18,465 | 0.4% | 0.0% | 133 | 🆕 NEU |
| `axians_support_fw_blocklist` | [axians-support/FW-Blocklist](https://github.com/axians-support/FW-Blocklist) | GITHUB | 1,785 | 11.3% | 0.0% | 0 | 🆕 NEU |
| `oneoncologyit_palo_alto___blocklist` | [OneOncologyIT/Palo-Alto---BlockList](https://github.com/OneOncologyIT/Palo-Alto---BlockList) | GITHUB | 6,069 | 12.5% | 0.0% | 0 | 🆕 NEU |
| `facialwash_repot` | [facialwash/repot](https://github.com/facialwash/repot) | GITHUB | 722 | 33.7% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tinaponting/ai-robots-scrapers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bekir5959/OpenAV` | GITHUB | Größe: 0 IPs |
| `socbgrimm/IOC-News` | GITHUB | Overlap zu gering: 1.1% |
| `tsumind-org/tsufiles` | GITHUB | Größe: 0 IPs |
| `DanielR91/Infostealer_Tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `offensive-fast/bd-threat-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oriel-beck/application-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TripleA150/RU-Blacklist` | GITHUB | Overlap zu gering: 0.0% |
| `RileyTheDev/Kairos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `levi-xy/vantage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metal-stack/firewall-controller` | GITHUB | IP-Datei 2420d alt |
| `TinyActive/nginx-love` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webtorrent/load-ip-set` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afu-it/wa-zip-cleaner` | GITHUB | Größe: 13 IPs |
| `sujalmallick/pqc-migration-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isneoz1/revelix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ViktorJp/IOCMON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `picqueanthony-arch/Dante-OS-Full` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TOOSHY2/Ashford-Grove-SOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForbiddenMedic/dark-phish-latest-software` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harpchad/knobset` | GITHUB | IP-Datei 42d alt |
| `adiprmx/Muse-Red` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adamu3k/adatech-antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhavitanand/darkweb-threat-intel-capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xethanq/crypto-trading-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darrehanrasool/Ddos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `callerfft/a-better-antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toxyl/ossh-swarm-wordlists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhaojh329/rttys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manyakulshreshtha/iot_botnet_detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zenrom221/Reverse-Engineering-Framwork-for-Malware-Analysis` | GITHUB | Größe: 0 IPs |
| `jeffersongoncalves/laravel-rust-scanner-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ouahidmarwane/Honeypot` | GITHUB | Größe: 0 IPs |
| `ryanbryant-cyber/security-operations-toolkit` | GITHUB | IP-Datei 84d alt |
| `BugHunter-claude/claude-BugHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jatzo/3D-ThreatMap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PDG-Global/rook-core` | GITHUB | IP-Datei 31d alt |
| `boptone-inc/dive-bots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CaptainDNS/captaindns-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeremia676/server-blacklist` | GITHUB | Größe: 0 IPs |
| `LeNgocThienY/phishing-url-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `claylua/twopiz-blocklist` | GITHUB | Größe: 9 IPs |
| `qobulov/telegram-ai-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadarqam630-afk/Distributed-Security-Log-Analyzer` | GITHUB | Größe: 1 IPs |
| `Aaliyarasheed/phishing-threat-intel-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shreyagjr-sec/ot-iot-threat-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gemstone-source/ghost-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atulmangat/go2rtc-home-nvr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbhijeetCyberX/Threat-detection-Systems` | GITHUB | Größe: 0 IPs |
| `sandeepkumarpraj0-svg/phishing-url-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jandrewshps/ja-k12-threat-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RalphKahkedjian/Kahrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H-Seyyub/ubuntu-server-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psajja3302/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmedAlsayedalbana/Purple-Team-Splunk-SIEM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osirisbrain/english-spanish-phonetics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mayur-Bandekar01/cybershield-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YasmeenHumadian/ip-listing-comparison` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmedShAli24/Triagent` | GITHUB | Größe: 1 IPs |
| `dududuK/IP-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sonofnwosa/Threat-Hunt-Compromised-AWS-Credentials-with-Splunk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Project-Gifted1/pg1-ai-agent` | GITHUB | Größe: 0 IPs |
| `noyunnn/SOC-Case-2-Suspicious-Account-Creation-Privilege-Escalation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RachitChotalia/Network-Security-Phishing-Detection-MLOps-Pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drobertson0516-arch/phishing-email-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wr1ghtShade/Netshot-Go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wr1ghtShade/Netshot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aarushgarg1110/amygdala` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbsoluteBelial/apatch-denylist-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mueez012/Project-Sherlock` | GITHUB | Größe: 0 IPs |
| `maulikthakrar/VT-River-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mihaicata/intel` | GITHUB | Größe: 0 IPs |
| `Kucing-Dev/CFGX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/RaceForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frendj282-coder/ultimate-flipper-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oriancy/leastproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `donotpress/gmr-hangar-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashasajayhmh-png/kavach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shmindmaster/fakeplane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thaulp6-sys/dio-medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5anti4g0Jp/dio-medusa-bruteforce` | GITHUB | Größe: 0 IPs |
| `Kashif-Hussan/-RDP-BruteForce-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `al-shaimon/secure-login-system-attack-vs-defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvandroDiaz/medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marigms/mini-soc-ssh-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `magnosansil/seminario-firewall-kali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r-deangelis/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `punyajayachandran-hue/ssh-bruteforce-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sadhanazy/ai-security-alert-explainer` | GITHUB | Größe: 0 IPs |
| `linxinxiaotuanzi/JingJie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rickykazaf/proxy_manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeta987/zeta-gate-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvandroDiaz/desafio-malware-python-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `biancasilvab/simulacao-malware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gogo12345qw-commits/malware-analysis-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CtxtArc/malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MiltonPanuco/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SSN56/HoneyPot-API.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tejaswiburlagadda/threatlens-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProjectRalyn/Exposure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sleigh-stack/Vigil-OS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xingchenyd/blindfold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caretak3r/attack-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MathiasDierickx/hullcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcinzieba4-bot/PlayTacticalAggregatesAfterSelloff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DXC-0/suricata-ai-agents-detection` | GITHUB | Größe: 0 IPs |
| `Dynamic2603/proxy-probe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pixelash459/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `libre-devops/xdr-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TejaratShayan/splunk-fortigate-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Astronaut0831/steam-inject-lab-advisory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VinitRami/LinkEye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dawsonsantino-bit/otterwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bharanidharanrangaraj/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GuilhermeM98/SensorLab-Linux-Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecureBytez/PurplePi` | GITHUB | Größe: 0 IPs |
| `nextgridit-team/Aegis-DNS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/cybersecurity-and-infrastructure-security-agency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunshine34bell/abuse-windows-display-font` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faizdevx/ThermoTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xSero/video-edit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DominikScholz/walzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OogaBoogaX/oogaboogaland` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `letox4/OsintHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `santiquiroz/gears-of-war-2-pc-port` | GITHUB | IP-Datei 55d alt |
| `angelpetricia25/DAA2026Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zXfantasmaXz/solar-harvest-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hecter94/EndlessSky-PluginArchive` | GITHUB | IP-Datei 37d alt |
| `tauseeffayyaz/sefism-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artguru-tech-team/factory-oss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RacineDeA/isomesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `limingerf/UniXNU-tb710fu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StellarFoundry/stellar-devkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nstudio/nativescript-compiler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RandyNorthrup/ost` | GITHUB | Größe: 0 IPs |
| `mvanrijnen/RDCManagerX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proofofstock/proof-of-stock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OnkelTheorie/schneidi` | GITHUB | IP-Datei 43d alt |
| `wormholesystems/wormholesystems` | GITHUB | IP-Datei 41d alt |
| `rlaope/spring-ultrafast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abir614/cloudstream` | GITHUB | IP-Datei 60d alt |
| `jyh/x86lean` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrdarrengriffin/seedcraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `znlgis/dsh-video-studio-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tar-ive/ML_Newgrad_2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hsousa/percolator` | GITHUB | IP-Datei 53d alt |
| `joshuabke/nextcloud-deliver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasiablaszczyk114-afk/earworm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gilesco/GLM-5.3-Flash-EXL3-2x-GB10-TensorFold-ZIG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamcino/Yeager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quantumwake/statefs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1Password/1password-secops-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tlamadon/litmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ammar517/SQL_VEYAT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mozufu/pirc` | GITHUB | Größe: 0 IPs |
| `1clawAI/browser-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leonardrua/android_device_oppo_CPH1909` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `philippebourcier/decipede` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lubobill1990/longarm` | GITHUB | IP-Datei 35d alt |
| `vededitor/ved` | GITHUB | Größe: 0 IPs |
| `froziiik/CastMetal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dani-Devlop/edit-master-skill` | GITHUB | Größe: 0 IPs |
| `xyblue135/key-sync-enhanced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThinhNguyen2005/UTH-Connect` | GITHUB | IP-Datei 37d alt |
| `runlevel1977-del/UgreenNASAdmin-mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bekirdalkilic/siber-olay-yonetim-sistemi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikm-san/ln6001-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Murli333/LeanInHack` | GITHUB | Größe: 0 IPs |
| `GM4saken/wazuh-openvas-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DinuzNidid/zync.muse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juyoung020/ondevice-scene-memory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anoni-net/www` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gongaakshay/tws-e-commerce-app-master` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f-tiger/verified-ai-free-tiers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ionity-Global-Pty-Ltd/ProGramerly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlgdoggynoob/bsrl-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeevanL16/pipelineguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CarlosEduardoAraujo/lightpress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eppser/zerodayclock-pipelines` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HorusExE69/fjor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `w8mej/heimdall-enclave` | GITHUB | Größe: 0 IPs |
| `Ajakovski/GrowHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vicfei/dsh-plugin-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nayvert27-lang/smart-retention-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hinnaparwezuc/Senior-Design` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vdimarco/clanksmith` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BoyofMars/necropolis` | GITHUB | IP-Datei 28d alt |
| `punyts/stateui-components` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zxcrf/GateX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deeprajkumargupta/voltproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rr34/agent-chapeaux-fous` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `autumn-foundation/littleguy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pankajkumar-codes/india-civ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anish-Shinde-1/Splitstream` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alylateef/knovex-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexirk97-ship-it/al3x38-intent-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `assetsnexus/nexus-asset-example-docker-dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `magemailer/magento-2-smtp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onchaindc/pacioli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nesplee/Daily-Jobs-Offers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Justin-diaz-droid/Los-Purebreds-3.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mclards/delugeRPG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huma2000/orthanc-portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `the-outpost-network/COMMONS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jlucero805/AgentProcessSegments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Qussai-BME/P6-EEGMMIDB-Research` | GITHUB | Größe: 0 IPs |
| `Mayur-Bandekar01/Mayur-Bandekar01` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oneuaena/A-leggo-efungo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qu-gg/linewise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hsushjk/wlz-an00-43499` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hhfcjkut/LeRunAssistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bughunter3333-lab/J.A.R.V.I.S` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azeemshaik025/sluice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenChargingCloud/CSMS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loretoparisi/riemann-test-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `takenthatusernameis-collab/Ethical-Hacking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iamgetty/metadusk-identity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Monem-Benjeddou/fontguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `winsontian254-dotcom/NEON_VIENS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pui89/PUI89-AI-Global-SUV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pui89/AI-Home-Safety-Robot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarthak-panda/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pagagne/internet-security-snapshot` | GITHUB | IP-Datei 27d alt |
| `Lasckuer/antigravity-ru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pihme/hobelbank` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ria0304/ORVYNE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pragneshraval288-create/AstraOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaooqinn/skillchecker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanjayb4007/sanjay3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Al1husse1n/DNScope` | GITHUB | Größe: 0 IPs |
| `warnerswork788-star/fortres` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Radargoger/socradar-dfire-connector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Haakon89/cnet-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ninad-byte/iot-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `borabaysal/Agent_Supply_Chain_Auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnbazhaganThangaraj/system-design-visualizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DennisMiX/link-11-reblaze` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EdwardShen125/reeve` | GITHUB | Größe: 0 IPs |
| `Adrian-Utz/price-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geortsam/AI_Hotel_Intelligence_Platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThamuThamu/AI-Surveillance-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gsoultan/caduceus` | GITHUB | Größe: 0 IPs |
| `airdb/ferry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getgroupmy/get.suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csalsgiver007/Self-Hosted-RMM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlackWoodRiv/EnterpriseMachineInspector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tejashire476-lgtm/wifi-guard-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kartibs/CardOs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DonnyIRIS/PrintBill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Evertonzinn/Digital-Quality-Reliability` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `victorandrad/casamentonayaraevictor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darkmatter-sudo/postfiat-validator-installer` | GITHUB | IP-Datei 38d alt |
| `nubenetes/terraform-azure-devops-agentic` | GITHUB | IP-Datei 96d alt |
| `mosip-asia/dpi-register-id` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FogProtocol/FogProtocol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WillianVMR/my-friend-is-a-coach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nubenetes/observability-platforms-comparison` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sara-bellum/library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nubenetes/azure-landing-zones-2026-masterclass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ye-sandbox/template-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youhui0619/Payroll_BE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tsn168/DevOps-Final_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DiegoTDDD/DiegoTDDD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CMTA/hong-kong-tokenization` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dr17414/lightspeed-fundamental-theory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OFFICINA-FERRARIA/BLOX-TAK-ECOSYSTEM_GLOSSARY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mukeshnaga2008/HEALTHMESH_HEALTHCARE_RESILIENCE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pvsegura/TFM-BIC` | GITHUB | IP-Datei 66d alt |
| `t-hajongkim/physical-ai-ops-asset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HenryEngeler/Crud_Agenda.NET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `northriv/equipoise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DidiG03/Bast.al` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `botnoir4-AGI/autarch-vsm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ethandavis6329/private-projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mashraf02/scam-guard-modification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ethansmith803/home-3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kauakirk/SD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joanreyero/calma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `randnasser1/arabic-factcheck-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sumaiya-keka/Advanced_NIDPS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balajichitrambalam38-code/DDOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SilentHunter629/Legion-Pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanchaya/gandhisanchaya` | GITHUB | Größe: 0 IPs |
| `hilody/hilody-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abridgerr/Abridgerr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harinidarshini2-cmyk/Password-security-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JCodeArch/muse-phone-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayoub5262/job-scout` | GITHUB | Größe: 0 IPs |
| `lydianb79/CreaturePromptGenerator` | GITHUB | Größe: 0 IPs |
| `md-aktaruzzman-emon/AUVYQ-ad-blocker-Extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SZULIN02/proofmesh-prover-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ROM4n2/gemini-web-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `watchfor-io/watchfor-io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alilotfi23/NetGrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sypniewski20/nf-core-cobt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0verEngineer/BettaCraft` | GITHUB | Größe: 0 IPs |
| `TheD22/SE2SorterPanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iRedSC/FTAM-Classic-Origins` | GITHUB | IP-Datei 39d alt |
| `avishant34/research-agent-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `koppensb/ai-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1yian/fleet-v4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaulShervin/TERRA-NOVA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SachiK0thari/earmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `datb2206-wq/tool-tuong-tac-telegram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ishadowx27/EnjoyerSAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `depau/talos-pyxis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gniewomir/jobsearch` | GITHUB | Größe: 0 IPs |
| `ahmetnurialtun8-sudo/Inertia-anticheat-1.20.6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pengjiaxusz/pengj-templates` | GITHUB | Größe: 0 IPs |
| `proxmox-gpu/nvidia-rdp-gpu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeNdlerX/strakalari` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skavces/newtemizlik-fullstack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Giramini/STLab03_EduParking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `conciergetickets/concierge-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7nian173/DeepSpaceBadges` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sammy949/full-house` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Divya-shr/Leetcode-Solutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilhamrizanto/win-smb-sharing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XDEVGMS/WKOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lukasloewe-cell/it-security-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `felipe0917234/backup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `B-Pine/url-shortener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kobayashi90/hath-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nomankarim8/smart-parking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viethung12062005/shp-gitops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dayalpuri/dx-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nitaitechnologies/jobportal_nodejs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stibbz/SBS-IOS-App` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcobettini36-cmyk/GameShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ranadhir-das/IQRA_TCS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ballestitaa/ballestitaaMail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `medandevsec/rat-analisis` | GITHUB | Größe: 0 IPs |
| `aegisgatesecurity/aegisgate-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matchboxdesigngroup/matchbox-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hoshosamir-code/ai-security-grc-portfolio` | GITHUB | Größe: 0 IPs |
| `javobqcol/linux-ad-gpo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vidyashree-Patil489/ScamXRay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyh002/littletools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KKudroK/KKrow` | GITHUB | Größe: 0 IPs |
| `anujapte07/gnn-trojan-detection-reproduction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alaaabukhamseen/kindleos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjksystems/ca-guardbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Niranjan-Chenna/draco-uav-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InsightRobin/phishguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Angler-Network/angler-fills` | GITHUB | Größe: 0 IPs |
| `seneca-lm/seneca-lm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deepika2415/HyQS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marioiubas/codeproof` | GITHUB | Größe: 0 IPs |
| `Sreejesh06/qlear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HiredNoobs/iac-k8s` | GITHUB | Größe: 0 IPs |
| `rgerios/NetAnalyzer-Agy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siri8639/trust-aware-cyber-defense` | GITHUB | Größe: 0 IPs |
| `jeffr100/israel-tech-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coyotecontuses341218/Too-Deep-To-Quit-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rtfpessoa/crispost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `STUNNED9933/afterwish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadbadar1998/als-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spm-codex/pwnedby.ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aarayas2/ml-fun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sgtjohnson2-hash/wyrmbond` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `G340G/egt2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seanslayer7811/gw2-access` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emanuelmaraujo/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrNechev/CiganskaTorba` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shravyaa967/TRACEBACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nam3x/reditor-claude-nethunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmmarBasha2011/apl-pyasan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badcontent450-hub/driveframe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `realhopper/BootloaderMod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Theter6800/cubesat-structural-thermal-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s3ntin3l8/branchdam` | GITHUB | IP-Datei 113d alt |
| `ntars/Webroit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dpadvance/dsh-partition-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shawon450bd/Root-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msantosjader/aedes-bi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zuzah/sample_study_notes_23` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arjankc/resort-reels-factory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Justinlo0502/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idyoudo/amateur-ai-drama-odyssey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuzanmuzan75-del/phone-service-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Feugmo-Group/flinak-bv-cdft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `albertojr-ctrl/Projeto-grupo-1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whyyds2931/Huawei-MatePad-Pro-10.8-2021-MRR-W29-SM8250-custom-UEFI-Linux-bring-up-and-the-road-to-Windows-ARM64` | GITHUB | Größe: 0 IPs |
| `airdb-wiki/ferry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flarebits/formpost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kasmuu/Smart-Green-pvt.-ltd-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awilliam8911/v-prive-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luisumana2311/odoo-portafolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arcysakila18/brisqdev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shubh0705-ind/haven-luxury-residences` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tadl/tadl-easyforms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kwameacquah/Harl-Dov` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Flynn-Okelz/SOC-Analyst-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `classroome789-crypto/Hikmat-Shifa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `referefref/honeydet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mushorg/conpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `realparisi/WMI_Monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensepost/notruler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensepost/ruler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `facebook/osquery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cisagov/untitledgoosetool` | GITHUB | IP-Datei 56d alt |
| `NetSPI/SpoofSpotter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkroepke/helm-secrets` | GITHUB | IP-Datei 2417d alt |
| `fireeye/sunburst_countermeasures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `containers/bubblewrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yelp/osxcollector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neo23x0/sigma` | GITHUB | IP-Datei 377d alt |
| `jtesta/ssh-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muxinc/certificate-expiry-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slackhq/nebula` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pellegre/libcrafter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rams3sh/Aaia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darkoperator/Posh-VirusTotal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LogRhythm-Labs/PIE` | GITHUB | IP-Datei 3317d alt |
| `serain/mailspoof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opsgenie/kubernetes-event-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reversinglabs/reversinglabs-yara-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:owlsecx/OTarpit` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:owlsecx/OHoneyToken` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:DBLouis/openwrt` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maokl00/mao` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farhanajn/BattleSpirits-Database` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krizaka/sovkora` | GITHUB | Größe: 0 IPs |
| `marktamsedesign-oss/polecam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbhiroopVerma/Pitwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geoai-latam/geo-copilot` | GITHUB | IP-Datei 63d alt |
| `omarkhsaleh101-boop/Used-Spare-Parts-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codexincweb/cyberlab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guillesierra/Lorica` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zbirow/MIDE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aadelmubarak/aadelmubarak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cosylanguages/COSYmanuals` | GITHUB | Größe: 0 IPs |
| `reeseroyster/pantry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmanna80/SENTORIN-NEXUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InkMind/SOC-sdbinst-Application-Compatibility-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Midnight-Abyss/ad-for-dummies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/scanprivacy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidLloydDevelopments/DEC26` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azsupport/ports` | GITHUB | Größe: 0 IPs |
| `Vidyashree-Patil489/Scam-X-Ray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kutschersteffen-cmd/Agentic-Research-Pipeline-v2` | GITHUB | Größe: 0 IPs |
| `Bhavadharani412/Personal_portfolio_v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonte1809/lineage24-p3s` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-meridian/plugin-alpaca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noetovar5/Learn-Java-Hands-on-Projects-Training` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KnightMagnus/quantum-rift-nova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nik255148/NLP_Final_Project_Group6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patelvasukumar/Irish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sasinim5/infinity-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xkhokon/os-non-custodial-wallet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Diean67/Pathoviewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ratomirjovanovic/ratomirjovanovic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maddy408/standalone_pos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LongTermSupport/lts-agentic-teamchat` | GITHUB | Größe: 0 IPs |
| `Mstilwell123/PRagvance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jd-cpp-cyber/DFIR-Investigation-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doppelcode/doppelcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevaligen992/ai-1208-9411-duo-yu-zhong-zhuan-li-quan-li-yao-qiu-liu-shi-qian-tao-zi-ju-j-oimo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DSLabel/pulsar-android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `varmaabhi47-alt/Meme-coin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lzspace/ChessOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yoyonel-lab/iron-bastion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulSejini/Monmon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Samvelx9/mariam-salon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noegesis/noegesis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faysalbyte/faysalbyte` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `twinkling-reality/sonderance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `P0k1y/P0k1y` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nikuts/word-scramble-party-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SanchakGarg/UGV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bryn1/konstant-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phillipxnguyen/wikiPhidia` | GITHUB | Größe: 0 IPs |
| `kndukuba17-hub/uplift-targeting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexalxandrov/AEGIS` | GITHUB | IP-Datei 58d alt |
| `NLH-rs/NLH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityabhagwat001/Opspilot1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sawbl4de/plan-track-safe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abouali50/regam-blockchain` | GITHUB | Größe: 1 IPs |
| `Annot8d/Annot8d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shivansh-arch/ai-support-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vtr4n/appsec-lab-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaaaxx11/HunterOsHarness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isngs-dev/isn_mystery_shopping` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Misaka16384/stylus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryankalra404/zerotrust-ai-broker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soymleko/strojkadry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rikeshvijay948/RetaillQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshk100/Zplus-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alefiengo/doxito` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrsdoombringer/mrsdoombringer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `issinoho/vms-grep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `korczis/algoglyph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ben0kay/Game-Launcher-HTML` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `masboyalexandria/preswapcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `queentouchtechnology/qtt_platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VenkatRepaka/CONVOSENSE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tobiasosDev/gespann-core` | GITHUB | Größe: 0 IPs |
| `bigvibesbranchofficesrinager-arch/bigvibes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quatric/IsoPuzzle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nk9278/nityanand.dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `g-avinash21/ITC-Desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VigneshSRM/infeara_live` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrajwalKoirala638/hikvision-com-documentation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErickZarat/claude-code-base` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lahor-1kjs/-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Styxiasy/AMD-Liquid-Hud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jameslrivera/zk-and-me` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akszoszk/nad-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahxan93/F99Solution` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mliu0524/Streamflow-Business-Analysis-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KerryHuang/plugharbor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabulousteaching/Raetsellabor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anshidpp/baith-al-hana-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sandbox-notes/sandbox-notes.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EduardoAlves15/padel_solucao` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dillanfdo/Maria-Depot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashhhhapexxxx/ATOMIS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VoidElle/dab-esybox-local-bridge` | GITHUB | Größe: 0 IPs |
| `Eduardo98c/Pcap_Analyzer_AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mobin24/devops-assessment-Mobin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sayros2601-hub/aliradar-pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `megamen32/nodejs-runtime-defense-study` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SumedhMore123/intelligent-multicloud-cspm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amirhosseintowfighi/tunnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jurgenvorbach/1.curriculum.vitae` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Flumos1/Word-economic-model-` | GITHUB | Größe: 0 IPs |
| `SDAIAAcademy/dev-dat-203` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oopspie/long-tail-solana-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/UploadBreaker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/TemplateTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StewBagger/nossuary-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/SecretSweep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/ReflectScope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/ParamPhantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/OAuth-Auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunkarijashwanthrao02-tech/new-project-frompromptwars` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farena-ai/Backstage-Forever` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DRgauthier/ZombiesSandbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/ForbiddenBreaker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuelijah862-dot/wishe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oriancy/stackguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/AuthGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veridactlabs/veridact-valet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hardza1230/Survival-like-Mobile-Game` | GITHUB | IP-Datei 37d alt |
| `dehini31/dehini-com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eslam-hegazy/Refira` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuthstyle88/xchange-dev` | GITHUB | Größe: 0 IPs |
| `jinglis78/EFTfun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dedek0/mobile-analysis-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dharshanram/MEHBI-Booking-Analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `craftworks-mp/gridiron-run` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nguyen1826/Devops-Lab2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p41j0/HFT-Trading` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isaacessuman/unsettled` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asadullaharfan/PIXEL-GRAM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `degencodebeast/mercatrix-pmamm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bjoern-thalheim/license-compliance-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlueTheBoss/re-mt6261` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sonamtshering21/aratalk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pgreyy/strata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brian-erlangga-gorillaworks/engine-bundle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Darkaxt/SplunkVoyager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibns22-web/ibns-smart-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fast-genetics/hyprcoloc_fast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fast-genetics/ldsc_fast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gugaucb/raspberry-torgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vcraciun/devops` | GITHUB | Größe: 0 IPs |
| `RCooLeR/Pressprout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vadimrudiy-png/sr3-elk-siem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hoang170702/blog-l2m` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vlntnmazurenko/Global-Electronics-Retail-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nirucon/nirux-audio` | GITHUB | Größe: 0 IPs |
| `Stellins/Stellins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qunbarali/crypto-probability-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blurdec/Prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArmaghanAlvi/SnapShop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YashTiwari00/Security_Analyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GHLists/new-mcp-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rowan-dauria/cheatbench-inspect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ememayyy/farsijudge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Federico010/breast-cancer-hypercomplex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DraganKov/HostHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Guan4350/DSEFINALCOUNT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Q-Fonteius-S/isoenumerator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinayAdhithya/Cryptography-Key-Management-Secure-Auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HiuraKiyowoo/sysupdate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flowiri/whitebox-api-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Praaveen007/ro-puf-crypto-chip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2AMLogic/gf180-ws-run3` | GITHUB | Größe: 0 IPs |
| `Herbertofury/INTA` | GITHUB | Größe: 0 IPs |
| `daksh-5555/AI-Security-Analyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jwic94/pentest-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `falconsworld/lotro-redbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f-lab-jd/pocket-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedaliofficial/devahmedali.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `developerswp18-creator/neurolock-hypervisor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `instorawebsite-sketch/Instoraucseller-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersonlouissh/DesafioDeProjetoDIO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohammedadnan99660/Datheon_Task1_Superstore_EDA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SanHsien/ai-inbox` | GITHUB | Größe: 0 IPs |
| `Adeboyemoses/HobiaHq-Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jbupesh123/team_project_vulnerability_analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abasetozephyr/system-design-azure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samurayski/clickfix-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-meridian/plugin-oanda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pickleft/psychology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daniangio/Frustration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HectorDuarte911/MesaLog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bennettjacob19/solo-9f538e99-aba8cabf-af36-42a9-a713-bae42a7b8039` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fj4rr/jatmp-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anulum/scpn-icf-laser-core` | GITHUB | IP-Datei 80d alt |
| `anulum/scpn-icf-beam-core` | GITHUB | IP-Datei 80d alt |
| `Penugonda-Niharika/SmartCart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MinhThuan2412/DACSN-MinHash-and-LSH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AHMEDzayn-ux/Insurance-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akontheloop/Nexus_ai_capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdou-da0wew/NoRav` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilhanu/hedge-bet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parler-haut-interagir-librement/phil` | GITHUB | IP-Datei 26d alt |
| `kirill-zak/ansible-cloude-code-vps` | GITHUB | Größe: 0 IPs |
| `abdulmomen-ghalkha/AmbientIoT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheMarkkBradonCollective/LoftLife` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `choccoops/neonathome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheS4int/THES4INTWIRE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sufyan-Ali1/articles-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idoherling/2026_Election_Model` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HANINIMarwa/HANINIMarwa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulkundiya1999-byte/PhishGuard-India` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikithabharath11-collab/grito-marketing-attribution` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azariamcnair3-cpu/investigating-web-application-vulnerabilities` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `editorav010-dev/IG-Scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clorrr69-hub/odonisodoniswebsite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stumbras/ea-exam-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zohaib-Amjad/CS-Assistance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LancasterAgentic/ai-automation-mcp-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sharath-B-7/Sharath-B-7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Panchadip-128/AICoach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `investor567768/supplier-buyer-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `srinivaspalnati22-png/srinivaspalnati22-png` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `albertsousa54/Santander-Ciberseguranca-do-Zero-a-pratica` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `momox886/daily-info` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tirthgujarati/news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vnvsvv/nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alessandre-KS/SwiftLogistics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fahimsadik21-pixel/Urban-Water-logged-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanupagunarathne/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `levimbraga/secure-cargo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rk346278/DST-CPRO-Crime-Prediction-RAG-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josesocialflow/soc_multiagent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zakaria-TL/Security-TP5` | GITHUB | Größe: 0 IPs |
| `aliyanasu/Sentinels_of_Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2023251023pankaj-afk/CollegeCapstoneProject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daruilem/Vigilo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lehoang0702/LTKB.final` | GITHUB | Größe: 0 IPs |
| `tauhb/ai-funnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rr173/cccj-501` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mateo454/PruebaFinanzautos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rap1p1/ld-cd-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NnR2D2/NnR2D2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aakarshana0408-ai/Nyra_events` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eff-1/haftech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vidarshabl/dramahiyori` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sakibpedia/Sakibpedia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pratikjaiswal-tech/Zero-Trust-Agentic-Ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aykose/aykose` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roseszy/tendrelo-vault-warmup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zelalemtsegaye2003-droid/adwa` | GITHUB | Größe: 0 IPs |
| `lowkeyprisha/aegis-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jenish1659/Cybersecurity-Toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pratikjeware/agentwatch` | GITHUB | Größe: 0 IPs |
| `gripped/artixpkgbuilds` | GITHUB | IP-Datei 25d alt |
| `drahmadaliweb/drahmadaliweb.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `safiurrehman33-art/loginpress-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CointrOH/mon-skyblog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `listechhub/TIP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RanjithCyber/ranjith-cyber-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ragavsathish/kipina` | GITHUB | Größe: 0 IPs |
| `TyrarDev/Gardeners` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HEH222/bishal.heh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshay-rajkumar/Navistara-Groups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mic-Sp/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Murcielago08/IA_dans_le_cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oranoos12/javaFullStack_Oranoos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TuriChips/chip-systolic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fliegenbart/e23` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lucky-1608/Lucky-1608` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SiavashGhanbari/Zarpin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishnagokul8778-debug/offensive-security-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usamakaks/ids-ml-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Young-Leo/MMTsFile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamedmeqlad99/hama` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alssl27/cognify-digital-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DmitriyTopka/aevum-allowance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Seceo-Knight/seceoknight-collector` | GITHUB | Größe: 0 IPs |
| `shiva-sunar/CheckStatus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MonikaTechGirl/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MehdiUI/Write-ups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yusufcandir/autoresearch-cyberlab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kshitijpathak22/AgentBuilder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hazim1093/home-lab` | GITHUB | IP-Datei 112d alt |
| `ElieNemer/ElieNemer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErzaKo/core-pilates-booking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aman9422/NetWatch-AI-DevOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oldbonez/gl_mt6000_f2m` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeepshieldIDS-majorProject/DeepShieldIDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fondinfo/slides` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hero-itsme/SafePay-Ransomware-Advisory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahmouddoma/da3wa-invitation-1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vlumesh/SecurityInSystemDesign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manishshankar723-eng/Aniwala-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SYKhayyat/nixOS_config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TylerAndersen-MITT/dns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HMS-warspite/Decentralized_Shopping_platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiwebhq/hi3-nettools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fathiamustafamusa-hash/soc-detection-lab` | GITHUB | IP-Datei 81d alt |
| `shamlirane06/clearscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdkhanstd/kic-iot` | GITHUB | Größe: 0 IPs |
| `ticket1/qa-skill-test-part-c` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thtra04/LAB_AT_BMHTTT` | GITHUB | IP-Datei 43d alt |
| `hafizh11-jpg/catatanku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HRamil/Federated-Learning-Thesis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Octagonoeshow/monero-miner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CoPdasten/sentinel-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Squackle/deep-cuts-edh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/EPSS-Compare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EricXin06/TransformLID-IOT-Anomaly-Detection-Research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `digital-bombyx/smoky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SeamusMac25/authlog-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyasar/prg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niteshredddy/intrusion-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DW-Studios/Slendytubbies3DLCREBOOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KarlJohanSvampman/storyforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charithareddymr/charithareddymr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ParkerMEN/ai-interior-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mansueli/tle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `druggieroesq/Wholesale` | GITHUB | Größe: 0 IPs |
| `rawtechusa-sys/ogrestats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flowacord/flowHRMS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olaheavy-dev/vestagraph-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyberclyzzer/Nids_automatizadoIA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `I2PPlus/i2pplus` | GITHUB | Klon-Verdacht: 99.7% |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,805 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 2,104 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 2,080 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 664 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,535 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,216 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,415 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,110 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,634 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,459 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,210 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 173 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 826 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | GITHUB | 18,465 | 0.4% | 133 | 2026-12-08 |
| `telekom_security_listbot` | GITHUB | 546 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper` | GITHUB | 52,597 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,122 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,461 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,558 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,735 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,314 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 498,275 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,365 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 77,561 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 332,907 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 249,873 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,618 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,555 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,808 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 16,210 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 34,083 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,099 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 774 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 160,564 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `pourih_pfs_servers_list` | GITHUB | 1,856 | 4.9% | 10 | 2026-12-06 |
| `ian_lusule_proxies` | GITHUB | 2,915 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 392,000 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 233,146 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 315,535 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 772 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,556 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,896 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 20 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,445 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 57 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 85 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 101 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `risaro_checkrkn` | GITHUB | 353,101 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 325,011 | 14.0% | 2 | 2026-12-06 |
| `infosecuniversity_block_list` | GITHUB | 1,456 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 70,955 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 155,806 | 28.5% | 1 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 69,439 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 142,770 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,166 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,239 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 494 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,333 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,118 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,186 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 656 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 543 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 614 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 475 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 785 | 6.0% | 0 | 2026-07-04 |
| `cercatrova21_blocklist` | GITHUB | 10,589 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,678 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 35,213 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,129 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 51,578 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,511 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,155 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 219 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,817 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,091 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,443 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 567 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 654 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 3,380 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 351 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 41,389 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 54,479 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,345 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,081 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 393,194 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,791 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,683 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 374 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,880 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,088 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,050 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,498 | 2.4% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 181,839 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 137 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 860 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,877 | 1.4% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 4,287 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,772 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,726 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 1,935 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 147 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 11,360 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 42,173 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 394 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 630 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,586 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 52,088 | 39.6% | 0 | 2026-12-07 |
| `raphael_attias_clubcyber` | GITHUB | 465,863 | 30.3% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 830 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 372 | 58.1% | 0 | 2026-12-07 |
| `tazboyz16_unifi_blocklists` | GITHUB | 16,845 | 13.4% | 0 | 2026-12-07 |
| `axians_support_fw_blocklist` | GITHUB | 1,785 | 11.3% | 0 | 2026-12-08 |
| `oneoncologyit_palo_alto___blocklist` | GITHUB | 6,069 | 12.5% | 0 | 2026-12-08 |
| `facialwash_repot` | GITHUB | 722 | 33.7% | 0 | 2026-12-08 |

---
*Generiert: 2026-12-08 17:56 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| GitHub Discovery | 0.1 min |
| GitHub Fresh Discovery | 2.4 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 4.6 min |
| Code-/Commit-Suche | 1.6 min |
| Code-Treffer | 0.2 min |
| Kandidaten bewerten | 6.1 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,369 |
| 2-Kandidat | 81 |
| 3-Vorfilter | 9,482 |
| 4-Pruefplatz | 1,281 |
| 5-Bewertung | 769 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 314 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 262 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 189 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 87 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 86 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 85 |
| 2-Kandidat | - | 81 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 5,981 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 2,246 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 459 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 320 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 163 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 152 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 1,281 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 641 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 66 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 33 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 17 |
| 5-Bewertung | ANGENOMMEN | 4 |
| 5-Bewertung | nicht bewertet (Zeit abgelaufen oder bekannt) | 3 |