# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-14 03:39 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 4 |
| Kandidaten gesamt | **11130** |
| davon GitHub (Topics+Code) | **10926** |
| davon GitLab | **204** |
| davon Awesome-Lists | **2430** |
| Tools/Libraries vor Eval gefiltert | **1005** |
| davon Hard-Reject (awesome-Liste etc.) | **163** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3247** |
| Vorfilter: DI-/IoC-Bibliotheken | **2** |
| EVAL-Kandidaten (nach Stratifizierung) | **989** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **958** |
| davon angenommene Repositories | **3** |
| davon abgelehnte Repositories | **955** |
| Neu angenommene Feed-Dateien | **3** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **167** |
| Abgelehnte Repositories (dieser Run) | **955** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **170** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (7 Quellen) | **475890** |
| SQLite-Refresh-Cache-Hits | **104/169** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **754** |
| Falsche Größe (<30 / >2,000,000 IPs) | **81** |
| IP-Datei veraltet (>21d, Proxy >5d) | **71** |
| Repo zu alt (>30d) | **39** |
| Overlap mit HQ-Feeds zu gering (<20%) | **7** |
| False-Positive-Rate zu hoch (>5%) | **1** |
| Sonstige | **1** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `auss_knf_ioc_blocklist` | 11,840 | 2 % | 0.0 % | 0 T | 2,320 | – | ❌ Overlap 2 % < 55 % |
| `cybersecuritymsip_threat_intelligence` | 9,767 | 2 % | 0.0 % | 0 T | 7,602 | – | ❌ Overlap 2 % < 55 % |
| `fauzan_ship_it_brengsek_ip` | 471 | 55 % | 0.0 % | 0 T | 113 | – | ❌ Overlap 55 % < 55 %; nur 471 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `cybersecuritymsip_threat_intelligence` | [cybersecuritymsip/threat-intelligence](https://github.com/cybersecuritymsip/threat-intelligence) | GITHUB | 9,767 | 2.4% | 0.0% | 0 | 🆕 NEU |
| `fauzan_ship_it_brengsek_ip` | [fauzan-ship-it/brengsek-IP](https://github.com/fauzan-ship-it/brengsek-IP) | GITHUB | 471 | 54.8% | 0.0% | 2 | 🆕 NEU |
| `auss_knf_ioc_blocklist` | [auss/knf-ioc-blocklist](https://github.com/auss/knf-ioc-blocklist) | GITHUB | 11,840 | 1.7% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danieldejager/ports-logistics-threat-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Towfienes/TDTU-Coursework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vvuefdl/Blacklist-IP-Repository` | GITHUB | Overlap zu gering: 1.0% |
| `AhmadAnasweh/RAMBreaker` | GITHUB | IP-Datei 23d alt |
| `joelbtr/acme-threat-modeling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Geekmaster-General/IOCs` | GITHUB | IP-Datei 1421d alt |
| `ExabeamLabs/new-scale-content-hub` | GITHUB | IP-Datei 432d alt |
| `akamai/akamai-security-research` | GITHUB | Zu alt: 264d |
| `blacklotuslabs/IOCs` | GITHUB | Zu alt: 68d |
| `sophos/solarwinds-threathunt` | GITHUB | Zu alt: 1997d |
| `wiz-sec-public/wiz-research-iocs` | GITHUB | Größe: 0 IPs |
| `huntresslabs/threat-intel` | GITHUB | IP-Datei 186d alt |
| `infobloxopen/threat-intelligence` | GITHUB | IP-Datei 550d alt |
| `SophosRapidResponse/OSQuery` | GITHUB | Zu alt: 647d |
| `microsoft/mstic` | GITHUB | IP-Datei 1330d alt |
| `LearningKijo/KQL` | GITHUB | Zu alt: 752d |
| `WithSecureLabs/iocs` | GITHUB | Zu alt: 109d |
| `NVISOsecurity/nviso-cti` | GITHUB | Zu alt: 521d |
| `bitdefender/malware-ioc` | GITHUB | IP-Datei 306d alt |
| `Cymmetria/CymmetriaResearch` | GITHUB | Zu alt: 3686d |
| `anpa1200/adversarygraph` | GITHUB | IP-Datei 168d alt |
| `WormW/nikke_malware_analysis` | GITHUB | Zu alt: 40d |
| `Still34/malware-lab` | GITHUB | IP-Datei 450d alt |
| `Logisek/ThreatHunting` | GITHUB | Zu alt: 420d |
| `ptrickyy/honeypot-field-study-2026-04` | GITHUB | Zu alt: 240d |
| `Panussu/HackathonGroup3` | GITHUB | Zu alt: 184d |
| `chensy618/HoneyFarm` | GITHUB | Zu alt: 475d |
| `BakerWomack/MultiFactor` | GITHUB | Zu alt: 398d |
| `minhhuysgdev/LLM-TKIG` | GITHUB | Zu alt: 469d |
| `djanluka/FuzzyClassification` | GITHUB | Zu alt: 2104d |
| `filipacarreira/streamlit_football_analytics` | GITHUB | Zu alt: 560d |
| `dcnb/working-sa` | GITHUB | Zu alt: 1285d |
| `Mohd-Taqiuddin/Data-Collection-Bounty-Metamorphosis-` | GITHUB | Zu alt: 1548d |
| `JPCERTCC/GobRAT-Analysis` | GITHUB | Zu alt: 1089d |
| `Zimperium/Iranian-banking-malware` | GITHUB | Zu alt: 1112d |
| `Silent-Push/IOCs` | GITHUB | Zu alt: 2062d |
| `DimChris0/LoRa` | GITHUB | Zu alt: 3113d |
| `MohammadEmad2003/LogSherlokFinal` | GITHUB | Zu alt: 263d |
| `nautilus-aqua/Kinsing-Indication-of-Compromise` | GITHUB | Zu alt: 1049d |
| `MinaTaraghi/MSR_Replication_Project` | GITHUB | Zu alt: 1460d |
| `Ketankamboj/Malicious_ip_detector` | GITHUB | Zu alt: 575d |
| `lamps-lab/knowledge-gain` | GITHUB | Zu alt: 154d |
| `Zhengtat/Final-year-project` | GITHUB | Zu alt: 41d |
| `deeppatel710/WikiDocumentClassification` | GITHUB | Zu alt: 2864d |
| `iCSawyer/NLPerturbator` | GITHUB | Zu alt: 544d |
| `RDeconomist/observatory` | GITHUB | Zu alt: 776d |
| `Arjun-html/NLP-on-Brent-Signals-Prototype` | GITHUB | Zu alt: 171d |
| `mzajdela/Databases_Final_Project` | GITHUB | Zu alt: 565d |
| `ate47/mwiii-source` | GITHUB | Zu alt: 503d |
| `jeremydumalig/Chicago-Analytics` | GITHUB | Zu alt: 1287d |
| `zkx06111/llm_priming` | GITHUB | Zu alt: 1293d |
| `hculpan/csvtojson` | GITHUB | Zu alt: 1580d |
| `christophergandrud/EIUCrisesMeasure` | GITHUB | Zu alt: 3535d |
| `vinhnch/IOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jwyGithub/cloudflare-best-ip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taras-bel/dnshive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sezey/pi-hole-blacklist` | GITHUB | Größe: 0 IPs |
| `johnnyliat/v2ray-rules-dat-enhanced` | GITHUB | FP-Rate: 86.7% |
| `AtlasFO/Atlas-Community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `venerasf/Venera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mheidari98/.proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peasoft/NoMoreWalls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getnyx/nyx` | GITHUB | IP-Datei 233d alt |
| `akha-security/akca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonish/evebox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoblerWorks-HQ/IRONSIGHT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `turbot/tailpipe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `modern-python/that-depends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `malwaredb/malwaredb-rs` | GITHUB | IP-Datei 138d alt |
| `coreruleset/go-ftw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/missing-cve-nuclei-templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tikoci/routeros-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `masterhej/cybercenter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikaozhao-dot/hardfence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ExRecon/exrecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DNSZLSK/muad-dib` | GITHUB | IP-Datei 39d alt |
| `Bes-js/public-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodeClarityCE/codeclarity-dev` | GITHUB | Größe: 0 IPs |
| `maldevo/rehunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nishu2402/HEAVEN-GeoIntel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `melillopietro/SentinelWP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nattsukun/Enixera-Sec-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marioleal/exploitwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmet-Dedeler/free-north-korea` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hal-c2/hal-c2` | GITHUB | IP-Datei 35d alt |
| `theantipopau/xteve-reborn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linusxiong/ggboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AHS-Mobile-Labs/Permission_Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MisakaTAT/QBridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kun9497/assay` | GITHUB | Größe: 1 IPs |
| `Maracuya4263/curru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vanwthanhh/velora-threat-vector-mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nimstead/assure` | GITHUB | IP-Datei 49d alt |
| `amirsepehrti/Mikrotik-Wireguard-Generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XDOTDEX/dex-browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grvhy/Groovix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cantstop113/sweepcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FatFatYoung/PortFleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `puul3892/cloudsilk-9929-frankfurt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhilGoode/honeypot-field-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cookingwithsimon/ProDHCPServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grind-fyi/Software-Jobs-Canada` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hriti1k/detecting-phishing-cyber-fraud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abrahavv/Firewall-Pre-Trade` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dgtlchika/trace-leftover` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justnpcx/starveil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RunTimeAdmin/sbomix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `richardpblair/Home-Lab-Setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tdinh-dev-sec-scientist/wazuh-detection-engineering-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JazenaYLA/n8n-ecosystem-unified` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aSauerwein/sheet-happens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rangana-SecurityProject/-Threat-hunting-with-advanced-KQL-and-Sentinel-automation-with-Playbooks-and-AI-driven-SOAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `austinhttps/ndrcapstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aartiself01/EvoTron-Network-IP-Scanner-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dat2503/agent-intel-x402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Renato-python/aws-security-audit-la` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `studennikov-serg/smartloader-c2-tracker` | GITHUB | Overlap zu gering: 0.0% |
| `dale-sapalonah/artex-threat-intel` | GITHUB | Overlap zu gering: 1.5% |
| `agit8or1/pr0tect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raychanpmp/endless_AI_agent_playground-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `weephole/weephole` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `takano32/rust-http-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HU123456-pro/pump-sharpest-trader-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SaudM/qq-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `esutwo/EdTechBlockFeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tony-digitalcreate/tiks-career-board` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OV2294/Case40_Suspicious_Login` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YusufWardany/ton-iot-network-intrusion-detection-attack-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abayate/nextgen-job-board` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deagletworks/Deagletworks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `philipsteve431/threat-intel-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d00d123/site-health-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ludo-edl/agoude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Petkub/C2_MOCK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theomegabit/threat-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dbltoe/Bot_Triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `makinamike/phishing-analysis-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nexus2sick/Nexus-Stock-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grisetio/latch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actions-marketplace-validations/glance-labs_glance-scanner-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gonzalodiascenzi/threat-intel-bulletins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jiguangbi/arcus-open` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sealmindset/threats-it` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `julianzrn990-web/agent-transcript-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abyssey/secret_scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vorametsun/set100-stage-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laifubin/dingtalk-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavizeraXxx/cyber-bruteforce-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ISAGOGE-TECNOLOGIA/kali-medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eyadhossam989-cyber/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cwinder88/city-of-gotham-soc-assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jburnleycyber/JBurnleyCyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VAHPEM/mast` | GITHUB | Größe: 0 IPs |
| `reypapin/dga-type-cascades` | GITHUB | IP-Datei 54d alt |
| `hanqin-lyu/project-M365-BEC-IR-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y637F9QQ2x/net-order` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoFenk/ptvr-node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.Blog` | GITHUB | IP-Datei 37d alt |
| `OpenVibers/OpenVibe.News` | GITHUB | IP-Datei 37d alt |
| `grind-fyi/Software-Jobs-UK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boscolam/SecurityNewWeb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zoyanigar/phishing-url-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karollyneaparecidapinheirogome-droid/ai-soc-threat-triage-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cannergtfo-commits/blazar-bot-chain` | GITHUB | IP-Datei 6d alt |
| `Oscarlopezbolanos/secure-bare-metal-private-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radar-asm/radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhaoweiqiange-jpg/agentguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yz992/sentinel-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevinmekic/defender-xdr-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CristoferLopezAvilez/soc-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IlkerUnver00/crabwalk` | GITHUB | IP-Datei 64d alt |
| `neilweitzel/xevents` | GITHUB | IP-Datei 82d alt |
| `Dongjeen/authwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saahilgoel/website-security-checklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saahilgoel/rootscan-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `portrino/cms-observer` | GITHUB | IP-Datei 26d alt |
| `musalem/FreeMikroTikSecurityScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HalxDocs/pkgV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JakubKielar/skaner-podatnosci-windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LOIC-only-one/Script-Image-Scanner-Docker-zabbix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thwomp-io/debuff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amtraorek/secops-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DustyStudy/cs-iis-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AHMEDSAMI11/security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7i77ux/secure-mail-provider-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaulFinestres/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xyio24/erp-omvi-wifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LOIC-only-one/Mikrotik-default-lan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soarespaullo/mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `battleace12-collab/free-proxy-sources` | GITHUB | Proxy-Rohscan: 9.4% Cloudflare-IPs (max. 3%) |
| `songjian/TGfind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `katelynnwaggoner74/soc-home-lab` | GITHUB | Größe: 0 IPs |
| `eduolihez/kev-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ruby570bocadito/bluetardigrade` | GITHUB | IP-Datei 32d alt |
| `sbezpalov/easy-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `libre-devops/terraform-azurerm-agfw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kene220/x402-devscout-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baldwinsung/macsec-menubar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evgen5sf/pscan-bounded` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s3rgeym/stealth-port-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cwinder88/digital-forensics-dfcs605` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nixbys/spidergraph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Will1004/blue-team-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/breaches` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noirstackllc/iocforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `narrowstacks/flexdrum` | GITHUB | Größe: 0 IPs |
| `companionintelligence/Companion-Scan` | GITHUB | Größe: 0 IPs |
| `alamone/plustek-s30-naps2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cajaledu/scanexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `funkypitt/readers-scanner-desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Spillebulle/Bulle-Block` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blaeste/RateMe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noctiro/disaster-alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markmini1234/ARTEX-Ultra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArmadaOS-Freedom/armadaos-freedom` | GITHUB | IP-Datei 38d alt |
| `hollisorg/iv-studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Makio64/ultra-text` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lifan-builds/poe2brain` | GITHUB | Größe: 0 IPs |
| `kvdzidev/kagicyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akari-sora/synology-nas-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chainski/AES-Encoder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luminger/balatro-switch-rce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `J0hnTh3Kn1ght/ExploitDB-Hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `efchatz/WPAxFuzz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AabyssZG/NemesIIS-CVE-2026-142748` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sub-store-org/Sub-Store` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReaJason/No-One` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AabyssZG/WebShell-Bypass-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipverse/as-metadata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xXLoneWolf589Xx/snoop-recon-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gebruder/wirken` | GITHUB | Größe: 0 IPs |
| `logtide-dev/logtide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sec-Link/Argus-Agentic-SOC-Platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeemok/better-npm-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hijam-git/Porda-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BBuf/Darknet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GoodbyteCo/Letterboxd-Watchlist-Picker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xunholy/k8s-gitops` | GITHUB | IP-Datei 294d alt |
| `szinn/k8s-homelab` | GITHUB | Größe: 0 IPs |
| `xxh/xxh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyperb1iss/unifly` | GITHUB | Größe: 0 IPs |
| `Crypto-Spartan/unifi-search-tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freifunk-gluon/gluon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `astro/nix-openwrt-imagebuilder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msjonker/netui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zemidala/nfqws2-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lynxthecat/cake-autorate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vernesong/OpenClash` | GITHUB | IP-Datei 216d alt |
| `BSI-Bund/Stand-der-Technik-Bibliothek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Exploit-Garbage/Plumb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwrt/procd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dicklesworthstone/frankengit` | GITHUB | IP-Datei 52d alt |
| `Dicklesworthstone/franken_surveillance_system` | GITHUB | IP-Datei 25d alt |
| `skka3134/Free-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agentrail-co/software-factory` | GITHUB | Größe: 0 IPs |
| `willturner-maker/resolve-ai-workflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kraloveckey/ghostpack-binaries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `regulad/Blackb0x--` | GITHUB | IP-Datei 82d alt |
| `hazcod/appleworm` | GITHUB | Größe: 0 IPs |
| `dkssudgo112/dynamic-immunity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toreamun/victorsmartkill-homeassistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `00nx/exodus-decryptor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hack3ric/flow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `listicktv/listick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NUISTHaiyangYu/BackdoorMBTI` | GITHUB | IP-Datei 532d alt |
| `genoryn/genoryn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lingfish/ollama-deb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbgarSim/sieve-aml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AeroAlpine/Air-Client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sudoevolve/aino-player` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H20Zhang/Agent-Benchmark-Radar` | GITHUB | Größe: 0 IPs |
| `cspencer49519/OpenD74` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dguedry/stagerig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abbott/hardn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `event4u-app/agent-config` | GITHUB | IP-Datei 45d alt |
| `zemidala/nfqws2-strategies` | GITHUB | IP-Datei 34d alt |
| `rustuxdev/Rustux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jwardsmith/Penetration-Testing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kixel-ai/rind` | GITHUB | Größe: 0 IPs |
| `admonstrator/glinet-firmware-overview` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dennis-Otto/paperless-sync` | GITHUB | IP-Datei 21d alt |
| `wittypluck/ha-unifi-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SmartClouds/Runova` | GITHUB | Größe: 1 IPs |
| `ReliableAgent-Tools/shadow-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hunghvu/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sply-Dev/openwrt-archer-ax23-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LionHub-Pino/AzureVM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nullkristaps/libreOSINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nuuuwan/gov_lk_web_auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesccupps/UnifiStockWatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yudharn/Porting-HyperOS-Marble` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shellmann/nextcloud-moviedb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MENGUEDAVIS/silentdiff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShadowWhisperer/Fix-WinUpdates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MarkTauber/evalsploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svetlyobg/Hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `legitbizXYZ/doxxx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vulnogram/Vulnogram.github.io` | GITHUB | Größe: 0 IPs |
| `Darknetzz/UniFi-Backup-Explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Illuminfti/kizuki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bogdan8266/h616-board` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `insper-riscv/Insper-RISC-V` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bobberdolle1/unbound` | GITHUB | IP-Datei 266d alt |
| `gostudio-ai/curated-black-friday-cyber-monday-deals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kerkov-Security/kerkov` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `btaub/misc-scripts` | GITHUB | IP-Datei 1159d alt |
| `fleurdeur/Schnitt` | GITHUB | IP-Datei 31d alt |
| `ambercaravalho/tcl-flip-4-android` | GITHUB | IP-Datei 43d alt |
| `mission-kit/mini-runner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bluesaphire76/sovereign-ai-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wootehfook/BoxdBuddies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vighnesha-os/intuence` | GITHUB | Größe: 0 IPs |
| `handsomeme1688-web/netease-cloud-music-for-Linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piklen/manmankan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gmchande/omarchy-stonks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodigoSH/LastHelp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grind-fyi/Software-NewGrad-Canada` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ishioni/dexd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zackattackly/brute-force-recomp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pyzahl/PySyzygos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tushroy/NodePilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `francoatmega/google-project-zero-notes` | GITHUB | Größe: 0 IPs |
| `ImSammyTTV/Panda-State` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faycalbaklouti/qubes-os-security-lab` | GITHUB | Größe: 0 IPs |
| `arrssenne/wallpaper-dream` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Darthh/kestrel-autonomy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiaohekj/iplens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LAwLi3tCoding/dsh-approval-review` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axllent/sndmail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertdebock/ansible-role-apt_autostart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rancher/scans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securezeron/cve_reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TITeee/heretix-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhijithshetty12/Cinescape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scott-renny/cyber-operations-center-engineering-program` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Subh10/SNARG-PQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hackingyseguridad/fuzzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johndfowler/burgee` | GITHUB | Größe: 0 IPs |
| `hy7pc8gfmf-dotcom/rocqwash` | GITHUB | Größe: 0 IPs |
| `MuhammadOmarAnsari/phi_eng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `landedjobs/india-tech-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `L0-0LL0-0L/HAX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CoachyBit/apix402data-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bexx1107/Unjess-Go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffgurd888/thet-logos` | GITHUB | IP-Datei 38d alt |
| `01rabbit/Azazel-Edge` | GITHUB | IP-Datei 49d alt |
| `PerryLink/dsh-sherlock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IulianVOStrut/ContextHound` | GITHUB | Größe: 0 IPs |
| `rcbarke/zt-la` | GITHUB | IP-Datei 150d alt |
| `quant-vibe/agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m40Jc001/GitHubReleaseUpdater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `futurepaul/bitcoinmath` | GITHUB | Größe: 0 IPs |
| `examinis-heaven/danu-septi-adi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/Makera-Z1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodeWithMa/watch-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hoang-rio/openwrt-image-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `horace-michael/rpz-ipfire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lehi-Innovation/boardgame-rules` | GITHUB | IP-Datei 38d alt |
| `ricfulop/mit-cba-gigalean` | GITHUB | Größe: 0 IPs |
| `ph7ti/port_openwrt_to_pa200` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajdailey/applesmc-t2-dkms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rforced/ostiole` | GITHUB | Größe: 0 IPs |
| `forestqqqq/dubline-subs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sczitzo/Draftr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `innflows/geo-aeo-papers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hsiawen-hull/NemesIIS-Project` | GITHUB | Overlap zu gering: 18.8% |
| `TRTT-VOYAGE/TheRules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhisheksuvarna782-coder/ABHISHEK_SUVARNA_PORTFOLIO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `landedjobs/new-grad-and-entry-level-tech-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CoreryBlack/AstralLight.Next` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/passwordsim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DTCurrie/houserules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karmakar-rahul/NetworkLogAnalytics-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunnyarelli/isac-ofdm-sensing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coldhighsun/FluxTick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidharrigan/home-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `janpuc/home-ops` | GITHUB | Größe: 0 IPs |
| `klinoklaz/dddos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daodudestiny56-netizen/OAUPASS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p5hgryktp4/rekart-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtanori/com` | GITHUB | Größe: 0 IPs |
| `wwlgray/HomeNetworkMonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Scalza10/taskly-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sriatom/navigator-mcp` | GITHUB | IP-Datei 26d alt |
| `palantir/windows-event-forwarding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hackplayers/4nonimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `twpayne/chezmoi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rootbsd/fridump3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdecrevoisier/Windows-auditing-mindmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `te-k/apkcli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secrary/IDA-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EdOverflow/can-i-take-over-xyz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivan-sincek/penetration-testing-cheat-sheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hideckies/exploit-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a0rtega/metame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IoT-PTv/IoT-PT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bagder/http2-explained` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `integrity-sa/burpcollaborator-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Grayhat-Co/hacker-tracker-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brannondorsey/dns-rebind-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boy-hack/hack-requests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shellster/DCSYNCMonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piaolin/DetectDee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `korczis/foremost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/interactsh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hardik05/Damn_Vulnerable_C_Program` | GITHUB | IP-Datei 1250d alt |
| `JasonMorrow43/ProductLoggingTracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coololivia/clumit-site-preview` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leeeeeeedw/sync2edt` | GITHUB | Overlap zu gering: 0.0% |
| `nuy1224/test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `livinalt/PocketPedal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryancodesit/aryancodesit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `code-wheel/kvmdeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himanny607-boop/laabe-studio-substack-cli-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vaxetherion/Netflix-MyQueen` | GITHUB | Größe: 0 IPs |
| `gustavomhss/hugr_mcp` | GITHUB | Größe: 0 IPs |
| `aoao-works/aleron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SuryaVignesh06/Sakhi-Island` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raghubirmahato/Hack-Dev-Code` | GITHUB | IP-Datei 45d alt |
| `zero-wabot/kashif-prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YinuoWang-ncut/certis-band-retrieval` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `affluendo1/FiveDragons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LiamLiamLiam123/flipOS-pi` | GITHUB | Größe: 0 IPs |
| `blaxcqnes/openvas-metasploitable2-assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lutfifakee-Project/gseer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goddardYYZ/ROYAL-SDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meeaster/opencode-office` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `extremenelson/doneness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muktiaji13/banyux-desktop-remote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kylenelson-Git/socal-fish-charts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `albievan/cactusfs` | GITHUB | IP-Datei 63d alt |
| `muktiaji13/banyux-quick-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gmanldn/smoothcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanioooook/twitch-miner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmed-el5hatib/platmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PavelStsefanovich/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foodsaid/doctrans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ropeaway/ropeaway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ScorpionCodeBr/cypherstack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slotsandclots/The-World-As-It-Should-Be` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kanikapitaliya/DeepShield---Deepfake-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shogotsuneto/monorepo-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brunno13/api-quarkus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thekhurapaatimind/linkedin-job-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mobinabinshun-beep/mobinabinshun-beep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muratbulat/muratbulat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agnanzakariya/WebGuardInspector` | GITHUB | IP-Datei 40d alt |
| `GOSTROGIS/GAME` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NightHawkATL/playbook-studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomato991/cairn-browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joe-dalton-dev/dcc` | GITHUB | Größe: 0 IPs |
| `beratlovesjava/Learning-tools-and-projects-Java-Python-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aquental/testodoc-nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m-usman-k/quantachain-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `belallomar/Biber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daanishali921/SessionLedger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ValitovTimur/FDPOS_Tedval` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ablakely/linux-crackbook` | GITHUB | Größe: 0 IPs |
| `cloga/web-agent-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cascul-blip/Quizzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ExeDevCentral/linux-escritorio-bitacora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Favian-G/security-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nakesreong/retro-ai-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anuragdeshpande/meridian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mustan-Fast/Enterprise-SOC-SIEM-Monitoring-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `avencera/cloudlease` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apor1a/active-directory-homelab-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sisigitadi/MyWebPorto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harakeanata-cmyk/nstp-attendance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UnaRem/ssh-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patricklfds/trim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toscani-tenekeu/litepanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imransetiadi/seamless-vms-migration` | GITHUB | Größe: 0 IPs |
| `jamesplotts/captivescotttie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LodosLawson/locktrace-blockchain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShayneBaugher/firmbom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhandariveer-goat/cadence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kieransimkin/FrameRudiments` | GITHUB | Größe: 0 IPs |
| `BanioX/Rettich` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `westonea252/PiBlocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DevillNotDevil/infofetch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MineagePvP-Spigot/WorldGuard` | GITHUB | Größe: 0 IPs |
| `cybertekdynamic/apex-ai-network-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trip1/transwarp-desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Faris750/faris` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huston-logic/site-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xLaugh/CrispTrim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `funnelcloudservices/browser2onvif` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JazenaYLA/YAOC2` | GITHUB | IP-Datei 265d alt |
| `llzclm1/c2pa-batch-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samanyuk/job-autopilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakub362/wasm-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aquasock/EspressoWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alwaris86/suncomm-o2-pro-m01m43-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabcrowd/holderdistribution` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zackboll/ams-gra-mel-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bagussundaru/digiterra8shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3nr1qu3r3z4/never-say-goodbye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dtphjbooth/ClaudeBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyousaa/peopleos-dpp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bradytrock/truss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skyyuq/tokscale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `francogp/plex-video-organizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t-d-knight/secops-dash` | GITHUB | Größe: 0 IPs |
| `opsonduty/onduty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blockgameentity/nixos-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UrekD/LivingWorld` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justinstorm1/vr-vector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `importedcadaver-dotcom/bear-cub-rampage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camdnn/security-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huston-logic/structural-integrity-engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ValosNiaina/my_portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/sample-day-one-security-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mjfelecio/aw-summary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anmho/x100vi-recipes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmayers11/CompTIA-StudyGuide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xellunexx/effturbocache` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `superions/pingufunk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hshaoob/OhmWard-careers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yavr840/cloudsilk-vps-pricing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arrafi97/makefun-turn-based-tactics-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ekbn79/peya` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laneshetron/arc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsdyer/shieldcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unifyWeb3/tailcall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SergiiChr/chop_chop_meow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CapitalSolutionsConsulting/BloomBitezWebsite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glowingkitty/socialhub` | GITHUB | IP-Datei 30d alt |
| `RM7hsh/SentinelOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Medina0121/spo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abrahamrosas3000/whymoved` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mewtcor/family-blogs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tridha-Consulting/consulting-landing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rajkumar-Ravichandran/knowledge-graph-data-agent` | GITHUB | Größe: 0 IPs |
| `liveweird/hammurabi` | GITHUB | IP-Datei 23d alt |
| `Edwinbm/auditoria-seguridad-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `allengoldon/allengoldon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sklzygit/Hatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TerminalNator2000/cutforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mblindsey/taperbench` | GITHUB | Größe: 0 IPs |
| `nickmac25-cyber/dynasty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmySkz/AmySkz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ringosec/foundation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShriyansJ/Megan_Clips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `willschronce/password-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aidenrigali04-ops/Spector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `candidohernandez148-spec/CallGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sheldevv/Morrow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaMaker1291/Non-profit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hippync/ops-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pujwv8/appointwise-cost-review` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Meelaad/cve-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `criercomm/acessrank-combined` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tonyikegod/hotel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dannyhand/Lettersphere` | GITHUB | Größe: 0 IPs |
| `BurnyCoder/training-persona-into-llm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pillar-Chinese-Bible-Church/pcbc-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RuiZhu1/lineshine-tdse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fairchild-dev-corner/fairchild-admin-panel-be` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sorooty/pit-wall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CHarrison100/AI-Agent-Security-Evaluation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhusiev/grass-maps` | GITHUB | IP-Datei 37d alt |
| `medusko/HotBoi` | GITHUB | IP-Datei 34d alt |
| `dtsunami/baffle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akshat187/ai-agent-traffic-detection-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aigroyper/groyp-surfer` | GITHUB | Größe: 0 IPs |
| `Ramguhan-NetSec/Openstack_kolla-ansible_production` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seymour6000-beep/facet-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjanizacorp/myLLMguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cwinder88/cwinder88` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexander213213/yapr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ToastyStoemp/Zollify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coyomii/dsh-fish-stock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cgaonag/Orquesta-launch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alitalipcalikoglu/atc-shortlink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GabrielSsantxz/NineXSite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dokeefe414/March-Madness-Forecasting26-27` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IFTIAHMED01/ET-BERT-Encrypted-Traffic-Classification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ItsNEOx/theellietimes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ogoodchild454545/fang-city-prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1wxxhktop/coffre` | GITHUB | IP-Datei 27d alt |
| `shiva-modugumudi/AD-Security-Operations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r3lik/r3lik-site-pages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `outusuke/metaview` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coblsobr/wordlace` | GITHUB | Größe: 0 IPs |
| `Pitchmarket/Pitchmarket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `medusko/Lagatron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SeizeSsu/embargate-artifact` | GITHUB | Größe: 0 IPs |
| `christopher25725-prog/Tales-of-Tsaragor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michaelsanford/Folio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaulDuvall/factory` | GITHUB | IP-Datei 28d alt |
| `song-nguyet/axiom-latentshark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZouZhengF/Agentic-CO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brayancortes22/carlos-acosta-producciones` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gsoultan/argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samikaz35/CustomObjectWPF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrObadiahEJ/akok` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `junjieyu1999/Aegir_NewWebsite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PQuang207/tf-idf-cosine-similarity-search-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vinisilva0010/Agent-orchestration.` | GITHUB | IP-Datei 49d alt |
| `aimanmalib/aimanmalib` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Valikahn/TryHackMe-Standalone-Challenge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andra-NugraLab/go-organic-gtm-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SakethSagar05/Project-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZhouYixuanRobtic/fetchbench-leaderboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usd-comp-305/project-04-kinsey-oriana-austin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Systecinfo/MiCORE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pikov-vitaliy/pikov-expert-lectures` | GITHUB | IP-Datei 177d alt |
| `franj05/RevisaNET` | GITHUB | Klon-Verdacht: 100.0% |
| `pittigs/farust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JaeHeonLEE-0829/BlackWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fredericowu/aw-app-dj` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fraxinusenviro/o3-landscape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maldonado-research/HDblast` | GITHUB | IP-Datei 26d alt |
| `TheRaptar/Automated-video-creation-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morewebs/KDN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monnaf42mm/Ai-studio-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itxinfei/itxinfei-callcenter` | GITHUB | Größe: 0 IPs |
| `willtwilson/ci-marine-explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scotts-code/network-safety-mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `datatweets/ai-for-research-and-data-gathering` | GITHUB | Größe: 0 IPs |
| `tomato991/cairn-browser-staging` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunbyte16/HackerRank-Orchestrate-December-2k26` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1tbps/doors-componentes` | GITHUB | Größe: 0 IPs |
| `Omar-Koryakin/data-analyst-practice-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sujan-369/My_Drive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khairilaswan/football-touchlines` | GITHUB | Größe: 0 IPs |
| `webinstudio-plugins/webinstudio-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jinxyo8/rust-soc` | GITHUB | IP-Datei 10d alt |
| `TranMinhPhuc220420/chatplt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yhuangjv-create/ClaraEasyExcel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ldocull/K3_P3_control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeandroFernandess/EngendrarSystem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imranrazabozdar/Engine-Fundamentals` | GITHUB | Größe: 0 IPs |
| `solvarhuynh/MDS-Datathon-FTU2-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PureLo/xtesla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soufeokr/Plume` | GITHUB | Größe: 0 IPs |
| `pig1797/vrca-local-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cookiengineer/wifimap-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jessestarkey/Kestrel` | GITHUB | Größe: 0 IPs |
| `mk-knight23/mk-autoapply` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himanny607-boop/laabe-studio-devsecops-book-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `letrungchien/HabitArena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaka612-jpg/seekerflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opstime-labs/mission-control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `petedevop/pagerpete` | GITHUB | Größe: 0 IPs |
| `Nandhakumarsj/TFACD` | GITHUB | Größe: 0 IPs |
| `labeveryday/navigating-ai-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesusignaciob/bash-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `williamwxz/rtlforge-subnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `todoroki-godai/codex-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a1bertnguyen/bill_splitting_PPL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JSmitty37/fuquay-fencing-pros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeyamoorthi/AREE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hendellcosta/auth-enum-bruteforcer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Erlanggemoy/BDT-IMU-ET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dragonblade3k/pitwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aku-Mars/sentinel-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clammet/home-stack` | GITHUB | IP-Datei 50d alt |
| `drakestapleton/omega-loom` | GITHUB | Größe: 0 IPs |
| `yhm138/resume` | GITHUB | Größe: 0 IPs |
| `jeph/apollo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jpdagostin0/NoAntiFeatures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `savich0/github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kushi2-droid/LockIn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zackboll/ams-gra-gige-mel-provider` | GITHUB | IP-Datei 22d alt |
| `hwiVeloper/aegis` | GITHUB | Größe: 0 IPs |
| `eric9n/Sprig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ravindren-sm/coldtrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Domush/antigravity-plugin-registry` | GITHUB | Größe: 0 IPs |
| `rs0325/stratum-vm` | GITHUB | Größe: 0 IPs |
| `Darkernity/tailcheck-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ridwankamil54213-lab/spine-viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajkumar0rk/Crypto-HFT-Engine` | GITHUB | Größe: 0 IPs |
| `AKINNROK/sky-work` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fleetwoodjohnr/simple-connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cisspco/TerminalFix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayasoftpedia/AyaSoft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeorgeTheo99/pi-shared` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yentzuhsun-hue/pe-motion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qkrwldn222/loveApp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `736495764/config-auto-dns` | GITHUB | Overlap zu gering: 0.0% |
| `phuc05569/da-biome-sniffer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prometeucorp/open-litchi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Startlyst/agentic-commerce-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `morandeirachema/PAMv2` | GITHUB | Größe: 0 IPs |
| `johnstonjesse329/slay-my-stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `just2512/video-director` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nhaajtt/confluo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mamend1997/absensinew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josuetorressibaja/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HU3YN/PC-Doctor` | GITHUB | IP-Datei 31d alt |
| `huntermoss/ssh-brute-force-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProfessorJ17/PQAI-Bitcoin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hsiaoyin-peng/evictSpecTime_onRISKV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lxmafromnyc/AI-clothes-application` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxygen-pure/YARP-TB522FU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hwyc888/sslmanger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SANJAY-JOSHI-DEV/Aspiron-Test-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mylessaulibio/stop-authority-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mylessaulibio/agent-incident-ledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isnosai/lab-co` | GITHUB | Größe: 0 IPs |
| `MarionMBC/agentic-dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ripsandsplits/First30-VyOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SEOKD/chiip` | GITHUB | IP-Datei 31d alt |
| `diwangs/homeserver-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JessNco/JavaByte-Nco-edition` | GITHUB | IP-Datei 27d alt |
| `yan418290/autocut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zoe993/MoKuai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josuetorressibaja/josuetorressibaja` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.Tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proyecto-condor/condor-apps` | GITHUB | Größe: 0 IPs |
| `AlexproXD006/nocturne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IteraCompute/agent-skills-mcp` | GITHUB | Größe: 0 IPs |
| `hediipor/HybridShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aabanehsan/promptprobe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wxwya/tailcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sapphire-japan/machine-utility-foundry` | GITHUB | Größe: 0 IPs |
| `dayan-ai/sba-loan-underwriter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcrabadan/cyberforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DCRYPTOVILLE/understory-solana-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khangtran94/datadriven-practice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `obileonardo/foreloop-oss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1dulei/solana-launchpad-autopsy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abelsugebo/abelsugebo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pg4d4m15/pg4d4m15` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `insper-riscv/PlatformApp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmed-Fawzy-code/Data-Mining-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quantran8/vocab-landing-page` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexcsl/checkify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heals-dev/app` | GITHUB | Größe: 0 IPs |
| `proskurnin/NetCurfew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D4-CTM/AnalisisAlgoritmosProyecto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Clixbait/JobPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ultralavos/Zelda1Gambitomizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jack1824/socialadz-videoeditor` | GITHUB | Größe: 0 IPs |
| `mira-gpt/pygdo-video` | GITHUB | IP-Datei 39d alt |
| `jcem0615-rgb/virtual-automation` | GITHUB | IP-Datei 64d alt |
| `dextermos-dev/genesis-bounty-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theguysaccount/findthatdude-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gogoymh/meta-agentic-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhinorescuejason-cpu/ai-video-agent-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kerr20801/nginx-cve-patches` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Life-Helpers/LHI-SITE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZoroPixel/NetGuard` | GITHUB | Größe: 0 IPs |
| `cam123-cpu/Theme-Park-CV` | GITHUB | Größe: 0 IPs |
| `rob901/home-network` | GITHUB | Größe: 0 IPs |
| `OpenVibers/OpenVibe.Trade` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Epistememos/LLM-vs-Ontologies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `staccDOTsol/ftl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garywangda/New-field-to-cover` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ayrton09/bzip2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chrisherr1/portswigger-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xjume/sana-long-tail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adamliq/App_splunk_acs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iacompa/iacompa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thehunfromoz/picklemypaddle-integrations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QQQOrange/Input-Plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asarav/Writer-Copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jfang88/EnterpriseHoneyTokens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xxcw488-arch/jp-home-pool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johncine19/fittracks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MR414N-ID/binance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberresiliencelab/cindera-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mfbmuniz/RangoJa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `greywolf42069/CNetAI.modelnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lepockyio-ops/Pockydetrader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahniolator/Cap-Jump-Mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `max-global-chat/x-group` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KhasziaAja/trust-hash-protocol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zachusa-netizen/finzen-goalwise-investing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vamsibvv/secure-email-gateway-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m4gr4th34/dossier-EUV-001` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prattcmp/Chatter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HORYEZON/horyezon.dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zero6039-code/dewsecure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sharatvikas/ninefold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dotgibson/dotfiles-Debian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adrian1715/video-editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loudmumble/pry` | GITHUB | IP-Datei 271d alt |
| `netvincennes/proappli_browser` | GITHUB | Größe: 0 IPs |
| `baekjuyoung/subway-order-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FlutterGenerator/MiFlash20220507` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Melhassen/Melhassen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prmtrigo/advent-of-cyber-2026-day-13` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simou-blh/dexai-dns-exfiltration-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaurya63-git/verioax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jhatzimalis/LazyOSINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aedot/home-ops` | GITHUB | IP-Datei 194d alt |
| `proyecto-condor/condor-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JuneMetz/EDLKeyWordFinal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DustyStudy/DustyStudy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/reliability` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acuteflower/luzlink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QNTKYA/quantkya` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robeiain/EDLs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ismael03-Dev/HedgehogGPT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitdeeper16/ResilienceDynamics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ryuchen/FireWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexmercer-projects/sintel-edit-reel` | GITHUB | Größe: 0 IPs |
| `alexwuhao/military-forum-kb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alaskaintel/alaskaintel-json` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wagimanhbh-tech/Dashboard-Habeha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ha-anna/VisionX_CXR-CAD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KartikR0001/AegisFusion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RIP09/FitStreak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gitinclo/Voxel-Realms-RPG-Open-World-MMORPG-Castle-Warfare` | GITHUB | Größe: 0 IPs |
| `hulkbai-beep/ai-engineer-enhance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Insomnium-Eye/SagesOfOzvaram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `repo-nextbridge/forge-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dezoxy/flodni` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexb1200/systemic-evals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdElazizYasser2/MeetSpace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bxgh-team/colliecut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7at7ut-othmn/7at7utX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `verticeshq/india-entry-level-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shake2313/GABES` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kociubi/risk-studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yspennstate/math-brain-public` | GITHUB | IP-Datei 43d alt |
| `datarobot-oss/cve-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pablo-Sec/noc-lab-zabbix-grafana` | GITHUB | Größe: 0 IPs |
| `dexteon/cve-2026-143204-linux-socket-uaf-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SannyDermawan/Shillboard` | GITHUB | Größe: 0 IPs |
| `JackO200/Spectrology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naadaa87/rulerule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zahrakhorram2314-del/spera-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pfenerty/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actions-marketplace-validations/manhnv-vnext_authwarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DanielaBartoshuk814/user_orders` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomasmgfeller/x6-spectral-astrolabium` | GITHUB | IP-Datei 47d alt |
| `lorenzballe/knowit` | GITHUB | Größe: 0 IPs |
| `danielmely/KashCow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thermitehash/ha-unifi-connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeorgiSharkov/GeorgiSharkov.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mischa-thisness/PhysProof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaio2571/IARoadMap-for-Projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamamh66/discovering-is-not-recovering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bezsnu1/perelki` | GITHUB | Größe: 0 IPs |
| `bensynapse/n8n-nodes-livetennisapi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jun-kyu-LEE/coding_test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heshanthar-boop/sri-lanka-grid-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adrianoforlin/novapay-infra-ops-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ggdhzdx/anti-goodhart-awf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JazenaYLA/JazenaYLA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gazitofu/lab-wiki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zyvorai/kavira` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohilutture/cpp-matching-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msaifuddin/re900xd-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aneesh495/governor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alaunay/packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fredsm/LILYGO-T-WATCH-ULTRA-X-CALLISTO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chenmu2024/Website-Starter-Standard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elrorro334/aws-hack-corte-limpio-back` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `james-mcshane/james-mcshane.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `landedjobs/machine-learning-engineer-jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmed-Abdrebbi/InHome----APP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chokkam99/score-orbit-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wtxstudy-rgb/SistemaWTX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChrisMunnPS/unimapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmediatech/skopos-dist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mk47brutal/VexRust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabriel-q7/atala-linux-EDR` | GITHUB | Größe: 0 IPs |
| `kazeemabubakri20255-prog/kazeemabubakri20255-prog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mluzum/SCOPE` | GITHUB | IP-Datei 44d alt |
| `areed145/fuzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lfjuarez/novapay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FreddyMukkath/ticwatch-pro3-ultra-asteroidos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raphaelcharriez/youtube-to-3d-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LiberBinjio/LimitUp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kadet-hub/generators` | GITHUB | IP-Datei 39d alt |
| `stinxts/SkuaSim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `henrykauanr-ops/DIO-brute-force-security-lab` | GITHUB | Größe: 0 IPs |
| `Grumpified-OGGVCT/GrumRolledToo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bricify/mail-stalwart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fsfbolivar/aws-sales-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JINGJAYHUANG/patchline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `safeerOS/Safeer-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vaibhav-barman/triagent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juardilag/NM-TWA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Llaminar/ml-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `candas-agent/foc-testbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zackruce/trading-research-papers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yassinebenlagha7-svg/ambylopia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SinonApp/FOCA-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arnav2293-afk/mqtt-iot-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alderwang06/SA-DNN-LFG-Intrusion-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jcliff01/picket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vuminhhoa/macsentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ved-sec/ved-sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paulusesthis/trenchfun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `04Malickou16/Malick-Kamara-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2k-cpu/REA-AC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bsnwgit/pktwifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aabel3/Load-Balancing-with-iptables-and-Apache-on-AWS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Topnz/CrowdControl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `computacion-grafica-2026-2s/marketplace-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChunPingWang/aws-landing-zone-poc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BartoszPreus/Wydarzenia-i-zapisy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxbfnohom/oxbfnohom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veora-sizen-dev/anthropic-cybersecurity-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actions-marketplace-validations/kvdzidev_kagicyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ai-turn/security-news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cLLeB/gear-packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phantomthedevss-bit/phantom-cyber-defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jersuxsss/vibepoll` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wisdometarigbenu/EtarigbenuWisdom-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ebonhawk3829/kishizu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marmot7775/email-header-decoder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Br10Consultoria/FastNetMon` | GITHUB | IP-Datei 40d alt |
| `AMEST/landing-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `homelabki/Orbo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhalaa/pr-agency-email-readiness-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cran/faissR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashyamctommy-eng/PORIOTKESHOPIFYBOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpiderX09/Pluck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MZeeshan7474/htcca-open-world-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ironfin-dev/jotsort-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yazilimbaysoz-svg/baysoz-mailauth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anil-shr/anilstha-cms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ignituxhelder-hub/ignitux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pablo-100/OCTUPUS-MCP` | GITHUB | Größe: 0 IPs |
| `Exalt24/wordpress-elementor-lab` | GITHUB | Größe: 0 IPs |
| `TechGuardCoders/nk-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HiitCat/gowitness-redamon-integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Moo-Ehab/Moo-Ehab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErikBPF/homelab-iac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `testaolivier10-del/testaolivier10-del.github.io` | GITHUB | IP-Datei 43d alt |
| `jmarsik/proxmox-templates-linux-cloudinit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KevinChen077/openwrt-archer-ge550` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ebakke84/links` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `standardgalactic/admissibility-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pedrotavaresbj42-gif/Random-x-cifra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaryond/ot-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naseef786/360kids-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reptilebrain/xtm330-lcd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kovax00/Kovax00` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `libre-devops/terraform-azurerm-sentinel-automation-rule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `libre-devops/terraform-azurerm-sentinel-workbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `libre-devops/terraform-azurerm-sentinel-watchlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `libre-devops/terraform-azurerm-sentinel-data-connector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `libre-devops/terraform-azurerm-sentinel-alert-rule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alorentiar/cybersec-learning-resources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Axe1592-code/Thread-Monitor` | GITHUB | Overlap zu gering: 0.2% |
| `animesh11206/Kartoos-Recon-Automation` | GITHUB | Größe: 0 IPs |
| `viditkhedekar/Growency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hgardel/hgardel.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vicentemilio/wazuh-zabbix-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErickFerrari9/Lab-de-Forca-Bruta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadhamoud/main` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fave-X/venier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xgbtxy/ton-omniston-ai-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,823 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 2,898 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 3,489 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 936 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,589 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 219,056 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,352 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,674 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,641 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,879 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,795 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,193 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 285 | 12.8% | 109 | 2026-11-29 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `criticalpathsecurity_public_intelligence_feeds_avanzato_c2` | GITHUB | 18,600 | 0.4% | 133 | 2026-12-08 |
| `telekom_security_listbot` | GITHUB | 551 | 13.6% | 22 | 2026-12-06 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,512 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 116,867 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 114,660 | 0.2% | 36 | 2026-07-05 |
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
| `pourih_pfs_servers_list` | GITHUB | 3,099 | 4.9% | 10 | 2026-12-06 |
| `lycosa9527_mindgraph` | GITHUB | 8,985 | 30.9% | 4 | 2026-12-08 |
| `ian_lusule_proxies` | GITHUB | 2,778 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 401,094 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 235,236 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 318,015 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 777 | 14.1% | 5 | 2026-11-29 |
| `bgrimm_github_cybersec_ioc` | GITHUB | 25,376 | 48.5% | 3 | 2026-12-08 |
| `blu_teams_bloqueos` | GITHUB | 9,257 | 24.9% | 1 | 2026-12-09 |
| `aptwatcher_aptwatch` | GITHUB | 596,846 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,896 | 1.1% | 5 | 2026-11-29 |
| `mehdi_hexing_http_proxy` | GITHUB | 12,988 | 94.6% | 3 | 2026-12-10 |
| `mehdi_hexing_http_proxy_raw_http_tls` | GITHUB | 8,551 | 23.8% | 3 | 2026-12-10 |
| `turntuptechnologies_iocs` | GITHUB | 10 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,464 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 98 | 97.4% | 4 | 2026-05-24 |
| `securitylist1568_fortigate` | GITHUB | 84 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 41 | 71.2% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `lokadns_tik` | GITHUB | 355,068 | 16.5% | 1 | 2026-12-09 |
| `risaro_checkrkn` | GITHUB | 431,385 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 376,299 | 14.0% | 2 | 2026-12-06 |
| `fauzan_ship_it_brengsek_ip` | GITHUB | 471 | 54.8% | 2 | 2026-12-14 |
| `secopsovl_ioc` | GITHUB | 16,832 | 13.9% | 0 | 2026-12-09 |
| `infosecuniversity_block_list` | GITHUB | 1,462 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 84,745 | 1.4% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 182,231 | 28.5% | 1 | 2026-11-29 |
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
| `cercatrova21_blocklist` | GITHUB | 11,031 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,966 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 35,257 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,257 | 9.3% | 0 | 2026-09-13 |
| `claudiusdecimius_threatfox` | GITHUB | 56,132 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,815 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,925 | 46.9% | 0 | 2026-10-25 |
| `edanwong_ip_list` | GITHUB | 237 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,831 | 35.9% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,072 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,085 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 15,199 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 613 | 55.9% | 0 | 2026-11-30 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 19,087 | 0.9% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 6,068 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 384 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 47,777 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 54,511 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,167 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,157 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 406,353 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,821 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 12,274 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 429 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,881 | 2.0% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 58 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,076 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 15,054 | 2.4% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 208 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 937 | 55.0% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 4,757 | 64.0% | 0 | 2026-12-06 |
| `zcsoc_az_zal_blocklist` | GITHUB | 4,774 | 4.4% | 0 | 2026-12-07 |
| `antanagit_antana_blacklist_ip` | GITHUB | 1,727 | 3.8% | 0 | 2026-12-07 |
| `zabbixsti_ips` | GITHUB | 124 | 67.7% | 0 | 2026-12-07 |
| `cristianmvper_forti_blacklists` | GITHUB | 2,045 | 24.5% | 0 | 2026-12-07 |
| `universalsewingsupply_ip_blocklist` | GITHUB | 147 | 63.3% | 0 | 2026-12-07 |
| `chawkr_iocs` | GITHUB | 378 | 17.7% | 0 | 2026-12-07 |
| `nasiadkamaciej_web_abusers` | GITHUB | 8,746 | 44.6% | 0 | 2026-12-07 |
| `razorlabs_blacklist` | GITHUB | 42,679 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 396 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 655 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,715 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 50,965 | 39.6% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 864 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 328 | 58.1% | 0 | 2026-12-07 |
| `axians_support_fw_blocklist` | GITHUB | 1,794 | 11.3% | 0 | 2026-12-08 |
| `oneoncologyit_palo_alto___blocklist` | GITHUB | 6,787 | 12.5% | 0 | 2026-12-08 |
| `facialwash_repot` | GITHUB | 722 | 33.7% | 0 | 2026-12-08 |
| `germanyague_blocklist` | GITHUB | 128 | 39.0% | 0 | 2026-12-08 |
| `araskargo_ioas` | GITHUB | 5,106 | 80.6% | 0 | 2026-12-08 |
| `socwexler_iocswexler` | GITHUB | 997,568 | 11.1% | 0 | 2026-12-08 |
| `socwexler_iocswexler_ioc_no_catalogado` | GITHUB | 10,684 | 58.0% | 0 | 2026-12-08 |
| `kpnsec_iplist` | GITHUB | 7,985 | 26.7% | 0 | 2026-12-08 |
| `l4ys0n_my_public_blacklist` | GITHUB | 9,407 | 18.7% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list` | GITHUB | 2,785 | 40.9% | 0 | 2026-12-08 |
| `nasbmss_nasb_ip_blocking_list_cidn18171314_ipblocking` | GITHUB | 2,171 | 48.0% | 0 | 2026-12-08 |
| `redblue232_threat_feed_publisher` | GITHUB | 132 | 83.9% | 0 | 2026-12-08 |
| `malwareontap_malwareontap_iocs` | GITHUB | 3,160 | 63.6% | 0 | 2026-12-08 |
| `lffdll_mikrotik` | GITHUB | 521 | 77.3% | 0 | 2026-12-08 |
| `carebigon_threat_feeds_iocs` | GITHUB | 273 | 74.1% | 0 | 2026-12-08 |
| `goredhell_blacklisted_ips` | GITHUB | 4,323 | 72.5% | 0 | 2026-12-08 |
| `agp_inf_rst_public` | GITHUB | 22,577 | 49.8% | 0 | 2026-12-08 |
| `proshiba_research_bench` | GITHUB | 7,980 | 2.7% | 0 | 2026-12-09 |
| `si_infra_blocklist` | GITHUB | 8,807 | 4.5% | 0 | 2026-12-09 |
| `infra_infinetworks_badip` | GITHUB | 749 | 21.1% | 0 | 2026-12-09 |
| `monitorapp_aicc_feed_attacker_ip` | GITHUB | 200 | 36.0% | 0 | 2026-12-09 |
| `tkolaski_ans_blocked` | GITHUB | 1,356 | 41.7% | 0 | 2026-12-09 |
| `globus_intr_lists` | GITHUB | 4,590 | 5.1% | 0 | 2026-12-10 |
| `ozuedu_blacklist_txt` | GITHUB | 5,875 | 20.8% | 0 | 2026-12-10 |
| `bnlktm_ipblock` | GITHUB | 4,209 | 7.6% | 0 | 2026-12-10 |
| `enapor_fortigate_feeds` | GITHUB | 12,688 | 25.8% | 0 | 2026-12-11 |
| `redinheaven_ssh_tarpit_blocklist` | GITHUB | 11,359 | 49.3% | 0 | 2026-12-13 |
| `chezokid44_ip_block_list` | GITHUB | 67 | 93.5% | 0 | 2026-12-13 |
| `ps1985sw_blocklists` | GITHUB | 211 | 24.2% | 0 | 2026-12-13 |
| `lithographic_communications_pfsense_blocklist` | GITHUB | 5,955 | 24.1% | 0 | 2026-12-13 |
| `itsecops_groms_external_blocklist_feeds` | GITHUB | 5,062 | 4.2% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list` | GITHUB | 46,950 | 64.4% | 0 | 2026-12-13 |
| `liderredcro_ip_black_list_argus_ips_threat` | GITHUB | 43,485 | 54.8% | 0 | 2026-12-13 |
| `kubehive_net_blocklists` | GITHUB | 402 | 85.3% | 0 | 2026-12-13 |
| `felixforsman_honeynet_threat_hunting` | GITHUB | 7,334 | 66.7% | 0 | 2026-12-13 |
| `cybersecuritymsip_threat_intelligence` | GITHUB | 9,767 | 2.4% | 0 | 2026-12-14 |
| `auss_knf_ioc_blocklist` | GITHUB | 11,840 | 1.7% | 0 | 2026-12-14 |

---
*Generiert: 2026-12-14 03:39 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Fresh Discovery | 2.2 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 5.0 min |
| Code-/Commit-Suche | 0.9 min |
| Code-Treffer | 0.4 min |
| Kandidaten bewerten | 6.1 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,491 |
| 2-Kandidat | 21 |
| 3-Vorfilter | 8,611 |
| 4-Pruefplatz | 1,499 |
| 5-Bewertung | 989 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 306 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 290 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 182 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 122 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 107 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 81 |
| 2-Kandidat | - | 21 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 3,337 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,243 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 842 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 516 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 280 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 161 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 1,499 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 754 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 81 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 71 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 39 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 21 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 10 |