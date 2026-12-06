# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 21:12 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **10848** |
| davon GitHub (Topics+Code) | **10649** |
| davon GitLab | **199** |
| davon Awesome-Lists | **2428** |
| Tools/Libraries vor Eval gefiltert | **1005** |
| davon Hard-Reject (awesome-Liste etc.) | **150** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3391** |
| Vorfilter: DI-/IoC-Bibliotheken | **3** |
| EVAL-Kandidaten (nach Stratifizierung) | **1270** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1250** |
| davon angenommene Repositories | **5** |
| davon abgelehnte Repositories | **1245** |
| Neu angenommene Feed-Dateien | **1** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **127** |
| Abgelehnte Repositories (dieser Run) | **1245** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **128** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182961** |
| SQLite-Refresh-Cache-Hits | **110/128** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **957** |
| IP-Datei veraltet (>21d, Proxy >5d) | **135** |
| Falsche Größe (<30 / >2,000,000 IPs) | **95** |
| Repo zu alt (>30d) | **48** |
| Sonstige | **7** |
| Overlap mit HQ-Feeds zu gering (<20%) | **6** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `devil6_badips` | 4,146 | 64 % | 0.0 % | 0 T | 442 | 6/14 | ❌ nur an 6 von 14 Tagen geaendert |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `devil6_badips` | [Devil6/BadIps](https://github.com/Devil6/BadIps) | GITHUB | 4,146 | 64.0% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `networkupstools/nut` | GITHUB | IP-Datei 56d alt |
| `paliparsa/Z-E-U-S` | GITHUB | Größe: 0 IPs |
| `MarkUsProject/Markus` | GITHUB | IP-Datei 301d alt |
| `uBlockOrigin/uAssets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fadouse/clash-threat-intel` | GITHUB | Overlap zu gering: 0.0% |
| `goastian/midori-desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `willyros01/hermes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ekoontz/logs2iptables_block` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openfoodfacts/openfoodfacts-androidapp` | GITHUB | IP-Datei 979d alt |
| `otakutyrant/dotfiles` | GITHUB | Größe: 0 IPs |
| `adibirzu/openclaw-security-monitor` | GITHUB | IP-Datei 231d alt |
| `bolucat/rules` | GITHUB | Format: 6.1% |
| `W00t3k/mainframe-ai` | GITHUB | IP-Datei 305d alt |
| `SyedHanzilaHatim/PhishEmail_analysis` | GITHUB | Größe: 1 IPs |
| `NDY-A/malware-egress-blocklist` | GITHUB | Größe: 0 IPs |
| `RsaLMBR/upload_ioc_lmbr` | GITHUB | Größe: 0 IPs |
| `panel-zeus/Z-E-U-S` | GITHUB | IP-Datei 29d alt |
| `shayu1314/ARTEX` | GITHUB | Größe: 0 IPs |
| `blackorbird/APT_REPORT` | GITHUB | IP-Datei 1807d alt |
| `marchuk-b/krkm-labs` | GITHUB | Größe: 0 IPs |
| `Tobapuww/Flash-Script-Audit` | GITHUB | Größe: 4 IPs |
| `trailofbits/vsix-audit` | GITHUB | IP-Datei 302d alt |
| `zowe/zowe-pli-language-support` | GITHUB | IP-Datei 887d alt |
| `Erisa/Cliptok` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JohnAtheism/yara` | GITHUB | Größe: 0 IPs |
| `plume-design/security-labs` | GITHUB | Größe: 1 IPs |
| `Y0ungS/TGSEC-Qtzuu` | GITHUB | IP-Datei 69d alt |
| `shonumi/gbe-plus` | GITHUB | IP-Datei 352d alt |
| `malek-alhu/marketplace-phaas-tracker` | GITHUB | IP-Datei 65d alt |
| `utkarshsingh23-byte/iot-anomaly-detection-rag` | GITHUB | IP-Datei 14d alt |
| `JCHB00/STM32_Remote-AirPlane-base-on-CRServoF-Club-IDE-version` | GITHUB | IP-Datei 30d alt |
| `zuckung/endless-sky-plugins` | GITHUB | IP-Datei 597d alt |
| `a15846/TGSEC-Qtzuu11-17` | GITHUB | IP-Datei 69d alt |
| `JPCERTCC/Contagious-Interview-IoCs` | GITHUB | Overlap zu gering: 0.0% |
| `site5329-hue/sky-panel` | GITHUB | IP-Datei 19d alt |
| `OpenClovis/SAFplus-Availability-Scalability-Platform` | GITHUB | IP-Datei 5065d alt |
| `probonopd/china-android-tv-deshittify` | GITHUB | IP-Datei 42d alt |
| `raffaeledf9/ReHY320` | GITHUB | IP-Datei 35d alt |
| `amosfar/Threat-Hunter-Toolkit-Automated-SOC-Investigation-Framework` | GITHUB | IP-Datei 27d alt |
| `jazzautomations/oci-agent-skills` | GITHUB | IP-Datei 88d alt |
| `chamanthmvs/Phishing-Website-Detection` | GITHUB | IP-Datei 28d alt |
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
| `adityamishra-71/Anonymity-and-Confidentiality-in-Website-using-ML` | GITHUB | Zu alt: 556d |
| `obarve-rr37/malicious-ip-blocklist` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `mehdichitsaz/blockguard-lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skyshield-Corp/intelligence-feeds` | GITHUB | Feed-Datei zu gross |
| `evdsecops/feeds` | GITHUB | Overlap zu gering: 1.8% |
| `oxbaimao/whitecat-tg-assistant-commercial-build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirillskultan-art/Zemana-Threat-Defense-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aw-junaid/Kali-Linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v2rayA/v2rayA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhuhaiuk/free-nodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `capture0x/redwitness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProxyScraper/ProxyScraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `kalachbeg/Hearthscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `donislawdev/BeanNetworkTester` | GITHUB | IP-Datei 15d alt |
| `emanuele-em/proxelar` | GITHUB | Größe: 0 IPs |
| `owasp-dep-scan/blint` | GITHUB | Größe: 0 IPs |
| `macadmins/sofa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/cvemapping` | GITHUB | IP-Datei 574d alt |
| `BenediktSchackenberg/octofleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Phishcan/phishcan-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `share-daily/node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trio666/proxy-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miguelangel-nubla/ipv6ddns` | GITHUB | Größe: 0 IPs |
| `stacksjs/ts-qr-codes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adlerre/mod_repudiator` | GITHUB | IP-Datei 80d alt |
| `DigitalCyberSoft/glinet-sshkeymanagement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShieldCI/laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mani-moh/pattn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bartytime4life/MEGALODON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zzmzm/tiyi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nexurasecurity/nexura-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Peteliao/btfirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NavyStack/ipranges` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mjvmsteixeira/wazuh-community-rulesets` | GITHUB | IP-Datei 68d alt |
| `realizelol/torblocklist` | GITHUB | Sammel-Kopie: nur 0.4% eigene IPs (min. 2%) |
| `j-dahl7/entra-device-code-phishing-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raxwqx/SIREN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CoC-MS/ALSO-Microsoft-Security-WindowsServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxbfnohom/malware-hunt-and-removal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sequico/server-noonien` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crashpoum/GrepoCord` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `barnabys-drew/tapwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ati054/xroute-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huseyindol/vuln-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siddarthb07/corvex` | GITHUB | IP-Datei 31d alt |
| `ca7ai/Mirage-HoneyPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JayHackPro/JaySift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackalex1/proxmox_Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oweitman/ioBroker.fail2bancontrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d4rkpr10r-Labs/licenselens` | GITHUB | IP-Datei 91d alt |
| `louay009/redefining-hacking-obsidian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnonimusShamshiAlex/bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DealAppSeo/hyperdag-protocol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodyTseng/fayan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamm2904/MTFLASH_TOOL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rundiz/device-cookies-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jasurbek2208/Rust-password-brute-force` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nigelhorne/blacklist-milter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxgfr/package-checker.sh` | GITHUB | Größe: 0 IPs |
| `terminalcollective/feed-the-rat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WormW/codex2api-incident-2026-11` | GITHUB | Größe: 1 IPs |
| `Aneesh495/bastion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cwit-ae/Verlux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxim/lsrules-gen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evil1morty/antibot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jfqd/dnsbl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayeshaalamexe/ds311-phishguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oluwatosinogunjimi/KQL-Query` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voidrelic-security/xworm-analysis-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blueefalcon9/cmdjsp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tertiarycourses/C28-Security-and-Governance-for-AI-Agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sair117/honeypot-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mishkamouse/dj-tyga-discord-music-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Soul-Ninja/APIGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TiDo12345/scans-benennen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamedaymanengineer-cmd/secure-x-zero-trust-cloud-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MlkBlk-IT/icy-loom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LostDiscipleAkaza/HawkEyes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aethernetio/aether-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HelixNewton/tuoni-android-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ranjilaleoni-svg/gsdnode-analysis` | GITHUB | Größe: 0 IPs |
| `michidk/CodeTend` | GITHUB | IP-Datei 85d alt |
| `SniffCatDB/T-Pot-To-SniffCat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eric-rolph/foley-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fishing-agents/oneplus-coloros-oos-lineageos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xulab-collective/VCut2DAW` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkjoplin/palm-phone-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregorwolf1973/ha-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grimh3xx/cr4ckreap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashukr321/web-security-essentials` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aUpadhyay28/Cyber-Threat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SUDARSHANCHAUDHARI/PortScanLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `signorrayan/RustScanPy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrCaiola/spam-call-lookup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `folkkey/exploitfirst-sbom-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WinSe7en/mist-userid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Notekunn/firewall-gitops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3xondev/optimizer-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrM002/NexusSwitch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thesirix/BackDoor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arian24b/wpguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SoraaaID/proxy-scraper` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `brandupai/honeylock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cityssm/express-abuse-points` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-agent-modsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `allsmog/llm-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KhanAadil21/End-to-End-Threat-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khalilammarr/Next-Generation_AI_Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sethosauruss/segmented-security-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tenthlook/panel-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sr00t3d/scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noorhussamnh-tech/Kijamii-Saudi-Cultural-Intel` | GITHUB | Größe: 0 IPs |
| `mfar1984/firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zaki-Nacer/security-log-engine` | GITHUB | Größe: 0 IPs |
| `crow-004/attestation-verifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshitaparihar050607/Malicious-URL-FInder` | GITHUB | Sammel-Kopie: nur 0.7% eigene IPs (min. 2%) |
| `Parsiuk/password_lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rysti0402/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mina297/SentinelNet-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wegdangamil2022-oss/MANARATAK-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kjiwa/camosur` | GITHUB | Größe: 0 IPs |
| `shitoxq/SOC-Threat-feeds-News` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mitangigupta/sharesafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `traxartorizon-lab/PfsenseNewGen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `irfanpradya/phishguard-ai-nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gesadt/live-alert-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucasdlg5/ArgusBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samet-ari/edr-wazuh-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AgreeableAK/wazuh-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OrangeBox-Labs/Wazuh` | GITHUB | IP-Datei 32d alt |
| `getahun-tech/ai-adversary-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nemesisatwork/threat-hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leandroer/KQL-Templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leandroer/Sentinel-Analytics-Rules` | GITHUB | IP-Datei 69d alt |
| `trymhaak/Alert-Product-Mapping-XDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dominikhoefling/gapsio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hauptem/F5-LTM-iRule-based-DoD-Banners` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Valentin-Auger-Laboratoire/poc-reseau-teleradiologie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nazim/mudi7-cellscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sholovii/asuswrt-loe-power-monitor` | GITHUB | Größe: 0 IPs |
| `yiheng8023/home-edge-bootstrap-public` | GITHUB | IP-Datei 144d alt |
| `ql4b/terraform-aws-x402-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nishikawaakira/Shenron` | GITHUB | IP-Datei 104d alt |
| `erikgraa/firewall-forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedBM1099/azure-hub-spoke-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tttaufiqqq/azure-private-link-dns` | GITHUB | Größe: 0 IPs |
| `PremKPG/azure-hub-spoke-landing-zone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Taeyangmoon/azure-security-hardening-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devinlaws50-wq/terraform-azure-hub-spoke-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kabelo3/Yellow-Cockatoo-Threat-Intelligence-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sherifrahim/TFII` | GITHUB | IP-Datei 121d alt |
| `joe-shenouda/iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caixeta7/phishcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eris-Margeta/adventurevale-malware-analysis` | GITHUB | Größe: 3 IPs |
| `willowswt/telegram-osint-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StokerRouter/Start-Me-Latest-Version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Carlosr1995/threat-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thomas-LEON/news-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pslorenz/sick-call` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MysticX662/Threat-Intelligence-Hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vertigosint/pivothunter` | GITHUB | Größe: 0 IPs |
| `clementcazes/mirai-botnet-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `winxtxrgit/loghunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xyzzklk/amplifilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hoangtuvungcao/hydra_botnet_p2p` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredchilada/AL4-DropperURLs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `torvi10997/iot-botnet-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Venu-exe/SecritScnner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marlboro62/ha-AbuseIPDB-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShashankS1011/Sentinel-IP` | GITHUB | IP-Datei 35d alt |
| `Khanu123/phishing-triage-automation` | GITHUB | Größe: 0 IPs |
| `chopmob-cloud/algovoi-atb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noareyenoar/zapproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fslrm123/agent-passport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesky1/orvyn-pass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EAnge1o/skillloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beliveedits/silence-cutter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankitpipalia/rmx1901-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UNITRONIX/tb520fu-unbrick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaynegraham/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibondarenko1/fortigate-lab-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pcranay/kaisa-firewall-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Enrico0202/FireDoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vs0usa/outflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shizukutanaka/HLSE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `natancabral/brute-force-lab-resilience-tests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/huo_jian_qiang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pratik982/wazuh-ssh-bruteforce-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Closegamer/btcpuzzle_snake_gpu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xlondra/BasicBruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praveen22goal/DSA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Naseer-Abbas/Bash-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Venu-exe/WebTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meltedinhex/meltedinhex.github.io` | GITHUB | IP-Datei 167d alt |
| `CadWAF/firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SlateGitOrg/scrubplan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s-b-repo/tor-ddos-wip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yechielb2000/niffler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hor1zonx64/ImmortalC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andreij6/wingman-c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anicommits/edge-evidence-graphs-c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IlhamXkyo/niwo-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bugblunder/beacon-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camada-app/camada-cloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shizukutanaka/Orange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josephchay/gemini-spam-quantum-computing-research-proposals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ernestdefoe/trust-levels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `produckx/ESP32-S3_Apple_Juice_Spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gioxx/spam-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kalidas806/ssh-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NuhaAedh15/Cashback-Rewards-Optimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mariecreatee/logsentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulhiray04-vw/RecoverySeed-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mescobarcl/jadi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cdutsov/vulnpocalypse-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aakoos/NoiseGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nachiketsg5535-star/wazuh-snort-idps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ITArtGuy/Security-Ops-Center-HomeLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PriyankaDaggubati-png/cybersecurity-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jaskaranbandral-07/Offensive-Defensive-Security-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DecryptionKey/security-fundamentals-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manojm2004/palo-alto-ngfw-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberchitta/literate-monero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vladivostok1017/synaptics-impostor` | GITHUB | Größe: 0 IPs |
| `annapurnageeks/rathunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ambilive-dev/ScanBackDoors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sr00t3d/unwrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForgeLLC/Peel-PHP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenmwara/threat-hunt-php2shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `systemslibrarian/crypto-lab-subverted-cipher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javier3822007/xcpe-mecool-km2plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForgeLLC/Peel-Lua` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azudev4/repo-vet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oauramos/s26mini-lineageos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hproxy-com/n8n-nodes-hproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lhlizdabezt/DoAnHeThongNhung` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vimal-Mudalagi/IoT-Security-Assessment-and-Lateral-Movement-Prevention` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fennek115/Vitriol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qo/nyx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SupaOhm/MA-ZeroPhish-Experiments` | GITHUB | IP-Datei 68d alt |
| `corifeo/VulnFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josephtobin04/small-business-network-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jandrescodes/Encriptacion_PHP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bulatme/WinIPBan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Venu-exe/Portscanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arsalan-arshad/ai-act-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DestinyO-O/CageSight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FAlhumaid/DFIR_Radar_RSS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `STongeren/telco-cert-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frickl/rspamd-rcptwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gbao112025-alt/abuse-insight-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Venom9974/throttle-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmichel2e-art/sauti-voice-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siddhushete/rapid-fire-broadcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Halfcutter/sagebrush-ml-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wkatherynee/proactive-breach-orchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `otoinobuo/waf-exclusion-loss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertpakalns/tricko-assets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Goodbytes-cyber/honeypot-observatory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xmp3/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kotivahdit/sessionkind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FaisalMT3/honeypot-attack-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `damnalee/CloudTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somethingwithproof/cloudflare-ufw-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Auhgnetics/Firewall-Dropper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veilleio/veille-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Melidovskiy/are-you-russian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leshm0321/AI-Network-Protection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gufranco/ip-vulture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FFraud-com/ffraud-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbotrtx/intrusion-detection-auto-blocking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bunenjan/darkweb-guide-darkweb-anleitung-guide-darkweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getlarkwright/netip-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `Tayanithaa/Multiagent_Cybersecurity_Intelligent_system` | GITHUB | Zu alt: 196d |
| `BharadwajMittapelli/PAD-ai` | GITHUB | Zu alt: 175d |
| `venkavya/Spear_Phishing_Detection_System` | GITHUB | Zu alt: 619d |
| `Alex-2302/dfir-dataset` | GITHUB | Zu alt: 171d |
| `mallapalligagana/cyberchatbot` | GITHUB | Zu alt: 47d |
| `FibrinLab/Data-Collection-and-Analytics-Bounty` | GITHUB | Zu alt: 1530d |
| `sudiptacmd/homedroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ComputerUseAgent/AutoCua` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitkox/esf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Suraj151/pdi-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daq-tools/kotori` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AyinkxLab/ai-code-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niklasr22/BrightIntosh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stellar-optics/stellar-focus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waydabber/BetterDisplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stellar-optics/stellar-prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stellar-optics/stellar-xdr-lens` | GITHUB | IP-Datei 51d alt |
| `jmpsec/osctrl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noodlemctwoodle/Sentinel-As-Code` | GITHUB | Größe: 0 IPs |
| `seeARMS/keystone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Weavestream/Weavestream` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priiduonu/uvcfwlinks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unpoller/unpoller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bluenazgul/unifi-device-card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carverauto/serviceradar` | GITHUB | IP-Datei 117d alt |
| `willswire/unifi-ddns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hjdhjd/homebridge-unifi-protect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyb3rWard0g/Invoke-ATTACKAPI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yelp/elastalert` | GITHUB | IP-Datei 2691d alt |
| `Shuffle/Shuffle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snort3/snort3` | GITHUB | IP-Datei 54d alt |
| `mvelazc0/Oriana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/hfinger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trailofbits/presentations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyb3rWard0g/ThreatHunter-Playbook` | GITHUB | IP-Datei 1545d alt |
| `sublime-security/sublime-platform` | GITHUB | IP-Datei 1409d alt |
| `unfetter-analytic/unfetter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wazuh/wazuh` | GITHUB | Größe: 5 IPs |
| `sans-blue-team/DeepBlueCLI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHaggis/sysmon-dfir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StrackVibes/NRD-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `virustotal/yara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FoxIO-LLC/LogSlash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salesforce/hassh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ssllabs/sslhaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salesforce/GQUIC_Protocol_Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sooshie/secrepo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/security_content` | GITHUB | IP-Datei 207d alt |
| `cisco/joy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Foundstone/ExpertInvestigationGuides` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4D31/fatt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neo23x0/auditd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chronicle/detection-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/salo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infosecn1nja/Red-Teaming-Toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Netflix/dispatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bluscreenofjeff/Red-Team-Infrastructure-Wiki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHaggis/hunt-detect-prevent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyb3rWard0g/mordor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cypr0/k8s-ops` | GITHUB | IP-Datei 77d alt |
| `ZaidX88/sluice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OliverKielmayer/FinanzApp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reidmcc/sws-community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iam-prasannparab/simple-jenkins` | GITHUB | Größe: 0 IPs |
| `folaolufunmi/Third-Party-Vendor-Security-Risk-Assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HellsingSVK/WifiManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hzm1213/IWA` | GITHUB | Overlap zu gering: 0.0% |
| `bmaeofu/Avior-Mediamanagement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rubix-labs-hq/arya` | GITHUB | IP-Datei 26d alt |
| `ShuhLab/BrowserCore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MSKazemi/kubeintellect` | GITHUB | IP-Datei 101d alt |
| `lucas-dclrcq/homelabitty` | GITHUB | IP-Datei 63d alt |
| `sleuthy-sloth/scrap-saint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tylperry1/Zenvio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `01shane89-jpg/AXIOM-APSAP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haf330/WASEL` | GITHUB | Größe: 0 IPs |
| `nataliastachowiak-bit/Cirural-Sanierung` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nikorag/wrestlarr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Menelik2/Ethical-Hacking-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Inxoy/rysum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DecoyINDIA/BMD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iggge4/ubuntu-netguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eagleffz/unbroken-guildmanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tanishq112005/Minor_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `claudiocapo-tgms/claudiocapo-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jstratak1974/ELM_327_OBD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonnypuma/curator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/cordon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patbiber/domus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `plenarius/nwn-landscaper-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Persistora-Labs/persistora-extract` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nnxdot/not-just-a-lightbulb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamvivekkaushik/WrtPulse` | GITHUB | IP-Datei 32d alt |
| `arifegulsah/Rag-vs-NoRag-LLM-based-IDS-Assistant-for-IoT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iskandarnorazli/Awanfs` | GITHUB | Größe: 0 IPs |
| `sg-nation2001/reelbot-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sagarrana217/scam-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rreedev/retekdijital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mehdihadeli/tekton-catalog` | GITHUB | Größe: 0 IPs |
| `ys30/Climate-Grid-Stress-Prediction` | GITHUB | Größe: 0 IPs |
| `pseudo-name100/kujira` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apache/magpie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peter455663/netforge-iptool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `szymonrychu/agents-orchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sakibimam/ArcSlot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrincetonBaker/grc-fintech-risk-register` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SWFTstudios/evo-live-pro-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `graciejania/ban315-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JustMarkDev/database-contatti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lsherrill0703-boop/os-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lu-dos/veille-logement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nexusbuilding/nexusloginguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tokiosman80F/Huurbaken-demon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seven-v73/bourse_simulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nikhilsahani007/Femrise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rounakagrawal7/GridSetup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhouryf-ctrl/Mhasbi` | GITHUB | Größe: 0 IPs |
| `dror-zalstein/ReceiptExtractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `A-Raja/quant-catalyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ByteRay-Labs/Query-Hub` | GITHUB | IP-Datei 298d alt |
| `aeuche/cs120-agentdojo-eval` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aviralkaushik47/FraudGuard-Cloud-Fraud-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rutikm18/cyber-quest-new` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bukasin1/paysplit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metcalfdds/hp-prime-statistics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doublegate/Orbic-Rayhunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thawkins/codemason` | GITHUB | Größe: 0 IPs |
| `jpe-ansible/ansible-splunk` | GITHUB | IP-Datei 64d alt |
| `daring-falcon-58/news-image-20261205-v13` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nulladrift/nulladrift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e-onux/opencloud-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidJKTofan/cf-ai-agentic-secops-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `binhavinpape36/xpress-tech-connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MartinMontero/Magic-Lantern` | GITHUB | IP-Datei 6d alt |
| `aridlin/rookfall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bilawalsidhu/gods-eye-view` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-nix/kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ComicoX/webzy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qyzan/agenthound` | GITHUB | Größe: 0 IPs |
| `FukuroCTI/FukuroCTI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3vhex/Auton` | GITHUB | IP-Datei 16d alt |
| `BOCALTD/Housy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vgade267736/jobsmith` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bosszaza2547/LOR-Multiplayer-Mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csterritt/web-safe-block` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `natagur-design/tatiana-gurnak-3d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secondary01/BlinkitBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sethfrnz33-droid/E38-RusEFI-Port` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fullstackgtm/canon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brizine/HR-Business-Management-Software` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heatwaveqc/Tyr-Progression` | GITHUB | Größe: 0 IPs |
| `rzakbrodalko/dsh-mail-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lhlizdabezt/lhlizdabezt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ebeauzec/ARIA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doanduy09/Duydoan-IPQ-MTK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csaeum/projekt-sw6` | GITHUB | Größe: 0 IPs |
| `Vobank/fresh-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csaeum/projekt-sw6-with-aiseotools` | GITHUB | Größe: 0 IPs |
| `Vobank/claude-code-autopilot` | GITHUB | Größe: 0 IPs |
| `bradflaugher/sneaky-sneaky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farena-ai/noetrel` | GITHUB | IP-Datei 39d alt |
| `bbllmaster/ufi-debian13-kernel-build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sonofates/skyhold-isles` | GITHUB | Größe: 0 IPs |
| `Caleb-Guyer/sundown-bay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ariannocode/resume-mini-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darrisbutcher/Nexium` | GITHUB | Größe: 0 IPs |
| `neetiv/Tech-Internship-Listings` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuel025/versura` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guymov217/Voxel_arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RossKU/pqhf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fasteasyfree/mark-it-down` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pawdroid/Free-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MlkBlk-IT/ACT-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohithbvs/agentic-video-ad-remixer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theluckystrike/context-secret-scrubber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `profilehub-app/imagex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zylus08/HERMES` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sheabali/gym_backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lance-lii/critmc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azzinder/ErevosPlus` | GITHUB | IP-Datei 36d alt |
| `FiraSenax/KeyMelier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ychaparala/dex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `75ocial/75ocial.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deedee-ops/home-ops` | GITHUB | IP-Datei 36d alt |
| `myonathanlinkedin/polyglot-systems-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AICodePlace/Electonics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psoumitri/stock-screener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shamanchooz-glitch/achat-en-ligne-code-ticket-shaman-chooz-production` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abiolaoluyole1-ai/webdoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WyattAu/contact-miner` | GITHUB | IP-Datei 88d alt |
| `coreruleset/coreruleset` | GITHUB | Größe: 0 IPs |
| `SaadoGit/ciproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tscibilia/home-ops` | GITHUB | Größe: 0 IPs |
| `themusebook/clawd-chain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewpopov/lane-broker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kalhoralireza/hunter-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drag0n141/home-ops` | GITHUB | IP-Datei 865d alt |
| `AFG-design/FPL-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sohaibali2002/xylovane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gowtham232004/Gowtham232004` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karim1609/SmartRecruit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slinky34/trove` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `treehousetim/tinyguy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mchestr/home-cluster` | GITHUB | IP-Datei 52d alt |
| `oldhawk007xd/oldhawk-line` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maiteval/italiano` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JeremiahSJoseph/enterprise-network-infrastructure-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DenisVisualStudio/PanelRest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fgroo/NoTensorStrata` | GITHUB | Größe: 0 IPs |
| `yousufocf2-lab/multi-checkout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Code-02-git/OPIR-TEE-2` | GITHUB | Größe: 0 IPs |
| `Aroojzahra566/Tools-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eslamtohamy/reelstage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RaptorXilef/SoftwareKatalogApp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MDXDXBHUB2026/offercheck-uae` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wmaready/parcel-pigeon` | GITHUB | Größe: 0 IPs |
| `arumes31/rmail` | GITHUB | Größe: 0 IPs |
| `cscmh/AbuseIPDB` | GITHUB | Overlap zu gering: 0.0% |
| `vocdoni/vocdoni-wardens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khzaw/rangoonpulse` | GITHUB | IP-Datei 80d alt |
| `AhmedEissa/WPAV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geminisfredy12-droid/Marketing-pro-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madar44/prompt-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shivam09xc/Marttech.io-Jwellery-Billing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARARAT33/AWECYBERSEARCH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0peng/yaqiz-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amrsaad/core` | GITHUB | Größe: 0 IPs |
| `paulfayres-dev/EMToolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khizar-sheikh/securedrop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcorona/AI-projects-legacybridge` | GITHUB | IP-Datei 58d alt |
| `lamaaguilar9-web/sentinel-mcp-wrapper` | GITHUB | Größe: 0 IPs |
| `NecmiKural/bank-reconciliation-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `selim5414/process-orchestrator-win32` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `champagne5722/pm-agent-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cktang88/epic-battle-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slightlybroke/reval` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zaynr-Ecosystem/Zelly-s-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tanish0026/LifeLine-Bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fulfilium/suzatary-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psinelnikov/ergon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khrizve/nfs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BenNorbom/MarchHold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benchrixg/xmrig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasanuzzamanpriyam/windows-backdoor-toolkit-TUI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `halafouadd/Secure-AWS-Network-Architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tushar1729-k/satc2-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phycoforce/home-ops` | GITHUB | Größe: 0 IPs |
| `vijayaragavaav07-VLSI/Vijayaragavaa-Protfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Raghutrades/NerdyBrowser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khalid-naami/khalid-naami` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheCosmicPattern/collatz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CypherNova1337/novacore-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emanmaqsoodawan/Q-Cloud-Sentinel` | GITHUB | Größe: 0 IPs |
| `mischa-thisness/antigravity-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jerrylroach/repo-leak-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `binders-io/binders-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joakimskurk/fm1mello` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eynalliomer/orcexe` | GITHUB | Größe: 0 IPs |
| `0MJB0/secure-infra-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LincStoel/altered-aether` | GITHUB | Größe: 0 IPs |
| `harishletsgo/MikrotikIPFilter` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `Shadowh2501/AI-Cyber-Incident-Response-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcogiannini/dropall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fyodoriv/agentbrew` | GITHUB | IP-Datei 49d alt |
| `larvuz2/poolpanic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KarthikeyanPegasus/relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DMD486/PowerMUX-54` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GoboVR/echo-show-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexey2020/foldbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yonto-app/libvlc-lgpl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garretpatten/ubuntu-setup-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoaMcDa/Ski-Deals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emirerdemir1/geometry-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gravemyprade/osint-handbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dcerbino-golib/cerbix-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NathishN/AI_Mock_Interview_Platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adriana-olszak/adriana-olszak.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `typetorch/backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `octalmarketing/octal-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrSpy00/veilanon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kammy0328/Contour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marisa-mmm/AI-Project-Mentor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DanielSaam/analog-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhoeppner89/voidrunner` | GITHUB | IP-Datei 53d alt |
| `mahmud2305341525-dot/nightlifebd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `datavisionzero/pacanido` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lcs2024016-arch/intern-work` | GITHUB | IP-Datei 130d alt |
| `diplomendstadium/FamilienWoelkchen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gonereng/Uptime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jclima/VesselStack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Owentando/FullStack_Porfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aquanodemusic/aquanode-modular` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ewatkins/talos-cluster` | GITHUB | Größe: 0 IPs |
| `kaka86mm/gufo-tp2-hy4-flash` | GITHUB | IP-Datei 74d alt |
| `jourlez/plangraph` | GITHUB | Größe: 0 IPs |
| `PopovVA/plainbtc` | GITHUB | Größe: 0 IPs |
| `Artificial-Unintellegence/Repo-Arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hakan-AKILLI/Barber-Reservation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mirmeks-dev/IOT-Auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tarwaredarshan2-a11y/00_ERI_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jae-labs/tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zzzteph/low-hanging-vulns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pwyde/home-ops` | GITHUB | Größe: 0 IPs |
| `123caiji/ai-world` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Speicherstadt/kontext` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e-gnatakis/Darkritual` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erikvullings/procyon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noureddineamraoui/nids_missingness_study_v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akilkhan24-netizen/Crossy-Road-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Salvador9797/Anira` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aethersailor/Custom_OpenClash_Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ekollof/tompouce` | GITHUB | IP-Datei 44d alt |
| `raffaelemancuso/prosediff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kodera-hq/kodera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RonaldPhilipsen/home-ops` | GITHUB | IP-Datei 332d alt |
| `offlinetheory/offlinetheory.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whoahaow/rjsxrd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jfroy/flatops` | GITHUB | IP-Datei 204d alt |
| `sstr-dev/infrastructure` | GITHUB | IP-Datei 236d alt |
| `chpc-tech-eval/purple-teama-scc26` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eleboucher/homelab` | GITHUB | Größe: 0 IPs |
| `kubehenge/kubehenge` | GITHUB | IP-Datei 46d alt |
| `samia-moslih/pentesting-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rainerrodrigues/SpatialRender.jl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ecency/vision-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sukibaby/dmt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joryirving/home-ops` | GITHUB | IP-Datei 87d alt |
| `mez-0/vulnify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `impsik/linux-central-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osnabrugge/home-ops` | GITHUB | IP-Datei 67d alt |
| `GHLists/new-cves` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dev-Art-Solutions/EvoMesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LukeEvansTech/talos-cluster` | GITHUB | Größe: 0 IPs |
| `SiteQ8/Raed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrekasowa9GrupoBigO-dot/CRIZA-AI-II` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nikolai752/nightfall-openwrt` | GITHUB | Größe: 0 IPs |
| `crxwov/deytt.connect` | GITHUB | Größe: 0 IPs |
| `sari3l/Poc-Monitor` | GITHUB | IP-Datei 1378d alt |
| `nexthop-ai/openpsirt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laurentvv/generator-assets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chili-chips/uberClock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EDY075/EDY-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beneauflinux/nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chzruan/haloemu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sczi/swanky-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marko1616/singbox-config-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Manuelma4/matching-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t0fox/r2o` | GITHUB | Größe: 0 IPs |
| `rwaltr/home-ops` | GITHUB | IP-Datei 26d alt |
| `garinasset/updns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coder-Vishnu/prime-seat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luizlfcm2017-hue/xaerodeck-map-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meet74/scamlens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BuriXon-code/termux-sources.list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `w9315273/openwrt-builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emilpz320-a11y/tidemark-sosovalue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabrielcosi/home-ops` | GITHUB | Größe: 0 IPs |
| `bormaxi8080/osint-timeline` | GITHUB | Größe: 0 IPs |
| `yukariin/cluster` | GITHUB | IP-Datei 61d alt |
| `L1vsun/EDGERUN` | GITHUB | IP-Datei 76d alt |
| `MarcoColomb0/twenty` | GITHUB | IP-Datei 106d alt |
| `imhasin/mail-enum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `password123456/nvd-cve-database` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garag0l/offsec-compass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sheriffmj/sadia_vpc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fate47/ball-vs-ball-script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.origincerts.fetcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eslupmi/impulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dreamworkhq/Cybersecurity-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Poltergeist-Team/poltergeist-ledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/scope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vikaspogu/home-ops` | GITHUB | IP-Datei 440d alt |
| `junxit/ai-status-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zbsb61676-sketch/whatssap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `triwahyu45/ARSENAL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MeGunes/udr7-sfp-2.5g` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buroa/home-ops` | GITHUB | Größe: 0 IPs |
| `marcello-pichini/ai-science-tracker` | GITHUB | Größe: 0 IPs |
| `oxynote/oxynote` | GITHUB | Größe: 0 IPs |
| `frecklelabs/k8s` | GITHUB | Größe: 0 IPs |
| `Vaskivskyi/ha-asusrouter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `avwsolutions/openwrt-test-automation-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndrewRedican/hyperfrontend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darsaliq00/doorman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dyegoe/homelab` | GITHUB | IP-Datei 105d alt |
| `eudaldgr/home-ops` | GITHUB | IP-Datei 54d alt |
| `nigelhorne/CGI-Info` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krulsenpai/diffy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krm-demo/linux-native` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stuccogliraise42/acronis-ransomware-protection-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beepboop2025/narcoscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcomartinellione-create/Movienaitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndersonAlexandreasa/cybersecurity-password-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JefeDavis/k8s-HomeOps` | GITHUB | Größe: 0 IPs |
| `Abhixwill/enjoy-kids-sms-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaypenCS/tracefind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phybros/home-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Psantoss26/the-show-verse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jedharveycambel18-arch/gecko-tcp-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gahingwoo/sbc-mainline-status` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tanguille/cluster` | GITHUB | Größe: 0 IPs |
| `cyr/aptmirs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mr-Meshky/vify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rodent1/home-ops` | GITHUB | IP-Datei 204d alt |
| `Leon406/SubCrawler` | GITHUB | Größe: 0 IPs |
| `mlungisiduiker-cloud/rbx-console-lite-shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jenderal92/PoC-AutoSync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `selimfirat/pysad` | GITHUB | Größe: 0 IPs |
| `Venu-exe/full-recon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clarknova99/talos-cluster` | GITHUB | IP-Datei 62d alt |
| `shing26/OpsShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `barnes-c/homelab` | GITHUB | IP-Datei 35d alt |
| `MinimaxFlora/ZeroWrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nidr0x/k8s-gitops` | GITHUB | Größe: 0 IPs |
| `binaryn3xus/HomeOps` | GITHUB | IP-Datei 172d alt |
| `XlinuxCachyOSX/game-control-bazzite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ujjwaljain16/firebreak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `termuxvoid/repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RizaLuthfie/CineShelf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kondanta/homelab` | GITHUB | Größe: 0 IPs |
| `lbr38/repomanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nertwork/nertwork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Christbowel/OSDC` | GITHUB | IP-Datei 50d alt |
| `Alexsaphir/Talos-Flux` | GITHUB | IP-Datei 627d alt |
| `sonararadhya/KaliToolkit` | GITHUB | IP-Datei 218d alt |
| `Winds-Studio/Leaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dapperdivers/dapper-cluster` | GITHUB | Größe: 0 IPs |
| `lerjtl/Testfree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotAFlightRisk/security-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Asuswrt-Merlin/asuswrt-merlin.ng` | GITHUB | IP-Datei 1645d alt |
| `xianshishiyitouzhu-blip/swe-bottleneck-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wii-me/ImmortalWrt-RAX3000M` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BLogic-Microelectronic/BLogic-MCU` | GITHUB | IP-Datei 61d alt |
| `webstockid/webstockid.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brunnels/home-ops` | GITHUB | IP-Datei 147d alt |
| `pforret/glennr-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arpitpm23/cve2waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dbirks/home-k8s` | GITHUB | Größe: 0 IPs |
| `nasenov/homelab` | GITHUB | Größe: 0 IPs |
| `ahmed-x86/tux_store` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shamubernetes/home-k8s` | GITHUB | IP-Datei 914d alt |
| `soenneker/soenneker.cloudflare.runners.origincerts.thumbprints` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sajish85/disclosure-effect-llm-root-cause-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexanderwendel8/Unifi-Network-Extended-HA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WEBSRP/Linux_Automation_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gzhk9190/keyprint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `irfanaw/nightfall-cpvp-enhancements` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viniciusvasconceloss/sessao-a-dois` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vrozaksen/home-ops` | GITHUB | IP-Datei 24d alt |
| `AgenttiX/linux-scripts` | GITHUB | IP-Datei 452d alt |
| `dilates/protodissect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snowops-oss/snowopslabs` | GITHUB | IP-Datei 96d alt |
| `JanuszKornath/server-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adampetrovic/home-ops` | GITHUB | IP-Datei 23d alt |
| `Liana64/home-infra` | GITHUB | IP-Datei 43d alt |
| `gravelfreeman/k8s-gitops` | GITHUB | IP-Datei 209d alt |
| `TheAlsaadi/SoireeHost` | GITHUB | Größe: 0 IPs |
| `Asuswrt-Merlin/asuswrt-merlin.ng-3006.gnuton` | GITHUB | IP-Datei 1645d alt |
| `spritetong/rdns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4272616E646F6E/homelab` | GITHUB | Größe: 0 IPs |
| `CloudNativeWorks/elchi-archive` | GITHUB | IP-Datei 74d alt |
| `SailorMo0nEpic/soc-automation-update-channel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wimpysworld/deb-get` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonahgcarpenter/oswald-homelab` | GITHUB | IP-Datei 170d alt |
| `bmx-routing/bmx7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `astral-loom/astral-loom-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesseopdenbrouw/thuas-riscv-5stage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesseopdenbrouw/thuas-riscv` | GITHUB | IP-Datei 205d alt |
| `clumsyquest/secure-embedded-telemetry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tanbopiao/ai-action-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenzok8/small-package` | GITHUB | IP-Datei 190d alt |
| `bol-van/zapret2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nabudahab/Prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `w2s4m/dsl-2760u-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rknightion/graph2otel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberMind-FR/secubox-deb` | GITHUB | IP-Datei 110d alt |
| `diobeethoven/shellseek-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xtRx/pocget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rknightion/sf2loki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brendanraoult/external-process-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HoldMyBeer-gg/guzzle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haolinsong32-lang/stonevast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eldtechnologies/omarchy-plugin-unifi-protect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vaskivskyi/asusrouter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `privtools/ransomposts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enak223/project-casefile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdityaSreevatsaK/Taiyous-Anime-Library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcobonomi/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nicko51/encrypted-traffic-detection-xai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iximiuz/pathviz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanvmorais/dmarc-facil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VictoriaMetrics/VictoriaLogs` | GITHUB | IP-Datei 352d alt |
| `grandchallenge/MATHFORGE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nadun2009/Roblox-Cinematic-Orbit-Camera-Studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madworldpay/nfqws2-asus-community` | GITHUB | IP-Datei 47d alt |
| `endend2003-cmd/Tactical-Matrix-Console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MOHDBILA/minecraft-autowindowsize-mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `16chaurasiaprakhar-stack/picorv32-axi4lite-soc-sky130` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jandira-tech/jubarte` | GITHUB | Größe: 0 IPs |
| `WizLiang/LLaMA2-on-OpenLA500` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UK-Cyber-Defence/wazuh-zeek-node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n1cebot/tryhackme-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LancasterAgentic/devops-security-mcp-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doctorpos/helios-pagina` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logan2234/loomkeep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H-9W/Data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inode64/fsledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3ls3if/sys-admin-book` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tildaslashalef/artoo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ftTony/q-stock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afkzonagroup/tocsin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xwikex/vulnknowledge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `intelseclab/poc-archive` | GITHUB | IP-Datei 202d alt |
| `ThomasAtlantis/CVE-2026-125742` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StasonJatham/paramiko-apt-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitarns/traefik-modsec` | GITHUB | Größe: 0 IPs |
| `truffleruby/truffleruby` | GITHUB | IP-Datei 37d alt |
| `ApliNi/IpacPanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sengathirmcse/sigil-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `latest-debs/latest-debs.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abuiron/Terraform_IAC_for_Ecom_Microservices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luisadha/anti-hangman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwrt-xiaomi/xmir-patcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `satta/gommunityid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChristophKomenda/linux-dnat-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sergarsilla/vulnfold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p2pool-starter-stack/rigforge` | GITHUB | Größe: 0 IPs |
| `mopidy/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bodesteven-alt/Shared-Watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mperez90/Arx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ehsaanullah0/ehsaanplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dennis-Mboya/soc-analyst-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibrafall-tech/suricata-ids-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osty-dev/supply-chain-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheDuffman85/linux-update-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibrafall-tech/snort3-ids-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zyeyefyass/CubeX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MelixLab/XIGUASecurity10x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/junction` | GITHUB | IP-Datei 42d alt |
| `veltzer/pyapt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freyesperales/dev-experiments-365` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `terry2010/dsh-rss-news-zhuikan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webhippie/prom-to-apt-dater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FurinadeFountain/Vaelis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NasserHossam/nids-mamba-gnn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alex-llm-infra/llm-stream-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mordilloSan/unifi-os-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ycdxsb/PocOrExp_in_Github` | GITHUB | IP-Datei 1357d alt |
| `nicholaswilde/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FWGS/xash3d-fwgs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GrunclePug/backplane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pixec/burrow` | GITHUB | Größe: 0 IPs |
| `ARPSyndicate/vedas-signatures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kdeldycke/meta-package-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `h4ux/HomeOwl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichalisSingh/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARPSyndicate/cve-scores` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ransomNews/RedACT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asucodes/honeybe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OnurByte/OmaMonero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `francoisgn/SoHo-agent-relay` | GITHUB | Größe: 0 IPs |
| `djchen/ha-unifi-presence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ismoilovdevml/hangar` | GITHUB | IP-Datei 27d alt |
| `QT-Ashley/VulnParse-Pin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itxinfei/xfhj` | GITHUB | Größe: 0 IPs |
| `aws-samples/sample-cloudfront-functions-network-calls-patterns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OTInstaller/otinstaller` | GITHUB | Größe: 0 IPs |
| `opastorello/unifi-api-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spencernorton/norvi-office` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhaoweih/Shadowsocks-Tutorial` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudnativelabs/kube-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `podman-container-tools-community/distribution` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GhostTroops/TOP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Im-HyeonBin/hada-layered-antiddos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quiet-Robot/mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kartik-061/Sentinels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secnotes/searchpoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cwadge/apt-up` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TsukiNi22/my-universe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tom-Joad/ucg-config-backup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.Mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moriyama-dev/suisha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tieqianhao/cve-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pete-builds/mcp-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iss4cf0ng/pyWinDoor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snowx-dev/SnowFastULP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lance0/prefixd` | GITHUB | Größe: 0 IPs |
| `andersonit/DMARCConsole` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lidless-labs/wazuh-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trzsz/trzsz.js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xxczaki/homeassistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rehiy/isrvd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pgsty/pig.pgsty.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blendbyte/freshdeb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ramitalab/ruta-ciberseguridad` | GITHUB | Größe: 0 IPs |
| `Axemere-LLC/mvgc-apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VQD-BSV-Official/RecoveryJpeg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awalsh128/cache-apt-pkgs-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ry-ops/unifi-mcp-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ntdai95/ECE592B-Capstone-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/Oblivion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sergarsilla/wazuh-anomaly-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adesamaa/cybersecurity-portfolio` | GITHUB | Größe: 0 IPs |
| `simonkowallik/irulescan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simonkowallik/homebrew-f5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `K3ysTr0K3R/CVE-2026-19900` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rumaiiis/ransomware-readiness-assessor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rossijonas/stamp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samuno717/CAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suped-com/openbimi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `struct/isoalloc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `la109m/RailShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tnware/unifi-controller-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xcodz/SynapseMail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sololys/epistemic-architectures-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnarkiaDev/lily.cleaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abiodun0ashiru/Cybersecurity-Homelab-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RealSpap/onchain-postmortems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AxialForge/linewatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pkghaus/packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NaviAndrei/spy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rishikeshgowdakk/fyp-xrlids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arthrod/redline-reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drsajjadkhan19/BBDT-MATLAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iceteaSA/unifi-ptz-better-patrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Agungagr/physical-hermes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firefart/stunner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hutchx86/diy-port` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Graf3x/unifi-mcp` | GITHUB | Größe: 0 IPs |
| `hutchx86/diy-key` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doguyilmaz/tapster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiluxfnh/zero-day-ids-open-set-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getdovy/dovy-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NexSideloading/certificates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alex193a/Root-My-Pixel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olegzhr/altprobe` | GITHUB | IP-Datei 39d alt |
| `FrizzleM/SideInstaller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/raytheon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hack8-space/unifi-talk-local-rtp-fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SinarPandora/Jam` | GITHUB | Größe: 0 IPs |
| `SamErde/samerde.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arthur-ai/ai-detection-spec` | GITHUB | IP-Datei 32d alt |
| `Email8-dev/email8-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tencent/ncnn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JSv4/Python-Redlines` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Raavi29/RansomGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FightMan01/gl-xe3000-op25` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `middle-dot-network/agent-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThePsychDr/headroom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IK10101/Packet-Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apache/creadur-rat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MemShellParty/MemShellParty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huihuimoe/vyos-arm64-build` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devantler-tech/unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MiaoBuilds/filing-diff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lesseklab/jrSOCtriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unredacted/vpp-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `breed007/ha-fleetdm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MCSManager/MCSManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `okamoto53515606/homepage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DreamVoid/MiraiMC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dashidhy/UWB-Self-Localization` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quan666/ELF_RSS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `askalf/redline-rubric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jimmy-Smile-ltl/eg_captcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `floaty-bone/command-and-control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adanil-code/KmMultiWildcardMatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YeXuanHs/SukeHappy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rexemre/blockzero-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SteadyEOC/RangerTrak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robotina10/BrightnessControl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yogeshvar/homebrew-tap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radegast-edr/radegast-console-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drichards188/murmur` | GITHUB | IP-Datei 30d alt |
| `Gill-Bates/unifi-os-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rat-genome-database/RS-Rat-Strain-Ontology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmrig/xmrig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PattonAi1/PattonAi1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wazuh/wazuh-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chitoku-k/edgerouter-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wazuh/wazuh-ansible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesccupps/UnifiCameraViewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johncarmack1984/promptward` | GITHUB | IP-Datei 152d alt |
| `daemonless/unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `certd/certd` | GITHUB | IP-Datei 54d alt |
| `simonkowallik/irulescan-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `washburn766/ransomware-incident-response-plan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GAME-OVER-op/ZDT-D` | GITHUB | IP-Datei 256d alt |
| `seungheon8086/BrightDisplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MattJeff/sentinelmcp` | GITHUB | IP-Datei 188d alt |
| `vithurshanselvarajah/ha-glinet-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SukramJ/go-unifi2mqtt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ER723/recon-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wolfSSL/wolfMQTT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/zscaler-sdk-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frgfm/holocron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Martin2877/btab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abstrekt/Brighter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasader/sc26-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cerberus-Cyber-Consulting/LogSourcePrioritization` | GITHUB | Größe: 0 IPs |
| `yogeshvar/maxnits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MMEM/Threatfeed` | GITHUB | Overlap zu gering: 8.0% |
| `jcastanedacano/agent-zero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SWRT-dev/asuswrt-bcm` | GITHUB | IP-Datei 1551d alt |
| `Joowonoil/LumiMax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsik22/java4shell-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/zscaler-sdk-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xelitesystem/signing-cert-expiry-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Koen1999/suricata-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dkim0910/maxcandela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rat9/yi-hack-unifi-lite-y20` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rat9/yi-hack-unifi-lite-allwinner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `norypt-website/Norypt-Mudi7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `247it/switchconfig-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gupax-io/gupax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyos/vyos-build` | GITHUB | IP-Datei 2381d alt |
| `kolide/launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechubsec/rustunifimcp` | GITHUB | Größe: 0 IPs |
| `ZephrFish/UnifiCloudKey-fixup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Orang-Studio/OrangSign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Art-of-WiFi/UniFi-API-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyos/vyos-1x` | GITHUB | IP-Datei 526d alt |
| `Igor-G/redthread` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DigitalCyberSoft/glinet-employeewifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/cloud-native-aws-cloud-connector-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `systemslibrarian/crypto-lab-corrupted-oracle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chrsdrhm/fleet-homelab-gitops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NIKX-Tech/karshipta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michaelgreen-0/pow-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Muhammaduazir69/ns3-thz-ntn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `funmary-app/funmary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yuix-Networks/mac-vulnerabilities` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n3rada/sapsxpg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stalyn21/IDS-SCV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jupyterj0nes/masstin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cniweb/xmrig-monero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `googlesky/CVE-2026-61832` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyos/vyos-documentation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tempesta-tech/xFW` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DDactic/opi-calculator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERTCC/VINCE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eggplants/wafsolver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sJonathan15/tomo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ansible/workshops` | GITHUB | IP-Datei 3212d alt |
| `iss4cf0ng/Alien` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanhzkx/esp32-ble-mesh-sensor-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaximeWewer/wazuh-operator` | GITHUB | IP-Datei 193d alt |
| `nana4rider/home-automation-ansible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drmard/rust_samples` | GITHUB | IP-Datei 150d alt |
| `ryokn/databricks-certs-study-ja` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyos/vyos.vyos` | GITHUB | IP-Datei 2516d alt |
| `wojko6/Advanced-ASUS-Edge-Gateway-ZTNA-Infrastructure` | GITHUB | IP-Datei 92d alt |
| `canarddu38/DUCKSPLOIT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wealthystudent/rutern` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `becomethesolution/macdualminer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SolidGeeks/strata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Troja007/Orbital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SolidGeeks/muster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geetmangal/bmh-infra-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeWu-academy/LingOps-Enhanced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sricharan0312/ddos-open-set-recognition-rpl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tshakalekholoane/sip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bia-technologies/rat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FlowShift-in/IRIS-Mini` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gardan4/quillwork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhuot/kvm-switcher-comet-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/terraform-azurerm-zpa-private-service-edge-modules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anushamukka9/rag-canary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JSv4/react-docxodus-viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nesaris/SysLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clauseo-ai/stetdoc` | GITHUB | IP-Datei 49d alt |
| `ckgiri/safemd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daffydk1/asuswrt-vlanmatrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3xm0s/Stride` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marven11/EtherGhost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/zscaler-terraform-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Algernontraumatic377/weilanx-mind-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Raanank10/Medical-C5-System-For-SAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dlangille/anvil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XternA/xmrig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ch1ngg/Godzilla-MCP-Headless` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DigitallyRefined/ha-asuswrt_merlin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `z121245017-ai/clausediff-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanrishi/terraform-provider-glinet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ucnl/ucnl.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wlanboy/WebShell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n3rada/mssqlclient-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `numycode/xmmanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakshit-737/sluice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erdem-unal0/MeshForest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nccgroup/SteppingStones` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sous-chefs/snort` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noussairfennani/real-time-ddos-detection-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noussairfennani/ddos-ai-classification-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsuzanne/stigix` | GITHUB | IP-Datei 88d alt |
| `ZackFra/shortlink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `416rehman/DeepZero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Project-NIC/NIC-Heimdall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/terraform-provider-zcc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NotLoBi/NotLoBi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n3rada/toboggan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dromara/orion-visor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seahop/loomctx` | GITHUB | IP-Datei 70d alt |
| `SimoLaasri/nids-snort-network-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aws-samples/amazon-cloudfront-waf-secretsmanager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bitdolorian/xmrig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gh-andrem/DefenderXDR-AdvancedHunting-KQL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harshra1-ultra/ISAC-Code-collections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LMarkovWeb/fleet-arm64` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Asuswrt-Merlin/asuswrt-merlin.ng-3004.gnuton` | GITHUB | IP-Datei 1645d alt |
| `shehab6157-design/lateral-movement-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jorry103/Digital-Forensics-Incident-Response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dasmehdix/drone-dataset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodeXTF2/ScreenshotBOF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danicat/aida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmrig-zero-donation/xmrig-zero-donation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/terraform-provider-zia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrvishaljjoshi-cmyk/VJSS` | GITHUB | IP-Datei 91d alt |
| `optimuslabs-io/grokpatrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sakhiur2022/nightingle-47` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xmrig/xmrig-deps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `victormonsalves/network-backups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gaur-avvv/XGPT-WormGPT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SlashUsrVin/CAKE-SpeedSync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `technosf/zyxel_540_542` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OsamaWehbi/agent-replay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5yn7hp0w3r/file-transfer-arsenal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenvb/badusb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trymhaak/custom-detection-validator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agardnerIT/osquery-opamp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hank-ai/darknet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `higebu/vagrant-vyos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trialmidgard/AutoWindowSize-rpocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tiglate/Curupira` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Michael-mjk/aws-scalable-webapp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanrishi/glinet-client-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codekow/container-xmrig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmpsec/docs.osctrl.net` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcogrimaldi29/ms-102-study-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdolfMacro/eyeRat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lkgbaguidi/airwatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MetaViii/MetaAWD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laserbirdx/zyxel-nas326-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rubyattack3r/Rex-BOF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hauptem/F5-RFC5424-Syslog-Normalizer-iRule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hauptem/F5-SSL-Orchestrator-Tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hauptem/F5-APM-DoD-Warning-Banner-Configuration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `giansalex/monero-miner-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephanecharette/DarkMark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YashvantHange/Orc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akamai/CVE-2026-114938-java4shell-validation-mitigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aezizhu/mcp-captcha-solver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zulufoxtrot/ha-zyxel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bekonty/exfilbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Niam3231/monero-miner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quartztester/freenet_ynh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maifeeulasad/freelens-cert-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hadim/rdocx-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `19seniman/opacra-termux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `squasta/VyOS-config-script-L2-Extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ADORSYS-GIS/wazuh-snort` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xdea/exploits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DestroyTheKraken/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MX1234-c/fnos-tiny-yolov2-cuda8` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swastiksagar/snort.conf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IMmercato/Anonymous` | GITHUB | IP-Datei 550d alt |
| `kkaarthiek/secagg-unlearning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmaczan/yolov3-tiny-openvino` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secbyarafai/Snort-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hakaioffsec/coffee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RaGo17/opennccm-zyxel-port-mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hawkode/Snort-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actuator/cve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ubitquity/SignDrop-Mitigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adilhyz/webshells` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `durte30/xmrig-windows-tray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tylrcc/tremor-mesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LdDl/rust-road-traffic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sonii-shivansh/cycle-integral-sensor-certificates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zbalkan/rulevis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `huguesdelamure/glqos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `P4R4D16M4/ZyxelUntrash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VoxelHax/OpenBukloit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leo4j/Invoke-SMBRemoting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newsmoneymaker/veil-nodejs-pool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,523 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 5,146 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 974 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,075 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,199 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,679 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,595 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,394 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,204 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 364 | 12.8% | 109 | 2026-11-29 |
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
| `pourih_pfs_servers_list` | GITHUB | 1,080 | 4.9% | 10 | 2026-12-06 |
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
| `securitylist1568_fortigate` | GITHUB | 77 | 28.1% | 2 | 2026-08-02 |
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
| `armor_64_rosenritter` | GITHUB | 158,713 | 28.5% | 1 | 2026-11-29 |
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
| `cercatrova21_blocklist` | GITHUB | 10,001 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,651 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,749 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,143 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,392 | 84.4% | 0 | 2026-09-25 |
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
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 541 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,749 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 347 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 39,407 | 8.0% | 0 | 2026-12-06 |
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
| `jmobastos_bug_free_broccoli` | GITHUB | 14,449 | 2.4% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 179,919 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 131 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 856 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,875 | 1.4% | 0 | 2026-12-06 |
| `devil6_badips` | GITHUB | 4,146 | 64.0% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 21:12 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| GitHub Fresh Discovery | 2.2 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 3.5 min |
| Code-Treffer | 0.4 min |
| Kandidaten bewerten | 8.2 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,425 |
| 3-Vorfilter | 8,055 |
| 4-Pruefplatz | 1,513 |
| 5-Bewertung | 1,270 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 321 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 315 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 148 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 107 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 78 |
| 1-Suche | Ausschluss-Stichwort 'adguard' | 68 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,387 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 2,885 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 855 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 390 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 235 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 148 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 1,513 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 957 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 135 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 95 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 48 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 10 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 10 |