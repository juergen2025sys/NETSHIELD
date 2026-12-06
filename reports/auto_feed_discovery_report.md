# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 09:54 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 11 |
| Kandidaten gesamt | **11907** |
| davon GitHub (Topics+Code) | **11709** |
| davon GitLab | **198** |
| davon Awesome-Lists | **2432** |
| Tools/Libraries vor Eval gefiltert | **591** |
| davon Hard-Reject (awesome-Liste etc.) | **163** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6160** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **1428** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1329** |
| davon angenommene Repositories | **11** |
| davon abgelehnte Repositories | **1318** |
| Neu angenommene Feed-Dateien | **9** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **115** |
| Abgelehnte Repositories (dieser Run) | **1318** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **124** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **181970** |
| SQLite-Refresh-Cache-Hits | **105/115** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **1004** |
| Falsche Größe (<30 / >2,000,000 IPs) | **112** |
| Repo zu alt (>30d) | **110** |
| IP-Datei veraltet (>21d, Proxy >5d) | **80** |
| Overlap mit HQ-Feeds zu gering (<20%) | **9** |
| Sonstige | **7** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **1** |
| Download fehlgeschlagen | **1** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `soc_easi_cti_ipblocklist` | 117,871 | 57 % | 0.0 % | 0 T | 10,939 | 15/14 | 🏅 **HQ-Kandidat** |
| `risaro_checkrkn` | 334,449 | 12 % | 0.0 % | 0 T | 221,418 | – | ❌ Overlap 12 % < 55 % |
| `risaro_checkrkn_blocklist` | 307,417 | 14 % | 0.0 % | 0 T | 202,510 | – | ❌ Overlap 14 % < 55 % |
| `sjnhawk_ach` | 177,968 | 15 % | 0.0 % | 1 T | 80,689 | – | ❌ Overlap 15 % < 55 % |
| `jmobastos_bug_free_broccoli` | 14,377 | 2 % | 0.0 % | 0 T | 5,316 | – | ❌ Overlap 2 % < 55 % |
| `cloudlvadmin_alert_cert_il` | 7,047 | 4 % | 0.0 % | 0 T | 2,607 | – | ❌ Overlap 4 % < 55 % |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | 3,148 | 11 % | 0.0 % | 1 T | 0 | – | ❌ Overlap 11 % < 55 %; wirkt wie Kopie (kaum eigene IPs) |
| `telekom_security_listbot` | 543 | 14 % | 0.0 % | ? | 0 | – | ❌ Overlap 14 % < 55 %; wirkt wie Kopie (kaum eigene IPs) |
| `dkt69_storage` | 57 | 35 % | 0.0 % | 0 T | 30 | – | ❌ Overlap 35 % < 55 %; wirkt wie Kopie (kaum eigene IPs); nur 57 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `claudiusdecimius_ioc_ipsets_botscout_30d` | [ClaudiusDecimius/ioc-ipsets](https://github.com/ClaudiusDecimius/ioc-ipsets) | GITHUB | 3,148 | 10.7% | 0.0% | 0 | 🆕 NEU |
| `telekom_security_listbot` | [telekom-security/listbot](https://github.com/telekom-security/listbot) | GITHUB | 543 | 13.6% | 0.0% | 22 | 🆕 NEU |
| `risaro_checkrkn` | [Risaro/checkrkn](https://github.com/Risaro/checkrkn) | GITHUB | 334,449 | 12.4% | 0.0% | 2 | 🆕 NEU |
| `risaro_checkrkn_blocklist` | [Risaro/checkrkn](https://github.com/Risaro/checkrkn) | GITHUB | 307,417 | 14.0% | 0.0% | 2 | 🆕 NEU |
| `dkt69_storage` | [DKT69/Storage](https://github.com/DKT69/Storage) | GITHUB | 57 | 35.1% | 0.0% | 0 | 🆕 NEU |
| `cloudlvadmin_alert_cert_il` | [CloudLVadmin/ALERT-CERT-IL](https://github.com/CloudLVadmin/ALERT-CERT-IL) | GITHUB | 7,047 | 4.5% | 0.0% | 0 | 🆕 NEU |
| `jmobastos_bug_free_broccoli` | [jmobastos/bug-free-broccoli](https://github.com/jmobastos/bug-free-broccoli) | GITHUB | 14,377 | 2.4% | 0.0% | 0 | 🆕 NEU |
| `soc_easi_cti_ipblocklist` | [SOC-EASI/CTI-IPBLOCKLIST](https://github.com/SOC-EASI/CTI-IPBLOCKLIST) | GITHUB | 117,871 | 57.2% | 0.0% | 0 | 🆕 NEU |
| `sjnhawk_ach` | [sjnhawk/ach](https://github.com/sjnhawk/ach) | GITHUB | 177,968 | 14.8% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tominarievo/sitechecker` | GITHUB | Größe: 0 IPs |
| `steponeerror/ip-radar` | GITHUB | IP-Datei 97d alt |
| `klonet-it/ip-threat-lists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `klonet-it/ip-threat-lists` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `ncaq/uBlacklistRule` | GITHUB | IP-Datei 173d alt |
| `NotaInutilis/Super-SEO-Spam-Suppressor` | GITHUB | Größe: 0 IPs |
| `alaz/legitbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `honeydbio/honeydb-python` | GITHUB | IP-Datei 59d alt |
| `aw-junaid/Kali-Linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xalgorix/xalgorix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `altunelyusuf/SEN0401` | GITHUB | IP-Datei 52d alt |
| `martidu4/honey-ai` | GITHUB | IP-Datei 170d alt |
| `aiwaf-project/aiwaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djkurlander/knock-knock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `musicislife08/TelegramGroupsAdmin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alex8791-cyber/cognithor` | GITHUB | IP-Datei 219d alt |
| `JoeSz/Exopite-Anti-Spam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FelixIsaac/whatsapp-mcp-extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jacobyoby/honeypot-blocklist` | GITHUB | Format: 20.4% |
| `NecmiKural/oblivious-decision-tables-mdl` | GITHUB | Größe: 0 IPs |
| `0x7AK7/RedVector` | GITHUB | Größe: 0 IPs |
| `We5ter/Scanners-Box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlejandroDart/phishing-url-classifier` | GITHUB | IP-Datei 106d alt |
| `RS3921/AI-Driven-Pre-Transaction-Fraud-Risk-Warning-System-for-UPI-and-Digital-Payments` | GITHUB | IP-Datei 31d alt |
| `random-robbie/cloud-cidr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamNet-dev/MTProxyMax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chamanthmvs/Phishing-Website-Detection` | GITHUB | IP-Datei 28d alt |
| `peregrine-hammingbird/incident_ai` | GITHUB | Zu alt: 320d |
| `dantavares/RouterOS-Scripts` | GITHUB | Zu alt: 742d |
| `ADolbyB/flipper-zero-files` | GITHUB | Zu alt: 893d |
| `T1M3-30M3/RootNotes` | GITHUB | Zu alt: 233d |
| `Sorted1/FlipperStuff` | GITHUB | Zu alt: 1285d |
| `Kaliroot10/Flipper-Zero-RogueMaster-Firmware` | GITHUB | Zu alt: 1422d |
| `Shajan-2002/Network-Pentest-Commands` | GITHUB | Zu alt: 489d |
| `knightmare2600/d4rkc0de` | GITHUB | Zu alt: 4152d |
| `FlipperSetup/FlipperSetup` | GITHUB | Zu alt: 1169d |
| `cyberseclabor/EthicalHacking` | GITHUB | Zu alt: 676d |
| `Nipunk6/CDC` | GITHUB | Zu alt: 48d |
| `Truvis/Sentinel` | GITHUB | Zu alt: 584d |
| `oisin404/Flipper-Files-For-DEXV-Firmware` | GITHUB | Zu alt: 1415d |
| `emreYbs/Directory_Bruter` | GITHUB | Zu alt: 1079d |
| `Kaliroot10/Flipper-Zero-SquachWare-Firmware` | GITHUB | Zu alt: 1422d |
| `ASP-29/ZeroX32` | GITHUB | Zu alt: 78d |
| `Mrmatiiii/FlipperZero` | GITHUB | Zu alt: 1272d |
| `Oxooi/FlipperZero_BadUSB_scripts` | GITHUB | Zu alt: 1445d |
| `Cocainer/ClippingFracks` | GITHUB | Zu alt: 1494d |
| `tachiikoma/nezumi` | GITHUB | Zu alt: 3527d |
| `suspicidy/suspicidy` | GITHUB | Zu alt: 2687d |
| `NotUSEC/CyberDefHelperBot` | GITHUB | Zu alt: 57d |
| `bpbpublications/Mastering-Honeypots` | GITHUB | Zu alt: 793d |
| `MathTauAthogen/autoTOS` | GITHUB | Zu alt: 1624d |
| `TejaShiv/Basic-Honeypot-Tutorial` | GITHUB | Zu alt: 803d |
| `1Woody/Seax` | GITHUB | Zu alt: 2366d |
| `Mahendranath-Porandla/ehcd` | GITHUB | Zu alt: 522d |
| `husain-barot-786/Honeypot-Server-to-Detect-Attack-Patterns` | GITHUB | Zu alt: 508d |
| `DanielAndrade53/MSc-Cybersecurity-LC1` | GITHUB | Zu alt: 161d |
| `z0rs/get` | GITHUB | Zu alt: 199d |
| `Hackershala-Github/RubyWebPot` | GITHUB | Zu alt: 2229d |
| `OneDR/kali-web-hacks` | GITHUB | Zu alt: 3262d |
| `Irora-dev/trailer-stage` | GITHUB | Zu alt: 88d |
| `potherca-blog/find-typos-on-github` | GITHUB | Zu alt: 1087d |
| `Mohamed-dhia-saadi/inteligent-honeypot-` | GITHUB | Zu alt: 167d |
| `rewema/REWEMA` | GITHUB | Zu alt: 2863d |
| `statick88/whoami-labs-writeups` | GITHUB | Zu alt: 35d |
| `bakery/archer` | GITHUB | Zu alt: 3944d |
| `lmacken/lewk.org` | GITHUB | Zu alt: 4381d |
| `oswinoswin/zalnet_analiza` | GITHUB | Zu alt: 80d |
| `refade/Zeus` | GITHUB | Zu alt: 1704d |
| `csirt-its/IOCs` | GITHUB | Zu alt: 1771d |
| `insightglacier/Dictionary-Of-Pentesting` | GITHUB | Zu alt: 1234d |
| `rxu7s/Mirai-Qbot` | GITHUB | Zu alt: 1497d |
| `sudesh0sudesh/GithubIOC_Collector` | GITHUB | Zu alt: 558d |
| `AsokaKrsna/SignatureVault` | GITHUB | Zu alt: 847d |
| `frkncelik/Sigma-Rule` | GITHUB | Zu alt: 1763d |
| `e-caste/masters-thesis` | GITHUB | Zu alt: 910d |
| `ddm21/mitre-attack-pinecone-data` | GITHUB | Zu alt: 564d |
| `vishwanath-lab/defensive-security` | GITHUB | Zu alt: 885d |
| `Wittyusername12/ctrl-alt-defeat-graphrag` | GITHUB | Zu alt: 32d |
| `Timepass046/gh-repo-clone-leebaird-discover` | GITHUB | Zu alt: 1189d |
| `wintermanc3r/honey` | GITHUB | Zu alt: 3500d |
| `tastydoorian/amazonbot-edl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Azzurriii/egron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iankulani/rebellion_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eshin087/gcdRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Data-Unix/MCP-MALTEGO` | GITHUB | IP-Datei 35d alt |
| `GerardoKermitToy/FirewallX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tim-ip-check/iphone-socks5-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Esrevorter/OnionShop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Denisyoya/Proxy-List-Gamt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JanuszPelc/my-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TKS-3755/Apex-Z` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seifreed/bazaar-ti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djylb/slogx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ar4bnet-MK/interworx-secureworx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmediatech/nexus-recon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-go-scanner-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Slacksarenice/unifi-threat-feeds` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `Slacksarenice/unifi-threat-feeds` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `Slacksarenice/unifi-threat-feeds` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `theluckystrike/feodo-botnet-threat-intel-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thesanjayoff/Chennai-events-discovery-with-calendar-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x0SegFault/farero-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zcbiubiu/streamlink-bot-im` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TimothyOkhrimenko/BehaviorAV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kayitsang1/mail-blacklist` | GITHUB | IP-Datei 60d alt |
| `TangYani2024/kled-alos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dqipb200706/routinga-rules` | GITHUB | Größe: 0 IPs |
| `digicompkala/dck-threat-denylist-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kschmidtjohansen/wos-eu1-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nobit2274/Block-Off` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faizan03434/Phishing-Incident-Management-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samk1245/Shadow-Trace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NatLCyb/hybrydowy-honeypot-iot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MayuriBarmade/ioc-enrichment` | GITHUB | Größe: 2 IPs |
| `Erick4725/SOC-Analyst-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Edinson2499/log-hunter` | GITHUB | Größe: 0 IPs |
| `Jyothi-Swaroop5/AI-Cyber-Threat-Intelligence-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kakanda007/abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.SDK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leojm7jm9-jpg/polymarket-btc-5m-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faisal37990/mcp-security-eval-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasjens/ubuntu-endpoint-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nirajaurangabad/Fast-API-Scanner-CMD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niranjanrsuresh/wazuh-ssh-bruteforce-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `digfoot22222/SPLUNK-SSH-BRUTEFORCE-TRIAGE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MICKYSOFT101/Detection-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArjunaFransesco/cyber-threat-nids-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kokamoka326-arch/CyberGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakeshr9611-afk/ssh-bruteforce-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeoFrasson10/medusa-bruteforce-lab` | GITHUB | Größe: 0 IPs |
| `whosmitri/ssh-hardening-bruteforce` | GITHUB | Größe: 0 IPs |
| `Ahmadikram007/soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `optinsoft/DiscordRunner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vineyard-Intelligence/ip-observation-history` | GITHUB | Größe: 0 IPs |
| `BlueSignalgit/Threat-Intelligence-Map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arpwatcher/malware-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baaltazar25/feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boscolam/SecurityNewWeb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BokyApps/BokyQR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Capataina/Sluice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caretak3r/attack-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maver1nd/cyber_deception_framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xMinomus/tweakbon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5aranx/AD_Notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `affectd/affectd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siriandrino/vulnscope-local-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lostiinspace/nasa-neo-threat-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dynamic2603/proxy-probe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/1lookup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhed-IT/Cybersecurity-Threat-Intelligence-Analysis-Level-3-Certification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafaelmoreiraal/-tcc-cti-misp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riyadh1734/ShieldPress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProAdmin007/Poland-Energy-Attack-Visualizer-2025-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mzarem01/soc-home-lab-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dheeraj880/sentinel-detection-as-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MikeRiveira/unifi-network-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alienpentest5963/AlienRACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6r33z3/ros-abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-go-scanner-guard-traefik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-go-scanner-guard-aws-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-go-scanner-guard-cloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ao3575911/botproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alantgoff/aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RocX-Network/rocx-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taygos818/fortigate-copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephen-barron-cloud/FortiTLDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umairhaider-dev/hookline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JustAundre/shellcam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codingseeker/ravelin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deivermperniah/cyberguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhamalalaxman/spam-email-detection-nlp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Timikana/rootwarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErenOzgu/asterisk-gcp-iac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saizul/wp-login-limit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phantomvps/vps-first-steps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itefix/ulaknode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csy-11/N.E.K.O.-Auto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s3lfcod3r/selfthreatmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ewertonbsilva/Sentinela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dongkeyKong/PurplePi` | GITHUB | Größe: 0 IPs |
| `ishaantaneja/soc-correlation-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcybershield/soc-homelab-wazuh-suricata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vishakha77/Injection-resilient-ai-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freddy-zapata/home-soc-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vladdraghici383/suricata-pfsense.lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-filetypes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `rmk82591/small-office-network-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mushfiq11235/nessus-dmz-security-hardening-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loudjeina-Rabahi/opnsense-firewall-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GUAR-NIX/ANDES-HOMELAB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Roxas178/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SysriX/access_monitor_ha_integration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdelmonemAwad/os-configaudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daimik/pfSense-Telegraf-TLS-CA-Fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nfsmw15/dns-mgr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackcharger/home-infrastructure-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gamezaa007/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mietzen/caddy-dns-pfsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Croionxx/macos-pfsense-autologin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saintmicha3l/NetView` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wgourley/vps-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArsIS-02/zaslon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `lidless-labs/cyberbrief` | GITHUB | Größe: 0 IPs |
| `prox0959/ShadowTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seccontrol/seccontrol-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadaun-leo/veriguard-wazuh-edr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coldkernel/openedr-architecture-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kjm0719/AegisSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kawalkalirai/tritrace` | GITHUB | Größe: 0 IPs |
| `Lipikasree/adaptive-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevji1337/Agentrouter-unified-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skand203/CyberSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OPhish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ralphare/phishing-email-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LOIC-only-one/gonc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chengxiaoyu1119/Yucedu-Vlunhub-Scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nchant8ylowapple/php-abuse-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erickcano-cpu/log-scanner-abuse-notifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lihulkoso23/abuse-tracker-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanketpund4046/threat-lens-ioc-correlator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/a10-networks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amir-Abdaoui/asyncrat-detection-pack` | GITHUB | Größe: 0 IPs |
| `zackbear/DB-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imagewize/birgitte` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alvinxsonny/the.binge.library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `indranio/bot` | GITHUB | Zu alt: 595d |
| `aseec-lab/llms-for-code-analysis` | GITHUB | Zu alt: 830d |
| `maus-me/minecraft_scanners` | GITHUB | Zu alt: 797d |
| `danielsolo707/AI-Agent-Security` | GITHUB | Zu alt: 95d |
| `Jeryoss/jed-guardrail-lab` | GITHUB | Zu alt: 105d |
| `sandbox-quantum/switch` | GITHUB | Größe: 0 IPs |
| `tribixbite/CleverKeys` | GITHUB | Größe: 0 IPs |
| `zenstory-ai/zenstory` | GITHUB | Größe: 0 IPs |
| `Lore-Hex/quill-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vox-browser/vox` | GITHUB | IP-Datei 40d alt |
| `BachoSeven/dotfiles` | GITHUB | IP-Datei 1884d alt |
| `faizdevx/ThermoTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kal1010101/ultimate-sys-hardening` | GITHUB | Größe: 0 IPs |
| `braedonsaunders/ether` | GITHUB | IP-Datei 38d alt |
| `hermeshai/hermesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lishize20040802-rgb/dsh-deep-ptc-mode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrPunyapal/laravel-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FleetingEcho/lazygitGo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yushang657/DSH-YS-pojia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eric11yothelast-Hwanshen/PhantomCheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `speed47/qpxtool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secretsifter/secretsifter-burp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pullboxapp/pullbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ohdearapp/ohdear-php-sdk` | GITHUB | IP-Datei 485d alt |
| `SiaFoundation/renterd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wesmar/kvc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bidhata/Hiby-R1-Mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunil-gumatimath/credsclaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ullaakut/cameradar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trackawesomelist/trackawesomelist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `testssl/testssl.sh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bst04/CyberSources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ilias1988/Hacking-Cheatsheets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `PatchMon/PatchMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GAME-OVER-op/ZDT-D` | GITHUB | IP-Datei 256d alt |
| `budimanjojo/home-cluster` | GITHUB | IP-Datei 303d alt |
| `anthr76/infra` | GITHUB | IP-Datei 371d alt |
| `hcloud-k8s/terraform-hcloud-kubernetes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devstaff-crete/DevStaff-Heraklion` | GITHUB | IP-Datei 3979d alt |
| `drduh/macOS-Security-and-Privacy-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nishikawaakira/waf-dojo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/fucking-the-book-of-secret-knowledge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uchkunr/unifi-best-practices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cloudiny/totk-ps5-recomp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Euvaz/gitops-home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CubicLM/CubicLM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VultureProject/vulture-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Long0823-1/TS-Encode-Flow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MolotovCherry/stegcloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maiychrus25/OpenCoop-DX-OS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WumboSpasm/archive95-server` | GITHUB | IP-Datei 99d alt |
| `dovahkiinjeff/OpenHW` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BadgerOps/terraform-provider-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaronphifer/triagewall` | GITHUB | IP-Datei 197d alt |
| `TeamElabsWork/project-wing-aiml-chapter-1-project-2` | GITHUB | Download-Fehler |
| `DerekTurtleRoe/Turtle64` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dweekly/lawn-lapse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juju35/ha-system-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evolutionstorm/krineon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ersinkoc/Agora` | GITHUB | Größe: 0 IPs |
| `openprx/sylvode` | GITHUB | Größe: 0 IPs |
| `zhaoxinghua09-cell/uibc-core` | GITHUB | Größe: 0 IPs |
| `openprx/prx` | GITHUB | IP-Datei 6d alt |
| `Jdavid77/home-cluster` | GITHUB | Größe: 0 IPs |
| `wr-max52/openspace-game` | GITHUB | Größe: 0 IPs |
| `chaishpish/free_server_v2ray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `packerlschupfer/octeon-flowtable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thrive-spectrexq/nxc-rs` | GITHUB | IP-Datei 95d alt |
| `momoshub/J.A.R.V.I.S.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `retail-ai-inc/vulman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jyh/x86lean` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/sylvode-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-voice-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/voice_talk_realtime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-voice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M-Pineapple/hubspot-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsuyoshi-otake/m5stack-tab5-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudycelekli/rudycelekli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poyrazK/faas` | GITHUB | Größe: 0 IPs |
| `Blackwellboy/hf-vanished` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dynasty9/Frontline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rodolfoconcepcion/unifi-udm-pro-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwisp/ansible-openwisp2-iptables` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `namastex888/worthit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `murchie85/murchie85.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xore-Inc/APIARY` | GITHUB | Größe: 0 IPs |
| `mikopbx/ModulePT1CCore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2-B-Continued/Skywave` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youchengcheng/zhixiu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lukegalea/ash_enterprise` | GITHUB | IP-Datei 24d alt |
| `mahesh-labs/polygot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vulnesis/belai` | GITHUB | Größe: 0 IPs |
| `Eugen68/FTDX10_FTX-1_Network_Remote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hqorgs/statushq` | GITHUB | IP-Datei 22d alt |
| `vwinck-dev/WIP-edgelink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `btkostner/infrastructure` | GITHUB | IP-Datei 46d alt |
| `gostudio-ai/curated-black-friday-cyber-monday-deals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OfficialSparkMC/Quzr-Addon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CO2T5ZN/wxhook4.1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emersonmattos00/joseph.matthos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kimtoma/ontology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bbjj12345/SilverFoxBlocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drkostas/claude-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iam-py-test/cloudflare-usage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zakadili/nexus-3d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JebetrexxMC/wagu` | GITHUB | Größe: 0 IPs |
| `mozufu/pirc` | GITHUB | Größe: 0 IPs |
| `ekylibre/fourmy` | GITHUB | IP-Datei 29d alt |
| `namann5/Packet_analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vlang/zed.v` | GITHUB | Größe: 0 IPs |
| `cashorcardsir/fictional-waddle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devmogged/moddedMC-rust` | GITHUB | Größe: 0 IPs |
| `iskandarnorazli/Awanfs` | GITHUB | Größe: 0 IPs |
| `ThinhNguyen2005/UTH-Connect` | GITHUB | IP-Datei 35d alt |
| `SIU-Sirocco-2026/sirocco-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kashaff-codes/apollo-m` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffgurd888/thet-logos` | GITHUB | IP-Datei 30d alt |
| `SamErde/SamErde` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qdung030404/LingoRoad` | GITHUB | Größe: 0 IPs |
| `NEPTUNEEDER/NEPTUNE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FartaDavid/hackItAll_2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Terra-Online/Atlos-Blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nurunnobejisan/BanglaTau` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fulfilium/suzatary-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mensorigo/OrigoDrop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AiMsTaR0506/zhiniao-helper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joseairosa/bitcoin-p2mr-pq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nashingofteeth/nile` | GITHUB | IP-Datei 22d alt |
| `545e/snmk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niakw/nanoSUITE-Encore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aariiparekh3012-collab/limit-order-book-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudburrow/cloudburrow` | GITHUB | Größe: 0 IPs |
| `dean-plude/freemac` | GITHUB | Größe: 0 IPs |
| `GordonWei/victoria-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rayenboussayed/opendocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kylian-MB/mydomo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `forestqqqq/dubline-subs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulmotvani0-sketch/aws-serverless-secure-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wwwsahilchand123-maker/wwwsahilchand123-maker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cpyeoman-crypto/project-25-26-seravo-0-sapor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phytometrics/phenopaper-colab-notebooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ninoseki/mitaka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersader/WebsiteTechMiner-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dgtlmoon/changedetection.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misiektoja/spotify_monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matiash26/steam-osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atiilla/geospy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/dnsx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `david3107/squatm3gator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wireservice/csvkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamodywe/telegram-scraper-TeleGraphite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seekr-osint/seekr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeiserX/BuscaPaginasBlancas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Datalux/Osintgram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s0md3v/Zen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khast3x/h8mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bevigil/BeVigil-OSINT-CLI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArthurHeitmann/arctic_shift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `p1ngul1n0/blackbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qeeqbox/social-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsale/TeleTracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soxoj/maigret` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NPCmillionaire/govint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomnomnom/waybackurls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atenreiro/opensquat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mantisfury/ArkhamMirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Berchez/OSINT-steam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zenkdom/parse-everything-global` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tg12/phantomtide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayxkaddd/Osint-ToolKit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sockysec/Telerecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axmaier/tme-s` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hstsethi/in-mob-prefix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeiserX/Wayback-Diff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amnottdevv/atdork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juandresrodca/DorkCraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tr00jan99/W3Lc0M3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shark0816/addresses` | GITHUB | Overlap zu gering: 0.0% |
| `jamieastley/valhalla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EnergizedProtection/block` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gusres/dunia-belajar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryjdfkrfkurdfy/extrehsefhe` | GITHUB | Größe: 0 IPs |
| `etoneya-mirror-kangelxyz/etoneya-mirror-kangelxyz.github.io` | GITHUB | Größe: 0 IPs |
| `etoneya-mirrors-best/etoneya-mirrors-best.github.io` | GITHUB | Größe: 0 IPs |
| `etoneya-mirror-rf/etoneya-mirror-rf.github.io` | GITHUB | Größe: 0 IPs |
| `etoneya-mirror-su/etoneya-mirror-su.github.io` | GITHUB | Größe: 0 IPs |
| `jkbot-dd/cfip` | GITHUB | Overlap zu gering: 0.0% |
| `giorgiotskh/agent-passport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NavisWORLD/The-beast-box-` | GITHUB | IP-Datei 78d alt |
| `PipetteGh/An-Empirical-Assessment-of-Africa-s-Post-Quantum-Cryptography-Readiness-and-Strategic-Roadmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Demo-Adamolekun/aletheia-proofos-commons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trendyzima/blogger-and-GitHub-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viztabviz-lab/rescene-now` | GITHUB | IP-Datei 49d alt |
| `xX-its-amit-Xx/functionfollowsform` | GITHUB | Größe: 0 IPs |
| `alex00Pirotskyi/mudra_flutter_web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eclairss17/0xGeez` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `New-Alex/ad-build-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyperbolictonic/opencode-anti-slop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harisankar-01/Cloudflare-WAF-Log-Monitoring-Analysis-Dashboard-Using-Splunk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IlyaasK/nes-eval` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a0m6hbm9/test3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `01shane89-jpg/AXIOM-APSAP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `APReddy-AutoBotz/EmailMonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amoghnellutla/VinVerdict` | GITHUB | Größe: 0 IPs |
| `timoconnellaus/keep-it-moving` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x-cmd-install/havn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chinchiang/VibeCheckHarness` | GITHUB | Größe: 0 IPs |
| `kumarshubhaaaam/FileXstream` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pelakom/ci-cd-health-run` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `initmartin-skills/catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VishwaPatel2004/DataShadow-Web-Zero-Trust-Personal-Data-Architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnkitBali/casa-lucia-private-dining` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RecurringNoob/CiteDesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SQCU/mesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4pwtnrvcr7-alt/blackout.network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MohRamadan24/page-generator` | GITHUB | Größe: 0 IPs |
| `govindmaddala2107/microservices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `David-Verma/Journal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elisha-nwl/Just-Wan-Shot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andrew2712/rainbow-chemicals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `douglaz/farseed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stumbras/ea-exam-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skorani/apricot-morning-4h9` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phatnguyen03022001/english-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akiranakayasu-eng/SyncPlayer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ravindrajaipal/kaumod-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeesshhhh/HHz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefanoamato93-wq/finance-sankey-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fcshen/news-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theyappie/yappie-pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ubeffiong/plasbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vraj26shah/yubi_challange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaditya1392003/nekoangel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `greami/Freud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rizwannshaik/Enterprise-SOC-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NgGuanZhe/FileGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ferroxdev/ferrox-2` | GITHUB | Größe: 0 IPs |
| `shramee/agentic-markets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theNovember22/scoutindia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jiazixin/vvideo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TaKakun33/PPKApp-PresensiPraktikum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ninethree093/MSM8916-Linux-Actions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasishinfant/scam-script-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pavithran-R-A/Cutlyra` | GITHUB | IP-Datei 69d alt |
| `Dukes0O/the-duel-remake` | GITHUB | IP-Datei 74d alt |
| `privden/privden-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bromenie2026-commits/Cointracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `montanon/hack-infra-futuro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tejas-52/tejas-52` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomcat080/post80s-uncle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RAKSHIT1998/collective-ai` | GITHUB | Größe: 0 IPs |
| `mohitmjm/rivano` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kosioakuro-Nick/plp-da-a4-student-eda-and-board-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qxsazz/model-gate-sub2api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `szymonwronski/BREAKER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `couchemar/lasp` | GITHUB | IP-Datei 40d alt |
| `gopalaakkrishna/sports-model` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `APReddy-AutoBotz/Project-Delivery-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zeeekrom/Zeeekrom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Open-FROST/openfrost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `murungicollins230-design/ai-scam-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XidT01/Solana-Trading-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ss-vidit/LibroLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kamalraj21/greenape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaxongowithdev/Cast-Card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rohitsuryawanshi19/yubi-challenge-rohit-suryawanshi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iron-Signal-Systems/pathfinder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bryn1/konstant-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyfather/thinking-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SuperPyonchiX/.agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliaydemir/nfa-src` | GITHUB | Größe: 0 IPs |
| `Seif-Abdelhamid/qready` | GITHUB | Größe: 0 IPs |
| `trick77/ship` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codetibo/shipcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FlorianLeonSteenbuck/oGMKDev` | GITHUB | Größe: 0 IPs |
| `norsemen-local/eal-issues` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kpdhuang/tidepool` | GITHUB | Größe: 0 IPs |
| `slotsandclots/The-World-As-It-Should-Be` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GetGet99/dotagents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lightrock/hic2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monislabs/coordinator` | GITHUB | Größe: 0 IPs |
| `dawdles-6-sailor/Wild-Life-Leaked-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brunosouzas/stackledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `papawattu/coxswain` | GITHUB | IP-Datei 53d alt |
| `Ememayyy/farsijudge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bajgaisandesh8-gif/portfolioooo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Savi-Swar/exchange-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EcoreAi/adabox-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnEntrypoint/srt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DmitriyTopka/covered` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `just2512/video-director` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KUNDURUHIMANEESHREDDY/composer` | GITHUB | Größe: 0 IPs |
| `webmasterfed/bhl-2026-localhostdeployers` | GITHUB | Größe: 0 IPs |
| `aeharding/greenlight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pneuma-io/sylvia-gm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erfanmohammadi1998/HodhodShare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arlandaren/TGBOT-videomaker` | GITHUB | IP-Datei 17d alt |
| `ImBiagio/languorino` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsurya114/supply-chain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thrydwolfvalefor/autoattack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kidoxdavid/twiqo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WIN4ig/warp-healer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `louielynabella/TamBot-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eamax-code/provenance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SyedMuhammadAbdullahShah/Wazuh-SIEM-Evaluation-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theaob/pool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JohnWangggg/magpie-council` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bropump/npn-kora-seeker` | GITHUB | Größe: 0 IPs |
| `mgjr-73/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `makurosolusi/panel-termux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Baye-19/FeedBack-System-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mykolatsivka/sonyakh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HasJamOn/Burpified-Garfield-Library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madhusudhanreddy-03/Order-book-engine` | GITHUB | Größe: 0 IPs |
| `paulstaab/email-ingestor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arpia97/AMQToursGatcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StealthCat/MrPatchy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrhamza55667-dev/eurovista-international-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sreejith19931/SRFlasher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jds-23/colosseo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertpezdirc12-design/muzej` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevinelong/harness-lab` | GITHUB | Größe: 0 IPs |
| `clobber171188choicer/As-One-We-Survive-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parler-haut-interagir-librement/phil` | GITHUB | IP-Datei 24d alt |
| `htmlfarmer/xyzo.org` | GITHUB | IP-Datei 22d alt |
| `colonels7juncoes/WTF-Waifu-Tactical-Force-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chinedu-Onyema/flask-app-security-testing-with-SAST-SCA-DAST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxtraxv3/labhair-liom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `261-nun-0022-byte/Bug_Hacker_Ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kooks-arraign783/Belmonts-Curse-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bnglananh/Clinic_Management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alchemist-Aloha/tb322fc-archlinux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lab-ambient/cohortplane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HDN06/Onoma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shibam-coder/vibecoda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliicex/aa-xmpp-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuckjudgment-17/ILL-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TomaszJudym/openrouter-discounter` | GITHUB | Größe: 0 IPs |
| `go-fileshare/fileshare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedmorgan86/gymeg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lu-dos/veille-logement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `privden/privden-macos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glazeenjoy65170/Tempus-Triad-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CThawngs/Router-Sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuowoo/session-note` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ButterCaptain/Guitar-Hero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mappings-copings-1145/Void-Diver-Escape-From-The-Abyss-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IshaMahadev/yubi-challenge-4-isha-mahadev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roshansth10/Parcelo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anish517/gyno_camp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Schneewolf-Labs/math` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brglawman-lab/myonlinehome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vongsi/Hmong-Laos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jiahaoc040-ai/veriflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anish2804/tripwire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devonflap/RYNOSCAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `auninajihazamri2-tech/Vulnerability-Analysis-Week3-Bluemoon_Auni` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `writeCasually/deepseek-harness-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liamdavis3964/backup_logs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bornmanr/muis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DoctorMozg/mozg-ai-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aravindh-nuka/mcp-tri-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alex-matthews/home-ops` | GITHUB | IP-Datei 199d alt |
| `nirjharff2/huurbaken` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sa20AI/Project-Sentinal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Frankreal95/prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faudzanulhakim/vanthex-osp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Supremeai-bd/supremeai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Livinglive234/2009-escape-carplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmoneyUK/three-kingdoms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itisakshay06-glitch/sentix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sriharsh1104/Team-coach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arisht2014-glitch/kindspace-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshaydubey05/Seaworthy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaxSidePj/CrptRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whoankitchauhan/ORBIT-2.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jebrandao/cybermap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheNaor/cloud-security-case` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akintoyesodeinde/copilot-ai-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jingoworld/trek-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lbois39000/collection-vhs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaisaragess/rice-leaf-disease-mobile-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kkvijo/mandati` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gjugo/software-factory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshlf/pnp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anbu-2006/davinci-resolve-studio-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vicky-cmd-run/yubi-challenge-23BCE7930` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ilyvesta/seriesbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsrman/hermes-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Supa-Media/context` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bijanbijane/Audiocode` | GITHUB | Größe: 0 IPs |
| `quotecrafthq/quotecraft-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rayanzulfiqar035-wq/StegChat1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2025aa05560-madhu/api-driven-cloud-native` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yosrhmouda/commonground` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pSyDaX/Autopsy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmxb88/Bastion-Agent-Defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparlane/xw-multiplexer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rk-ranjith0143/RookieBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rashidmanhas/SERPSpur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2025a6r053-rgb/RP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stscott/skillvet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nathaniel-Alphonso/triadic-set-telemetry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GK-sugar/qiannengtansu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tognet/maiamailguard-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gnosia93/ai-agent-eval` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Max1937/skyward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndrewGodlewsky/copilot-repo-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PixiDigital/Gumshoe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WuLinLee/my_uosc_danmaku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ozykhan/impossible-mesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhanase731/travelseek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nanki-kaur/yubi-challenge-voicesentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramizoyunrhimli-lab/cloud-pc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ydz0616/GEPA-Harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jirisuke0121/gunrun-sky-proto` | GITHUB | IP-Datei 36d alt |
| `gjrichter/ixmaps-gl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zkf0587-lgtm/mint-radar` | GITHUB | IP-Datei 34d alt |
| `gaofeng21cn/opl-fleet-host` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mildorbit804/douban-group-blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kazi-Rayhan/ugvrich` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tahtah2020/science-island` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aastha008/Yubi-challenge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasin7a/huurbaken` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TaskeenSiraj-cell/AI211_CampignIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chaosxplay/GameMetadataManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mihaelul/Hackitall-DB-Il-Consiglio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataVallis/pet-prep-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Astyrix/kalshi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edisonmalasan/spectre-mail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DanacoOfficial/danaco-diagnostic` | GITHUB | IP-Datei 39d alt |
| `lab-emi/RustRCX` | GITHUB | Größe: 0 IPs |
| `ksu-gitreaper807/tide-terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KADEPRANAYK1218/NETWORK-WALKS-B084-WEEK-4-INTERNSHIP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bladeplayz4996/NEXUS_v5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OGD09/radiolack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhattasubash/research-paper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dheeraj-Toolantu/TradeAIPlusApp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Calafan/ScatoloneQuintet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pohib/us3fult00l` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adilfarooq-2006/securevault-micro-finance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaxongowithdev/Kiln-Note` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osty-dev/supply-chain-benchmark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `made-foryou/made-cms-package` | GITHUB | Größe: 0 IPs |
| `jaredreser/Sherman-Oaks-Galleria-2.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IIIemode/three-keys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ByKite/pocketguard-seeker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onerentop/agy-desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ak800i/kestrel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viditpawar/fantasy_premier_league` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prog-Ben/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RudranshG07/some` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `paudel01anurag/statue-capital-vulnerability-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdverserialAI/cyberseek-transparency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iamgetty/metadusk-identity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charithmilinda/charith-milinda-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mq2014/gunfire-v2-main` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `steverice/terraform-provider-webos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhritisman007/WORKSYNC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kingksjo/movie-recommender-two` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `R-E-Miller/cablarr-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ludios/dimmscrub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lilhareanand22/MobileSecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zkasuran/telegraph-s2-miners` | GITHUB | Größe: 0 IPs |
| `Vishaldubey2210/EZApply` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saturnarians/Jobpilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toenteenteen/mobile-security-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umayal2006/Kavach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nightloom-dev/Cordon` | GITHUB | Größe: 0 IPs |
| `PhungTNT/viphish-m1-tracker` | GITHUB | Größe: 2 IPs |
| `Keshuuexe/VoxScore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shibilit/caelens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rain8908/VoltDock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `perfidy-joke8633/Sugar-Phone-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openbga/environmental-lims` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruwinika97/ruwinika97` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iprodev/Novra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kathiravanagit/forgexmedia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nataliastachowiak-bit/Cirural-Sanierung` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maliktuwaidan/agentic-project-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CarterM200/evona-signals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thurlow-research/seriatim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prajwallshetty/cognicsa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MemberTechnologies/Yes-Father` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itzMANAV07/TwinPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `the-whiz84/hardening-linux-servers-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nzf210/nafaz_arb_v3_1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wozt/ch-tv-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itom123/a-g-sub2api-alternative-uiux-with-sidebar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamuelGaitkoski/GameStore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZolotovTU/engineering-toolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishnalogs/AI-Scam-Sheild` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `delimits84698tingling/Skyclimbers-Beta-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayasha7/AEGIS-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devstationlabs/dev-shipyard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vuthehuyht/voicebridge-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arjunkahar02111-alt/api-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xJian21/midbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omorfarukhr/PocketDesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dtech982/teletype-station` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Martinfort/revenant-wow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShatteredSovereign/sovereign-mcp-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hibaqomar/klan-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iHateCoins/Hacking-Sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kagome6/Universal-Brain-3D-v2.1-InkBlitz-3D` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nonameolsson/nightjar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RayanBVasse/Expressed-Inner-Life` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AS76/SiteAssistant` | GITHUB | Größe: 0 IPs |
| `CoderSanket24/AI-Query-Optimiser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rustyvcs-sys/RustyGoo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brokadevelopers-254/broka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djshellshoxxx/GhostPay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Br0mithius/Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiweiniboss-cmd/allfeedback` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Satyajeetkumarofficial/Adv-RenameBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anserabdullah791-collab/harmony-ai` | GITHUB | Größe: 0 IPs |
| `mofluxx/Betbot-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munisp/openhealthOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DCMii-viper/DCMii` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dheerendrapratapsingh/VoiceGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alanshilu/Logsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `topmember-build/Tidiq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Keerthan7294/athena-ids` | GITHUB | IP-Datei 37d alt |
| `rainer-tammer/decode_cer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arunimshukla/ai-security-job-alert-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregorskii/BiSPath` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kassoulet/lintlint` | GITHUB | Größe: 0 IPs |
| `Mayank21222/hybrid-rag-research-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenVibers/OpenVibe.Chat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geeked-aadi/mitmproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wxmpire/tcm19-panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ekuelkpodar/Autonomous-Cyber-Defense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mo7amedgom3a/b2b_sales` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TPZZ759/phosphor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaxongowithdev/Loom-Card` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mechanophile/Cyberstorm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohammedmarzuk17/EduShield` | GITHUB | Größe: 19 IPs |
| `chenxi-Eumenides/bilibili-fishstorm-block` | GITHUB | Größe: 0 IPs |
| `ajaykumar82474/Ai-Scam-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lumieregiurare-ops/newsites` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rathnasgala2/template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buzag/poposta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sreevatsa33/cybersecuritylabs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sreevatsa33/FML_project` | GITHUB | IP-Datei 65d alt |
| `Mightyman14386/GeoTracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WSINTRA/chore-a-gry` | GITHUB | Größe: 0 IPs |
| `ConsciousCode/holokeep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onewaytek/owt-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdulrhman-rehaili/net-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dautonb/rdx-data-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmptyFishTank-JB/Space-Wanderer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SMVie/WinManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jossammil/rumb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dimondb1/cardthing` | GITHUB | IP-Datei 45d alt |
| `Xusan-077/maktab365-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CuttingEdgeDevelopment/swim-events-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eltonaguiar/antigravity_review_Nov192026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahi777555/VoiceGuard-AI-The-Intelligent-Safety-Auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cdtalley/governed-text2sql` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AKAlexsey/swarm-esp32-fw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForAllCodeSouls/hotspot-panel-magisk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jourlez/plangraph` | GITHUB | Größe: 0 IPs |
| `ldavis2700/ai-revenue-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lin-jie22/PyautoL-V6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `korarit/dust-from-satellite-image-thailand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OFFICINA-FERRARIA/BLOX-TAK-ECOSYSTEM_GLOSSARY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Spgtx/Reforiq-flash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metio/kajero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deep-Joshi-267/Problem_3_Adversarial-Market-Making-Agent` | GITHUB | IP-Datei 336d alt |
| `MOKOOLI/MOKOOLI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `studioappsorg/forms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0thernes/0thernes-research-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bisrat24/Wifi-analizer-and-hotspot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seventechsa/seven-tech-amamn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `holroydchase-afk/studio-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aiAdzari/letv-legacy-tv-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pxar/resiliencesynch-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kartikey-97/PhaseSight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bartrumb/edgefetch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andygargol2010-afk/tradesim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NareshMaddela021/NM7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prasannaverse13/rug-check-blink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yacinehrc/Dev_Studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gunjankumargaurav7350/devops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `supriyam2468/AI-SCAM-SHIELD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nabour-labs/specjutsu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chenliren9527/karat-interview-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdulrhman-rehaili/log-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `innocentgaming/PromptWars-x-Sphoorthy-Engineering-College` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreeyegroup/corei-os-mini` | GITHUB | Größe: 0 IPs |
| `rezzrlnmy/bountix-reports-2026-11-29` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chaser1780/CISR24` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyperion-lsp/hyperion-lsp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stars0027/netguard-ai-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ffpoke/phpvms7-AfterburnerDispatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flober81/ai-discovery-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Geeky-ash/Premier-League` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brawer/production` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshit-nimje/printloop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephenlclarke/meridian` | GITHUB | IP-Datei 10d alt |
| `szymonrychu/agents-orchestrator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fernandogarzaaa/HERON-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khlivniukoleksandr/cardputer-wireless-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhnovice/AnuvachAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamRepository25/Vulnerability-Security-Assessment-Tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EthanC100/em-macro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toku463ne/cld_owasp_wstg2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sushanthns05/awssbg-sjbit` | GITHUB | Größe: 0 IPs |
| `stolid58605spring/Neo-Junk-City-Devlog-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siyaskc/NetGit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dyanmite/BFSI-agenticAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lakshmankumarr/vehicle-obstruction-resolution` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `denizomer10/DroidConfigurator` | GITHUB | Größe: 0 IPs |
| `debojyoti10CC/polpal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kittykatwu/targetingcancer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ubermensch-site/LLM-AI-Skill-Wiki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mming-liu/nexus-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gathered-Type/gathered-type-insights` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Raghav8082/Autonomous-Portfolio-Management-System-` | GITHUB | Größe: 0 IPs |
| `dr17414/lightspeed-fundamental-theory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamzahraihan/agentbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1kylecs/CS425-Senior-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smk762/argus-herald` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vikash-sharma70/trustdesk-capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavanmajji18/Sentinel-GPU-Training-and-Deployment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jaaay50/cloudborne-mac-mini` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devbox-zero-ops/x402-data-worker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitwithmasum/Aurora-Planet-Tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `listechhub/TIP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sujith-A1108/MirageNet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tapaderuza/vigil-qnx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bbjj12345/SilverFoxBlockerforFireFox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChrAlpha/fin-rules` | GITHUB | Größe: 0 IPs |
| `seanmars/fylix` | GITHUB | Größe: 0 IPs |
| `gepewe1/tailwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VijayShyam/V2X_misbehaviour_detection--Mini_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashwanth16-web/yubi-voice-safety-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `W1ckedS1ck/DreamSeed` | GITHUB | IP-Datei 132d alt |
| `gbimantoro/ultra-goat` | GITHUB | Größe: 0 IPs |
| `fuyanjie/token-market` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agungcrackz/fpk-mentoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodeCatalyst-07/ai_scam_shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osokasa/oc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anycon-ai/anycon` | GITHUB | IP-Datei 49d alt |
| `x-cmd-install/asn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rayaan-Raza/TraceLearn` | GITHUB | Größe: 0 IPs |
| `abhirryy/threatintel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ABHAY-AVA2005/GATHR-SOCIAL-MEDIA-APP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rag3frost/yubi-challenge-voice-safety` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anushree06004/VA-Lab-4-DVWA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Draco-afk/smartpole-face-recognition` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohammadforoughifar/ShenasnameO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krushnaDhage/krushnaDhage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vis6473/Comptia-Study-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zachbedewi/starred` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonaseck2/boox-note5` | GITHUB | IP-Datei 22d alt |
| `kartik23-2/GO_Payment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thorbeck/kagong` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulkumar200410/BESS-Twin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KerryHuang/plugharbor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RossKU/pqhf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lmjs3256-hue/Bittensor_dizhiguanlian_wajue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skrymer/skrymer-ai` | GITHUB | IP-Datei 44d alt |
| `infn-argus/argus-knowledge-hub` | GITHUB | IP-Datei 64d alt |
| `ocren0/shandong-yidun-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alurn/BlocklP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yogeshscore442/yogeshscore442` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hunterallenlee10-cpu/pandaV1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bswy311/myIPTV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `internalcheat/ascendo.lol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxygen-pure/TB522FU-UEFI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxygen-pure/YARP-TB522FU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JackRoseJr/GSD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabrielsunday212-collab/ITADMINISRATOR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vivo0982136455-dev/lao-kip-gold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HaiderAbbas0/FYP` | GITHUB | IP-Datei 23d alt |
| `v1kt0r-ux/pr0tun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeorgeTProfit/rh-trading` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhruv-Ghanchi/kohra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getgroupmy/get.ride` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yadavpravin692-sudo/phis-url-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prateeknishad305/gsearch-renderer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsdyer/takedown-watcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NightWhisp/workbuddy2api-panel-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xabhi0811/Kirana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clanford06/op-price-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rgrmlbn/POS-Inventory-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aka363840-cell/Never-mind-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JMartynov/mcp-vulnerabilities` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kammy0328/Contour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `divaor/globe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NguyenTris/RunTrack` | GITHUB | Größe: 0 IPs |
| `samsarastudio/AgencySitev1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kimanicollier44-cmyk/Quantum-ShellX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buildwithrishabh/Event-Driven-Payment-Gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajaryan77828/CyberPulse-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UK-Cyber-Defence/wazuh-zeek-node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aayush-as69/FlowForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `annachi09/ScriptGen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sorathiyalaksh37-lang/VISHWAS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loganlewisw1112-create/Age-of-modern-war` | GITHUB | Größe: 0 IPs |
| `969981/filmcraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amtechfront/SmokeShop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanjeet215/leetcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hemanth18gowda01-byte/SmartContractDeveloperCourse` | GITHUB | Größe: 0 IPs |
| `joetheproz5/power-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diwakar-raj-ramasamy/FraudSheild-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sayandeep0212/Media-Island` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `systemModellingMaster/mt7902-linux-wifi-fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChaiXingWei/kiro-justwanshot-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nishit0209/Cortix-Enterprice-Ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `griffin300/foldmate-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sundries-634galling/INTERNS-Leaked-Build-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nullwhire/wazza_tracker` | GITHUB | Größe: 0 IPs |
| `DoraemonXia/ai-research-papers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Deepak275/idea-board` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hostelry-50-bristled/Abyss-Hunter-Lust-Awakening-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aka-0x4C3DD/ikshaka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnmolRattan638/Marketing-1346` | GITHUB | IP-Datei 35d alt |
| `jiangfengcdsdw/JiangFeng-Ultra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChefBobby/fragility-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrimitiveTechExperience/CSC413-Final-Project-Leaning-Unknown-Cyberattacks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chirayugk/collaborative-sheet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zerex77/toploader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjsja1204-cloud/damaganet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NiklasPhabian/virtual-swath-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Artex09/poc-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tannergolden/tannergolden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakhsas/jobs-search-usa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AkiraStayley/Cyber_Caffeine` | GITHUB | Größe: 0 IPs |
| `deepcshah/recallradar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telic-framework/telic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hunglinhpt/MetaSearch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trialshit24312/KovertShield` | GITHUB | Größe: 0 IPs |
| `Al1mertcan/One-Global` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DallaSamuel/DallaSamuel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faizanbinkamran/android-orchestra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sreekavya01/CyberGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dasomel/openforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `emilpz320-a11y/tidemark-sosovalue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sumitgoxlofficial-jpg/Medoro` | GITHUB | IP-Datei 37d alt |
| `nullwhire/Csuite-collector` | GITHUB | Overlap zu gering: 1.2% |
| `longkum/trending-agent-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rathnasgala2/schema` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikinet/sm8250-extmodem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QuantumMentor-tech/Lowend-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dionyziuz/proof_harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mansh-0224/Account-Takeover-and-Recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apex-numeris/sourdine` | GITHUB | IP-Datei 23d alt |
| `IIMrFreemanII/MetalRenderer` | GITHUB | IP-Datei 39d alt |
| `pen-alchemist/timetravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dylancg25/Purple-Team-Playground` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TOOSHY2/TOOSHY2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmadArifff/clip-content-rewards` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johndesanya/threatlens` | GITHUB | Klon-Verdacht: 98.8% |
| `kkone1238899/x-viral-video-editing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joel-heath/AdventOfCode2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linnoff88-dev/arckhe-edita-conversando` | GITHUB | Größe: 0 IPs |
| `prostyropor-star/data-companies-hiring-now` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JessNco/JavaByte-Nco-edition` | GITHUB | Größe: 0 IPs |
| `niranjanamarapu/CloudGraphAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rayetun/rayetun-crm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6cclab/gcp-local` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KancellKe2/judol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `legitkarma69-ship-it/Minima` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marsshark13/kirocybersec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deepti12-34/Aegissoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beizhangnina/skeletonkey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lu-lingyun/CFTest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Geethaprabha/SOC-Analyst-Labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newCYS/ReSec-AI-Harness` | GITHUB | Größe: 0 IPs |
| `wmetcalf/argon-matrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BushidoCyb3r/Mordecai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sreyash308/Sreyash308` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dziti3n/DACN-NgoDuyTien-2380602228` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmerKhanNiazi/AhmerKhanNiazi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Naveenub/REDWing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doh-bibica-net/Serverless-Edge-DNS-Gateway-v3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jit23bce11480-dot/yubi-challenge-mm` | GITHUB | Größe: 0 IPs |
| `impoetmoe/jamboel-nsetod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maithienson999/QiBlock1` | GITHUB | Größe: 0 IPs |
| `a2hlab/westlake-harness` | GITHUB | IP-Datei 66d alt |
| `httpmonish/TripLine` | GITHUB | IP-Datei 50d alt |
| `RendellRich/grant-matcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NeonMC23/RAMforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sam-rendell/henry-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1Mirwang/ARIS-personal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anirudh-nvm/customer-churn-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YungRaj/hydrogen-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mabasa-Systems-Technology/Blackroid.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kangjikjik/cve-rag-chatbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GoogleHub67/GoogleHub67` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Belkins/pqcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `husainhakim/P2-SystemNetwork_OffSec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thetillhoff/webscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CthulhuOnIce/Decaynet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imrgradhi/prospray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karl931/Photos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JayantOlhyan/jayant-charter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JilsonMagno/Viva` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harishletsgo/MikrotikIPFilter` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `Illusion-I/TI-Search` | GITHUB | IP-Datei 485d alt |
| `Override92/AiSList` | GITHUB | Größe: 0 IPs |
| `Augustinuz/DPG-Media-Block` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LamPPKK/Host-Ad-Block` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KCGille/NCL-2026-OCT-NOV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `albuwab/laibrea` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priyansupattanaik/aegis-node` | GITHUB | Größe: 0 IPs |
| `arbabellahi/bubble-lane-auto-spa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keshvikapadia3/ThreatIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AI4Collaboration/SwarmCyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Priyanshu2068/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Noktomezo/RussiaFancyLists` | GITHUB | Overlap zu gering: 0.1% |
| `PALLITULASIRAM/Intelligent-SOC-Assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `damik2007/atlas-v3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kalkaai/guardhero-browser` | GITHUB | Overlap zu gering: 0.0% |
| `vothalvino/vigabss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maithienson999/BLOCKADG` | GITHUB | Größe: 0 IPs |
| `mithukosuri-star/websitecode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veeraryann30/MDC-project-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caycehouse/home-ops` | GITHUB | Größe: 0 IPs |
| `codepurse/BlockNSFW` | GITHUB | Größe: 0 IPs |
| `khanghbduong02/Divoom-PC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nessryne-chouchene/GreenMission-AI` | GITHUB | Größe: 0 IPs |
| `xvxvxvxvvxvxvvxvxv/Voxelia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leojohnson5115/aliases-2024` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liaojack8/Adobe-Ultimate-Blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m0gsy/hydromart-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itzlucifa/itzlucifa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yanghanhanyingshi/cf-linglu` | GITHUB | Overlap zu gering: 0.1% |
| `rmediatech/sekhmet-dist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leon7571/cheatsheet-6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ehpslh/ganbei-cloud-plans` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brojangles24/BlocklistAggregate` | GITHUB | Größe: 0 IPs |
| `MaXiMo000/recur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pjan/atlas` | GITHUB | IP-Datei 63d alt |
| `rcperitodigital/cti-easm-passivo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dankastudios/danka-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbsoluteXYZero/DNSZeroList` | GITHUB | IP-Datei 169d alt |
| `SmartiLabIt/Mantis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KdMenon007/KdMenon007` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmayers11/CompTIA-StudyGuide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rsmith4321/shootcal-testimonials` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stormth/algo-topk-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codeandsolder/rust-review-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jun-kyu-LEE/coding_test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudsucked/cf-fw-event-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S2K7x/Menater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JihoStarting/iris-desktop-companion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cisspco/Cobalt-Strike-Tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `henrysmith6701/Work` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Morepp461/Kunam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moshetapara/gentech-bolcklist` | GITHUB | Größe: 0 IPs |
| `sormy/art-ac-strip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scott-whitson/ordo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-pickle-rickk/LLMjacking_report1126` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iliandaskalov/wazuh-anomaly-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sunstead/Pluto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bannaar/Helion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThanvikaNJ/SentinelX-AI-SOC-Automation` | GITHUB | Größe: 0 IPs |
| `bibicadotnet/Serverless-Edge-DNS-Gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yatharthsachdeva23/AI-Resilient-Assignment-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ylm0302/cfipp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `titanentteamhub/TitanSISdnBhd` | GITHUB | Größe: 3781632 IPs |
| `thaohienhomes/pho-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iathdave/fuzzy-octo-palm-tree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simonkoszu/liveuamap-osint-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bahador/fractaldns-static` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Satyampatil513/jobsearch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Oniicyan/BT_BAN` | GITHUB | Größe: 22 IPs |
| `Rohit16204/jwt-security-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheSeifDev/it-club` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-pickle-rickk/Swissnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenTubeX/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EnisAksu/Argonis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Noktomezo/ZapretCompact` | GITHUB | IP-Datei 300d alt |
| `tharanir-svg/wc26-command-center` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hubwisetech/public` | GITHUB | Größe: 0 IPs |
| `MonsterCouch/homelab-rmm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lihan37/huurbaken` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abubakerasif202/HF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidggjg/Rocky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ytworks/spolia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nymohhh77/ADFastDNS_public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grrlkk/writing-agent-arxiv-daily` | GITHUB | IP-Datei 109d alt |
| `Pedroxious/Sentinel-SecOps` | GITHUB | Größe: 5 IPs |
| `bibicadotnet/ublock-filters` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thepeakiscold/pozitron-market` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShieldM4tr1x/TI-owl` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `bahira/xeno-codex-v8-repro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omtiginer045/ciciot-datasense-ids` | GITHUB | Overlap zu gering: 0.0% |
| `ThorstenSauter/mta-sts-eineweltladen-villingen-de` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gracefitz83-dotcom/rust-edge-telemetry-processor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KRISH123no/murder-mystery-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joelowrance/scroller` | GITHUB | Größe: 0 IPs |
| `vin-vlad/vin-vlad.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dez253/fair-trade-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuhammadAmmadIsmail/TrafficMointer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Giansn/sygnif-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-pickle-rickk/Heyiwei` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-pickle-rickk/flock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kwisma/ASN-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChrisGreen4321/CG-SIE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberPrepper/Desafio-de-projeto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TuxOfValhalla/debian-update` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `felix9611/nest-fixedasset-mongo-angular` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmiland/deb.tmiland.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itbelikethatbruh/MKCinema` | GITHUB | Größe: 0 IPs |
| `ruben-23/intrusion-detection-IoT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredpolymath/Block-Docket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blindtk/blindtk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryzetv7505/ryzetv7505` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stylishlasher/stylish-dots` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `airezito8/VigilanciaPC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kirill-zak/ansible-cloude-code-vps` | GITHUB | Größe: 0 IPs |
| `AlliedEdge/intriqo` | GITHUB | IP-Datei 66d alt |
| `inf26dw1g32/asset-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jrschat/PublicStuff` | GITHUB | Overlap zu gering: 0.1% |
| `Abu902-lgtm/Update-config` | GITHUB | Größe: 0 IPs |
| `Afeej303/focus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tsaritsa-Prjkt/android_device_xiaomi_sm8250-common` | GITHUB | Größe: 0 IPs |
| `IliaryLS/Mlogent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FChecklist/corporate-tambola` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radegast-edr/radegast-console-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jomaries777/ai-native-sdlc-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyber-Megha/scamsense-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rev4nchist/Continuous-Claude-v3` | GITHUB | IP-Datei 130d alt |
| `Hamster-Prime/Bird_Global_List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BSoDium/WhatsApp-content-moderation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kishori-y/C-Practicals_wadia_college` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `buildsyatharth/influzworld` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apimgr/timezones` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phkong2134-sudo/virus-vps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VuJohn123/LuckyPatcher-PC` | GITHUB | Größe: 0 IPs |
| `tlkha06112007/lab03inclass-Group05` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `froogle/review-boss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bonk-dev/semestr5-cyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Santos-008/INTERVALO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tshivaneshk/Moglog-Releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Walofz/blocky-webui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rosarioconsolas2014-sys/Filedesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucao-netizen/Orbit.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulRasheed03/helang-edr` | GITHUB | Größe: 0 IPs |
| `Zer02L/nixos-conf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ytchan852/ipabuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `williandotdev/verax-control` | GITHUB | IP-Datei 32d alt |
| `MMEM/Threatfeed` | GITHUB | Overlap zu gering: 8.0% |
| `fredyyjd/voids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zee-dash-one/base-curricular-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TogetherWeOwn/nntunev2` | GITHUB | Größe: 0 IPs |
| `wouterbouvy/home-ops-old` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hiaslbauer/Heizung-Hoval-233B` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SylphxAI/talos-images` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `archivounix/homelab-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uwent/wisp3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ezo-mas/Watcht` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vpsranklab/jfcloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArtemioPanzini/stopscroll` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Protocol-Nok/stellar-tripwire-corpus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pillow8/interest-watchlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michis0806/ha_ulte_sms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roldychn/nightjar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pittzhang20260507/vps-qga-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `austin2153/atlas-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fredax07/filmtracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LyricsGod/luci-app-tingshu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Canada/dmarc-spf-guardian-ca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unmango/pulumi-talos-native` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `casperbiering/ha-unifi-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ikziriv/ntod-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hatt3r/OpenXDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fboiero/artex-caso-de-estudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sleepinstead/CineTrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ex3lite/DisplayPolish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logihertz-Systems-OPC-Pvt-Ltd/lh-logimail-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `think-now-ideas/HomeLines` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WeekAhrin/traceql` | GITHUB | Größe: 0 IPs |
| `pJijesh/incident-response-and-dr-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/NezhaEDRAndroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tradoooo/ambre` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shbu/shield-cm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `23hp/immutable-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bydundar/Ulak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TomHaoZi/TomTrader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdfadhih/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asciimoth/ghrepo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxinebotturi/R5C11` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MoUmen-A/Lecture-to-Assessment-Study-Generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pjh555/macos-appstore-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbkuehn/talos-proxmox-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rootless-Ghost/ClusterIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poaspergillus/soroban-events` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cihan-atas/Hacking-Cheatsheets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `santenauta/iliad-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `achandy3/mini-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DuGengXin/Soft-Router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eric1932/rogui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arthrod/n8n-nodes-docx-diff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muhammadusamahoyrr/EdgeFlow-IDS` | GITHUB | IP-Datei 35d alt |
| `saksham000/Port-Swigger-Web-Security-Notes` | GITHUB | Zu alt: 518d |
| `gabihajdu/CTF` | GITHUB | Zu alt: 1249d |
| `nwpeckham88/security-resources` | GITHUB | Zu alt: 265d |
| `shengshengli/GScan` | GITHUB | Zu alt: 1680d |
| `XCyanTeam/EmergencyRocketPackage-LTS` | GITHUB | Zu alt: 1403d |
| `ElNiak/LINGI2144-Public` | GITHUB | Zu alt: 1770d |
| `yubowen0525/maltrail-master` | GITHUB | Zu alt: 2288d |
| `wwoast/redpanda-lineage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GabrielDornelles/animood` | GITHUB | Zu alt: 32d |
| `scopion/dic` | GITHUB | Zu alt: 1305d |
| `dev-ro/capstone` | GITHUB | Zu alt: 935d |
| `lacework/lacework-labs` | GITHUB | Zu alt: 1461d |
| `10yung/Repo_analysis` | GITHUB | Zu alt: 1963d |
| `AdultyFlix/NJAVTV-Pornstars` | GITHUB | IP-Datei 221d alt |
| `zylc369/OpenSecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `starnightcyber/general_dict` | GITHUB | Zu alt: 1941d |
| `dmirmilshteyn/rpf-poc` | GITHUB | Zu alt: 849d |
| `ScottishGuy95/IoTToolkit` | GITHUB | Zu alt: 2058d |
| `djislucid/wordlists` | GITHUB | Zu alt: 263d |
| `hacker-00x1/Hacker-Dictionary` | GITHUB | Zu alt: 1011d |
| `Uvacoder/aaa-dictionary-pentest-collect` | GITHUB | Zu alt: 1439d |
| `maxamin/Project-Aurora-Wordlists` | GITHUB | Zu alt: 991d |
| `isabellagrajales08/Mirai` | GITHUB | Zu alt: 557d |
| `huangjj2002/Mirai` | GITHUB | Zu alt: 74d |
| `0xwataru/bothunter` | GITHUB | Zu alt: 452d |
| `wu4f/cs475-src` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NewGraphEnvironment/fresh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `icardei/gensec-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Steve8291/APCompSci` | GITHUB | Zu alt: 405d |
| `yasir27uk/maltrail` | GITHUB | Zu alt: 2113d |
| `FlexPlusOrg/skia-opengl-emscripten` | GITHUB | Zu alt: 2172d |
| `Metrological/cobalt` | GITHUB | Zu alt: 604d |
| `Sanae6/cobalt` | GITHUB | Zu alt: 1026d |
| `JohnnyPh/AndroidTubeEnhanced` | GITHUB | Zu alt: 265d |
| `mrdkap/Amber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DarkPacks/SevTech-Ages` | GITHUB | Zu alt: 1804d |
| `zhaosenlin12-creator/MotionSites` | GITHUB | Größe: 0 IPs |
| `voidsong-dragonfly/mechcanical-technology-rocketry` | GITHUB | Zu alt: 1548d |
| `p0sty/OpenWelfare` | GITHUB | Zu alt: 1111d |
| `fabio212/youtube-android-tv-mod` | GITHUB | Zu alt: 634d |
| `saulpena/MuseXR` | GITHUB | Zu alt: 61d |
| `alansheu2004/Word-Embeddings` | GITHUB | Zu alt: 758d |
| `zynthian/zynthian-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cabosanlucas/document_similarity_using_tfidf` | GITHUB | Zu alt: 3230d |
| `Devaharsha28/Terbium-65-simulator` | GITHUB | IP-Datei 24d alt |
| `Matroid1998/Iterative-rag` | GITHUB | Zu alt: 187d |
| `jasonfye2015/ClaudeXP-Gemini` | GITHUB | IP-Datei 46d alt |
| `themanaworld/tmwa-server-data` | GITHUB | IP-Datei 3859d alt |
| `hydrogenfluoride233/Essence-Odyssey` | GITHUB | IP-Datei 37d alt |
| `bakulskilab/CTD_preterm_birth` | GITHUB | Zu alt: 975d |
| `RobertAnthonyQ/breakout` | GITHUB | Zu alt: 62d |
| `mmoult/Snippet-Sentiment-Summarizer` | GITHUB | Zu alt: 1727d |
| `octupole/openTRJ` | GITHUB | Zu alt: 422d |
| `misterplus/Levitated` | GITHUB | Zu alt: 671d |
| `opensource-hisense/SmartTV-SeriesVidaaU7_NT` | GITHUB | IP-Datei 1156d alt |
| `typenotdefined/cobalt` | GITHUB | Zu alt: 223d |
| `yucatan/VectorSigma` | GITHUB | IP-Datei 2839d alt |
| `wasserfuhr/DigitalEarth` | GITHUB | Zu alt: 3289d |
| `pismeno/GreggedAndGrounded` | GITHUB | Zu alt: 69d |
| `Blushister/sevtech_docker` | GITHUB | Zu alt: 865d |
| `Harshith029/fieldtest-recorder` | GITHUB | Zu alt: 67d |
| `Ryanshuai/English_Chinese_online_dictionary_crawler` | GITHUB | Zu alt: 2322d |
| `vilaca/synth-manuals` | GITHUB | Zu alt: 786d |
| `mhelhoseiny/MindMap` | GITHUB | Zu alt: 4355d |
| `jeonggyukim/pyathena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DannyahIA/sevtechages-server` | GITHUB | Zu alt: 361d |
| `Phys09/mc-servers` | GITHUB | Zu alt: 1163d |
| `DTCurrie/houserules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vsreelasya/Search-engine` | GITHUB | Zu alt: 3509d |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,267 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 3,778 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 824 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,075 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,349 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,669 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,042 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,384 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,211 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 297 | 12.8% | 109 | 2026-11-29 |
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
| `securitylist1568_fortigate` | GITHUB | 73 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 82 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `risaro_checkrkn` | GITHUB | 334,449 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 307,417 | 14.0% | 2 | 2026-12-06 |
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
| `cercatrova21_blocklist` | GITHUB | 9,218 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,649 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,749 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,126 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 49,038 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,367 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,094 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 727 | 32.4% | 0 | 2026-11-22 |
| `edanwong_ip_list` | GITHUB | 206 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,807 | 35.9% | 0 | 2026-11-29 |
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
| `gennadii75_sml_network_v2` | GITHUB | 347 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 39,264 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 53,809 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,127 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,037 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 387,542 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,753 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,406 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | GITHUB | 200 | 72.5% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 141 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,882 | 2.0% | 0 | 2026-12-06 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,148 | 10.7% | 0 | 2026-12-06 |
| `dkt69_storage` | GITHUB | 57 | 35.1% | 0 | 2026-12-06 |
| `cloudlvadmin_alert_cert_il` | GITHUB | 7,047 | 4.5% | 0 | 2026-12-06 |
| `jmobastos_bug_free_broccoli` | GITHUB | 14,377 | 2.4% | 0 | 2026-12-06 |
| `soc_easi_cti_ipblocklist` | GITHUB | 117,871 | 57.2% | 0 | 2026-12-06 |
| `sjnhawk_ach` | GITHUB | 177,968 | 14.8% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 09:54 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| GitHub Fresh Discovery | 2.1 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 4.1 min |
| Code-Treffer | 0.4 min |
| Kandidaten bewerten | 11.8 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,349 |
| 3-Vorfilter | 8,710 |
| 4-Pruefplatz | 1,752 |
| 5-Bewertung | 1,429 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 244 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 227 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 136 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 127 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 123 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 84 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,150 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,472 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 428 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 229 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 161 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 88 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 1,752 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 1,004 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 112 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 110 |
| 5-Bewertung | nicht bewertet (Zeit abgelaufen oder bekannt) | 89 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 80 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 9 |