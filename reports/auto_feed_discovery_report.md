# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-08 20:24 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 7 |
| Kandidaten gesamt | **11461** |
| davon GitHub (Topics+Code) | **11263** |
| davon GitLab | **198** |
| davon Awesome-Lists | **2415** |
| Tools/Libraries vor Eval gefiltert | **1003** |
| davon Hard-Reject (awesome-Liste etc.) | **205** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3297** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **970** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **935** |
| davon angenommene Repositories | **1** |
| davon abgelehnte Repositories | **934** |
| Neu angenommene Feed-Dateien | **2** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **141** |
| Abgelehnte Repositories (dieser Run) | **934** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **143** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (7 Quellen) | **469365** |
| SQLite-Refresh-Cache-Hits | **103/142** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **775** |
| Falsche Größe (<30 / >2,000,000 IPs) | **74** |
| IP-Datei veraltet (>21d, Proxy >5d) | **54** |
| Repo zu alt (>30d) | **26** |
| Overlap mit HQ-Feeds zu gering (<20%) | **3** |
| Klon-Verdacht (Overlap >95%) | **1** |
| Sonstige | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | 15,647 | 0 % | 0.0 % | 0 T | 0 | – | ❌ Overlap 0 % < 55 %; wirkt wie Kopie (kaum eigene IPs) |
| `germanyague_blocklist` | 2,579 | 39 % | 0.0 % | 0 T | 492 | – | ❌ Overlap 39 % < 55 % |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | [ConfigServerApps/service-blocklists](https://github.com/ConfigServerApps/service-blocklists) | GITHUB | 15,647 | 0.4% | 0.0% | 10 | 🆕 NEU |
| `germanyague_blocklist` | [germanyague/blocklist](https://github.com/germanyague/blocklist) | GITHUB | 2,579 | 39.0% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ze-software/ze` | GITHUB | IP-Datei 22d alt |
| `curbengh/botnet-filter` | GITHUB | Klon-Verdacht: 100.0% |
| `e-m-b-a/emba` | GITHUB | Größe: 0 IPs |
| `ansible-community/package-doc-builds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iri-dev/WardenOne` | GITHUB | Größe: 0 IPs |
| `feranicus/electronic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeamStarWolf/cybersecurity-resources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gelusus/wxvl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bastet-ai/threat-wiki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbstractionsLab/satrap-dl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hriday/meridian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanosdinesh/Web-application-firewall` | GITHUB | Zu alt: 266d |
| `SpyL1nk/fortigate_default_config` | GITHUB | Zu alt: 1003d |
| `Waliur003/automated-incident-response-active-defense` | GITHUB | Zu alt: 149d |
| `sagittaurius/malware-list-filter-compiler` | GITHUB | Zu alt: 141d |
| `KoshaG0hil/Zero-Trust-Cloud-Edge-WAF-Mesh` | GITHUB | Zu alt: 36d |
| `Shweta-Mishra-ai/github-autopilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecurityRonin/issen` | GITHUB | Zu alt: 34d |
| `itscalledfreefall/honeypot-threat-intelligence-pipeline` | GITHUB | Zu alt: 162d |
| `jipee03/BlueTeam-Toolkit` | GITHUB | Zu alt: 301d |
| `renanaugustomacena-ux/personal-resources` | GITHUB | Zu alt: 86d |
| `JasonRochau/KnowledgeBase` | GITHUB | Zu alt: 130d |
| `TheMorpheus407/the-dmz` | GITHUB | Zu alt: 106d |
| `willygailo/Open_Penetration_pentesting-main` | GITHUB | Zu alt: 98d |
| `Abduallh5Mohamed/cyber_mirage` | GITHUB | Zu alt: 290d |
| `tennc/fuzzdb` | GITHUB | Zu alt: 2011d |
| `Alkhalil-Alzakwani/FYP` | GITHUB | Zu alt: 50d |
| `mayeack/threat_generator` | GITHUB | Zu alt: 145d |
| `devjoshi2005/Google-Cloud-Security-Environment` | GITHUB | Zu alt: 260d |
| `mzazon/cloud-projects` | GITHUB | Zu alt: 355d |
| `kajogo777/the-agent-sandbox-taxonomy` | GITHUB | Zu alt: 181d |
| `SleuthCo/clawshield-public` | GITHUB | Zu alt: 257d |
| `pallebone/PersonalBlockListsPAllebone` | GITHUB | Zu alt: 414d |
| `Liaguone/trail` | GITHUB | Zu alt: 228d |
| `Metropolis-nexus/OPNsense-Setup` | GITHUB | Zu alt: 64d |
| `riramar/Web-Attack-Cheat-Sheet` | GITHUB | Zu alt: 95d |
| `Plecost/plecost` | GITHUB | Zu alt: 125d |
| `rvalitov/fail2ban-cloudflare-list` | GITHUB | Zu alt: 568d |
| `rivitna/Malware` | GITHUB | Größe: 2 IPs |
| `NEKOX-skid/OPEN_THREAT_WATCH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiduanAhmad15/ridz-sentinel-initiative` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RavinduRathnayaka/LiveThreatMap-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeuu5/cyber-threat-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tk-alajmi/ace-threat-intel-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tom22k/ublacklist-blocklists` | GITHUB | Größe: 0 IPs |
| `ygelfand/LANovo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Garyson26/Wiestell_threatIntel_platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomasunise/argus` | GITHUB | IP-Datei 36d alt |
| `frontendnetwork/veganify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doo/scanbot-barcode-scanner-sdk-example-flutter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdventDevInc/kudu` | GITHUB | IP-Datei 94d alt |
| `TheTaylorLee/AdminToolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sadpainy/Stuxnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phishingclub/phishingclub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thalesgroup-cert/Watcher` | GITHUB | IP-Datei 97d alt |
| `beelzebub-labs/beelzebub` | GITHUB | IP-Datei 95d alt |
| `telekom-security/tpotce` | GITHUB | IP-Datei 180d alt |
| `Tcotl/AgentCapture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a2awais/Threat-Hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bartblaze/Yara-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LeilaoMi/AutoMergePublicNodes-Optimized` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sresarehumantoo/ARTEX-CC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `filipi86/drogonsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertdebock/ansible-role-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ericintheshell/host-your-own` | GITHUB | IP-Datei 670d alt |
| `browningluke/terraform-provider-opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `browningluke/opnsense-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qoomon/docker-host` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onyks-os/TransparentTorProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `papapapapdelesia/Emilia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devops-ia/helm-opencti` | GITHUB | IP-Datei 456d alt |
| `yogeshojha/rengine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EXP-Tools/threat-broadcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `htrgouvea/nipe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NubleX/ID-Spoofer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/proxify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/wildbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dominicgisler/imap-spam-cleaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wroud/foundation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grlt-hub/app-compose` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qmfire18-source/DEEP-STATE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yb85/aglaia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `molangning/fire-av` | GITHUB | IP-Datei 26d alt |
| `zerwes/opnsense-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usarise/turnstile-php` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sinhaparth5/palisade-waf` | GITHUB | IP-Datei 37d alt |
| `cvdoancyber/zt-trust-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CIDRAM/Docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oxylabs/proxy-chrome-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amandykovxd/anticheat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taoq-ai/ziran` | GITHUB | IP-Datei 299d alt |
| `stackurity/stackurity` | GITHUB | IP-Datei 44d alt |
| `giantswarm/coredns-warnlist-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `y0f/dbd-region-changer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/llmproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lasersharkkiller/MacaroniRocketsNextGenEDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abolfazlrwm/live-attack-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreguard-global/CoreGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcummings14/TrunkDeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bad-Behaviour/badbehaviour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exceev-consulting/server-prep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evinbrijesh/MiragePot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nKOxxx/gulf-watch-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/siemrules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `satohubai/sato-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ioBroker/ioBroker.kisshome-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saifulmd0/opentipsoi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cdpxe/NELphase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/ransomwarekb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonwoods-7/Vandelay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coff0xc/agentharbor` | GITHUB | Größe: 0 IPs |
| `Dahono-com/free-proxy-list` | GITHUB | Proxy-Spiegel: 97.4% schon bekannt (max. 95%) |
| `zollak/homeassistant-mikrotik_swos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ispgrid/ispgrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solo2121/security-engineering-lab` | GITHUB | IP-Datei 128d alt |
| `CLXV11/CamScanner-Pro` | GITHUB | Größe: 0 IPs |
| `surendravitla/identityscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lynk4/mare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reihlinstinct/collaboration-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecureDataSolutions/artex-hunting-pack` | GITHUB | Overlap zu gering: 3.5% |
| `sane-apps/SaneScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SirDank/LawnLauncher` | GITHUB | Größe: 0 IPs |
| `PicoHex/PicoInfra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `binbandit/HacktoberSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexseymer/haetae` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drivero-sec/soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kameljon/kameljon-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mejri-Mehdi/CCNA-Mega-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jc0876/DineLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChainK9/chaink9-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xTanTHaix/TAUHAULITY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CankayaUniversity/ceng-407-408-2026-2027-A-Zero-Trust-Policy-Proxy-and-Anomaly-Detection-Gateway-for-MCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lamissd/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZeroAlloc-Net/ZeroAlloc.Inject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rossi75/WSD4HA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LayerMeadowlark24/cheat-engine-portable-windows-setup-guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bx1mdhz/url-safety-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threat-hunter-eu/sigharvest` | GITHUB | Größe: 0 IPs |
| `DamianMacancela/EntraHunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `superdale007/HomeNet-Watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrchandrayee/zone_intrusion_telegram_alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hannahgsimon/ddos-ml-mitigation-simulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChenjunMC/zip-password-recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChenjunMC/zip-password-recovery-android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gistrec-cloud/infra` | GITHUB | IP-Datei 143d alt |
| `Ati054/xroute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `christiandimasvidillah/soc-automation-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdabbasgit/SSH-Brute-Force-Detection-Splunk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kentzjh-cmd/cyber-wallfacer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bx1mdhz/phishing-email-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cycleaton/Outils-Reseau` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdulluzbek-rgb/Port-Scanner-Python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErenYeager1836/security-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pragmaconflux/titan1` | GITHUB | IP-Datei 156d alt |
| `gerardrecinto/waf-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TapasviMadhak/HoneyTrace` | GITHUB | Größe: 0 IPs |
| `home-mguadalupe/ravelin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kalyel473/LogAuditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ansley22/babadeda-cloader-malware-analysis` | GITHUB | Größe: 0 IPs |
| `kammy0328/DAYTRADE-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igortoledo007/opnsense-dnssec-mldsa44` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `linda-mccall/uno-unicorn-attack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jonathan1010/CVE-2026-41042` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `malithnirmal2010-design/malith-md-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ondrejnov/geo-pow-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tusharsaxena/DropWatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xheiy/ZAEXA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vaghela-meetraj/ddos-attack-detection-mitigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WaldemarFech/onetime-drop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamedsalama100eg-hash/misp-mitre-attack-tip` | GITHUB | Größe: 0 IPs |
| `Hyunbin-Yoo/microsoft-data-center-academy-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Peppe289/Security_Gatekeeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ankushkushwaha1/autonomous-soc-ai-analyst` | GITHUB | Größe: 0 IPs |
| `Mabuti/tokenwell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niharika2317-sudo/AI-Based-Intelligent-Surveillance-and-Threat-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `INDIGOAZUL/trading-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NakoshiKao/chistodom-crm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bianca409/Honeypot-SSH-telnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `node011/socks5-crawler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliam664/Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rxmii6z/RL_Reputation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AidanL23/phishcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dummy-gha/wsl-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Paymos-labs/adonisjs-paymos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/HeaderHavoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/GraphQL-Auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Autokade/Binance_Trading_Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `obiriandrewm-create/blastradius` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `profalvaromjunior/medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlueSignalgit/Threat-Intelligence-Map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f1tym1/2mw-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vimtor/everyrss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oromaskevic23-cmd/AGY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hadi20uol-arch/SMS-Spam-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drobertson0516-arch/soc-brute-force-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riskernel/guardkernel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `husseinammar-cy/NetLab-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `victor-osipov-dev/bad-cars` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenvb/BlueTeamTraining-teacher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EvilBob01/patchbay-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nadim991/Hands-On-Penetration-Testing-Threat-Analysis-Labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhagyeshkumar/Microsoft-365-Phishing-Investigation-Response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcinzieba4-bot/NQPyramidingUP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StapleTT/spite-4b` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nitetraveler/kubernetes-security-admission-supply-chain-runtime` | GITHUB | Größe: 0 IPs |
| `cd5wtsnct4-bot/digicape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devShivam49/Phishing-Website-Detection-Using-ML` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/stix4doge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mayank-iitj/final-sentinelnexus-clerkOauth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JlexLAN/MedCore-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BrunyTunes/wazuh-siem-intrusion-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noobie017/SOC-Detection-Engineering-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Keri0s/eldreda-soc-detection-soar` | GITHUB | Größe: 0 IPs |
| `JHabli20/cybersecurity-projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DamianMacancela/Sentinel-Entra-KQL-Playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alanconlon/kql-hunting-queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ScrooLL19/klipper-telegram-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `petrouv/ha-router-push-presence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shedrachokonofua/vyos-exporter` | GITHUB | IP-Datei 149d alt |
| `jmragsdale/az-hub-spoke-secure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SreejaPuthan/ICEBERG-Threat-Intel-updator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tawffik/VulnRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zil00g/manual-rethinkdns` | GITHUB | Overlap zu gering: 0.0% |
| `murdok1982/ComandoYControlPython` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `berzdev/platen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `berzdev/folio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emil-02/leakboy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoveBlonde/sindoh-d410-d420-connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Costamika/kyocera-gdi-mfp-linux` | GITHUB | Größe: 0 IPs |
| `lovetingyuan/qrcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kumatarosasaki3891-art/EasyTraceChecker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jait-123/ioc-triage-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fu0813/QDBlocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Retsumdk/agent-reputation-oracle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HasData/trustpilot-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NARUTOOOU/graduation-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NikhilDhaliya/red-flag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/ransomware2stix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `indiser/malware-playground` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frodo233/scam-detector-ro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gakbo/CIT124-Information-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kholofelo2008/CodeAlpha_Phishing_Awareness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garag0l/phish-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dr3mo/eml-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alicaneroglu0-bot/dexpion-open-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sixbloq/ssh-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `victorjayeoba/krisis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PracticalThreatHunting/practical-threat-hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `garag0l/sigma-rule-writer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xDelta-Research/root` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KyleSeen/ransomware-precursor-sigma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sajidhussainraza/ransomware-pre-attack-detector` | GITHUB | Größe: 1 IPs |
| `sajidhussainraza/llm-ransomware-killchain-tester` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rsnzzzz/motor-ciberinteligencia-tfm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pr0cella/RansomCast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olastica/gcc-professional-services-cti` | GITHUB | Größe: 1 IPs |
| `shinys000114/pkgpod` | GITHUB | Größe: 0 IPs |
| `Leeeeeeee-1/aptguard-terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nulljosh/mailbag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ITHilbert/thunderbird-senderguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kynrek/spamreporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andrei-Sturza/edge-security-bibliometrics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yeomyaloo/log-sentinel` | GITHUB | Größe: 0 IPs |
| `AsadbekB-Dev/canary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `V10BR/VHDL-Brute_Force-Prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svensexualcolate2/access-password-recovery-windows-security-utility` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JakubMalisz/Simple_SSH_Brute_Force_Detector` | GITHUB | Größe: 0 IPs |
| `0v3rgod/suricata-ssh-bruteforce` | GITHUB | IP-Datei 36d alt |
| `H0m3Lab/stackbrief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `berite-dev/berite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roundpilot/security-scan-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dangerover/velopanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jait-123/linux-hardening-lab` | GITHUB | Größe: 0 IPs |
| `burnersen/xrdp-xfce-installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ygallardops/ansible-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khalidkhalidalkhaldi/crowdsec-whatsapp-notifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samirrahman7020/Linux_Server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x0jonatanfp/server-status` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamxorum/cyberFolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `happylippo/traefik-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daemonless/crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `furorignis/HomeLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `threat-hunter-eu/suriharvest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andersonmarinm/jekitik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sanntinat/soc-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atikfaisalemon/balXim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sad-sat/sad-sat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mureev/ansible-safe-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashtray01/ashtik-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matttmcfarland/opnsense-packet-tracer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kdesch5000/firewalla-snmp-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AgnelyRivas/linux-firewall-nat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HANLINGVABCN/omnipulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deckyard/deck-mikrotik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deckyard/deck-routeros` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhaojh329/rtty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuhammadUsamaMX/Free-Proxy-Hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nerett/proxy-nns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `intelcron/intelcron` | GITHUB | Größe: 0 IPs |
| `zabreucedano/aci-labs` | GITHUB | Größe: 1 IPs |
| `LiamCarPer/enterprise-detection-lab` | GITHUB | Größe: 0 IPs |
| `w-index-m/ai-agent-attack-defense` | GITHUB | IP-Datei 24d alt |
| `m-mehdi-sec/FjordvikSecurityAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichalSoltysikSOC/MichalSoltysikSOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichalSoltysikSOC/CV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadimetjaK/Vulnerablity-Assessment-VAPT-Homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `convenientlymike/lan-recon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davielsant/waf_teledata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nextgridit-team/Aegis-WAF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexisRoe/email-analyser` | GITHUB | Größe: 0 IPs |
| `denyfirst/porch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ressl/rspamd-mammoth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiaopozhu/antapi-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rsnzzzz/phishing-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `twojlogin/MailHunterPro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xivizley/xivizley` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psandis/portmind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mattheod/goscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bigmoses247/port-scanner-and-banner-grabber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hankstom51/bounded-port-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ladychenski/pscan-bounded` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sixbloq/mini-nuclei` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robortdog/agentlens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayothedoc3/incident-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `V1c-G4b/purple-team-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Copubah/aws-cowrie-honeypot` | GITHUB | Größe: 0 IPs |
| `arumes31/vulfixx` | GITHUB | IP-Datei 21d alt |
| `sysoppl/Calendar-CE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sheekovic/Proteus-Browser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikroverk/esp32sim` | GITHUB | IP-Datei 38d alt |
| `suhina-daw/suhina-daw` | GITHUB | Größe: 0 IPs |
| `sirkirby/unifi-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SierraSoftworks/tailscale-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `home-operations/external-dns-unifi-webhook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antoniocosta/unifi-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbwml/packages_lang_golang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kiddin9/Kwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LazuliKao/openwrt-fttr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrjoechen/luci-theme-carbon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mexirica/aptui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chocapikk/wpprobe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirazbakis/AltLoad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miniupnp/miniupnp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamditis/claude-skills-journalism` | GITHUB | IP-Datei 249d alt |
| `CVEProject/automation-working-group` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmarcguardhq/parse-dmarc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JarryShaw/PyPCAPKit` | GITHUB | IP-Datei 1315d alt |
| `labtether/labtether` | GITHUB | IP-Datei 139d alt |
| `kashalls/infrastructure` | GITHUB | Größe: 0 IPs |
| `jiayaoqijia/cryptoskill` | GITHUB | Größe: 0 IPs |
| `panther-labs/panther-analysis` | GITHUB | IP-Datei 980d alt |
| `parse-community/parse-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anothaDev/luci-theme-vantage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `presidio-v/presidio-hardened-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossf/cve-bin-tool` | GITHUB | IP-Datei 29d alt |
| `onedr0p/home-ops` | GITHUB | Größe: 0 IPs |
| `iMerica/kubeclaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sous-chefs/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasoncheng7115/jt-glogarch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mems/calepin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InSnh-Gd/Garnet` | GITHUB | Größe: 0 IPs |
| `SagarBiswas-MultiHAT/SagarBiswas-MultiHAT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Faferer/Android-CN-To-Global-Toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telnetdoogie-labs/synology-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `willbeeching/ha-unifiplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naowh-gaming/NaowhForever` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `supermhel/fengarde` | GITHUB | Größe: 0 IPs |
| `cdpxe/NetworkCovertChannels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GitFreed/NetSec-Portfolio` | GITHUB | IP-Datei 307d alt |
| `Kentrow/tapyr` | GITHUB | IP-Datei 29d alt |
| `Community-TOS-Projects/event-volunteer-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `glvno/matryoshka` | GITHUB | Größe: 0 IPs |
| `nhAsif/RoseNet-Captive-Portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevwillow/newton-senior-engineer` | GITHUB | IP-Datei 31d alt |
| `CageForge/iptables-extension-asn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alolaxd/pwnsh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amoghakp05/Local_farmer_management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sochub/soc-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KleiKodesh/SeforimLibrarySearchEngine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f5devcentral/F5-WAF-Policy-Manager` | GITHUB | IP-Datei 61d alt |
| `Seavik2142/KramaIsland` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mvdmanish4/pq-inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wilsonmar/wilsonmar.github.io` | GITHUB | IP-Datei 3903d alt |
| `Guillain-RDCDE/HAP-Revival` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uhmpasterig/fivem-network-logger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InQuest/yara-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `intezer/yara-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elastic/protections-artifacts` | GITHUB | Größe: 0 IPs |
| `x64dbg/yarasigs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `botherder/targetedthreats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trilwu/apttrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Microsoft/WinDbg-Samples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cohdjn/cisecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blackarrowsec/mssqlproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SpiderLabs/Firework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Super-Guesser/ctf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ecthros/uncaptcha2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Security-Onion-Solutions/securityonion` | GITHUB | IP-Datei 1239d alt |
| `thalium/icebox` | GITHUB | IP-Datei 2756d alt |
| `dandrews/nefarious-linkedin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joxeankoret/pigaios` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helviojunior/turbosearch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ovh/debian-cis` | GITHUB | IP-Datei 462d alt |
| `g-solaria/OSINTforPenTests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecurityRiskAdvisors/VECTR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secrary/findLoop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monurdnjoiteaf-ship-it/MTProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaytoff706-cyber/ASC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heavybullets8/heavy-ops` | GITHUB | Größe: 0 IPs |
| `UekoMundo/repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NavisWORLD/The-beast-box-` | GITHUB | IP-Datei 80d alt |
| `Dikri-Shadow/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myh-ahmad/cybersecurity-fundamentals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sportsfan986/silphscope-pvp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eniat/probe-goblin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `techypraneet10/Revora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lordmackie/Forevertoolsets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `b-a-l-a-z-s/talos` | GITHUB | Größe: 0 IPs |
| `RusTokRs/next-fluent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ptichkavsolo/dlp-service` | GITHUB | Größe: 0 IPs |
| `anticomputer/seclab-vscode` | GITHUB | IP-Datei 26d alt |
| `raydraft/raypage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GwBull/Home-SOC-Lab-Wazuh` | GITHUB | Größe: 0 IPs |
| `BogdanStoenescu/followyourdreams` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashlessscythe/deadrop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `php-pvm/pvm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohmedi-reza/shazify-spotify-downloader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Obi-Wan-Clemobi/minijev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GhostFaceModz/GhostFlix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tim3399/apple-health-export` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jyotimeena1024/emergent_ass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ixxeL-DevOps/fullstack` | GITHUB | IP-Datei 226d alt |
| `liveweird/toadie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yakilo/GearSetImprover-Forever` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LlotdBTZ/ir-simulator-dojo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raghavan/pi-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwijay12/altranix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmirgrahams-gif/Case_closed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jealous-sound/hoda-custom-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infestacool/Space-Hog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coinsclone-blockchain-development/erc20-token-development` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alariclin/A-Box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TechLuddite/omarchy-odin2-portal` | GITHUB | IP-Datei 26d alt |
| `2t2ot/perpguard-markets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brynstilson/NGSIEM-LogTester` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `softalpha0/sonar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VectorInstitute/harness-aware-evaluation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dubeysanskar/vastu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unrulyabstractions/spar-guardian-agents` | GITHUB | Größe: 0 IPs |
| `manoj652/cre-portfolio-monitor-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Istackintegrate/isah-garba-official-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `surya5376/dr.y.murali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adiholick/nvstudio-mcp` | GITHUB | Größe: 0 IPs |
| `srcfl/myllra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashilesh/helm-copmrehensive` | GITHUB | Größe: 0 IPs |
| `Eguf72/librebeatbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lesereingrape/rich-eaten-brackets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Michaelosafo/Autistik-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siddhitapase20/SkyKavach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HorstVonMorgen/kundenverwaltung` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `relexx/family-home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bigknoxy/gatelo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `riskboundhq/riskbound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aryaannnn/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndySakov/phoenix-advanced-orders` | GITHUB | Größe: 0 IPs |
| `zeekmartin/agent-certify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lumenmcsmp/LumenBackpacks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `titan007-A/Agentic-AI-Editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charaasky/HCMA` | GITHUB | Größe: 0 IPs |
| `HEIHEI-git/Deauth_Tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `triwahyu45/SCRIBE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raitoxlol/teresis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hcirne/login-anomaly-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeoAmpatzis/builddraft-images` | GITHUB | IP-Datei 68d alt |
| `RLealz/ai-security-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4ut0-private/cmail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `colliiiis/aiops-incident-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Samuelnganga7933/merit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LongTermSupport/go-qa-ci` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `colliiiis/rag-eval-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jagritipandey625/Dawa-Setu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pierrickcohendet-sudo/agents-forex` | GITHUB | Größe: 0 IPs |
| `chrizzz82/mediastrm-eu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BloodMoonMC/CommandItems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `titouanpichon-boop/Enceinte-logiciel-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ticagacry/ring-tap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sysctrladm/portlane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nathenael11/Traffic-Sign-Recognition` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xtalber/network-intrusion-detection-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lourosity/open-aio-pc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xsecurity-ai/oddjob` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nscarritt/SRRVRR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomkr01/Brim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Justo-Tapiador/RSA-2048-FactorScope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kikisq7/9.66Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Epickitrolaz/czhax` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajtechlead/Purview-Setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fivetran-jonabrahamson/code-anchors-link` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aayushg-007/jev-dispute-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `echap1/webrange` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CodePhantom-1/validated-saas-ideas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `icaromol/shotmask` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akramerr/QST5-Beyond-Goals-and-Assists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RootR4coon/Posture-management-with-Defender-for-cloud-and-Azure-Policy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raunak-ranjan/Homing-Windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kartiks/maps-mania` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `19CWI/my-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VladP-Git/rental_system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anirut77/lensiq` | GITHUB | IP-Datei 28d alt |
| `JS-Fi/FearlessDriver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xenxaarn/fc-re-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joaorodrigues172/Meu-site-EcoHelper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nightfallenxyz/pqsb-ltc-explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `whalesalad/tollcoin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arlrelandmedalla-ux/networking-group2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burnschronik-oss/snn-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ddunkin1/Thesis-development-fingerprint-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `claireb82-code/Guinness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GauffrePierre/syncine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seqizz/llm-custody` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dance-protocol/dance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brainbytescreative1/wp-live-feedback-comments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `odeiomondays/papercuts` | GITHUB | Größe: 0 IPs |
| `iamsuperfly/Agora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtgims/Hon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `birdseeed/patched` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GHLists/new-crates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tusharkr16/worli-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunny-stare/FinSight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fatlard1993/paude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `colyske/WeddingSite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wilnergraph92/Goship-express-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qungtai/slack-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `team-redbull/server-scan` | GITHUB | IP-Datei 87d alt |
| `Asch3nte/atelier-claude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `astrodevha-13/sakti-api-hackinfest2025` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rzzroza/bugscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xVP2D/Pentest-llm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benwake1/perfwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RodBra/Sume` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloHoliday/DENG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `makisjeanty/viurs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doyled-it/doyled-it-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichaelKirgus/UnifiedNetworkManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amitraoyadav/SCRAPROOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pretoria-sakekamer/sakekamer-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EricDong217/Basic-bioinformatics-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radiamahbub/radia-mahbub-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jensyleo/HardwareSentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FunckyJunky/games` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Randomname653/Curatarr` | GITHUB | IP-Datei 22d alt |
| `kamenev72/flashpoint-royal-battle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefanoamato93-wq/expense-tracker-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EldarJamiyev/THE-BLACK-WARRANT-THE-WAR-OF-THE-CROWNS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alex0176/odoo-biricon-hardware-bridge` | GITHUB | Größe: 0 IPs |
| `devotion-software/website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s4ntax/AtHome-WazuhLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luciusrockwing/profile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maahimair/lightweight-distributed-ids-with-anomaly-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonchen666123-ctrl/Ready-Check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iaonlineapps/taller3dpanel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nitin-code6/nitin-code6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yug-dev0/Recursive-Self-Improvement-AI4AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krahul70248/BizPilot-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tusharkr16/worli-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karizaco/portfolio_analyzer_revere` | GITHUB | IP-Datei 24d alt |
| `zodiacc7/ramesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kssw117-sudo/xplain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hebelmx/Cubentia` | GITHUB | IP-Datei 27d alt |
| `infino-ai/opensearch-infino` | GITHUB | Größe: 0 IPs |
| `mrcomin/dev-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ljk5000/kutz-inventory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ksys-solution-arc/ksys-life-insurance-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kalgis/yt-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liannamyapp/Lianna_Galstyan_education_center` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shwan-ps5/codewatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pernasua/SmarterCombatAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bastianhenneberg/laravel-rust-api-tokens` | GITHUB | Größe: 0 IPs |
| `Xtalber/customer-churn-prediction-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Satellite-im/uplink-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Enabel/monitoring-bundle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metacog-osint/blackout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrajwalSxxx/ATO-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `backrup/OpSec-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geisera/map-maker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ellerotta/cudy-wr3600e` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ellerotta/cudywrd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `czinabu/Verge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Casualdv/KyroOS-v1` | GITHUB | Größe: 0 IPs |
| `fafifou03/ENGINE-DE-TRAITEMENT-ET-D-ANALYSE-DE-FLUX-DE-DONN-ES-S-CURIS-EN-TEMPS-R-EL` | GITHUB | Größe: 0 IPs |
| `Pulok-Akibuzzaman/acme-pki-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ckh369/local-election-pledge-geography` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tayyabahmadq/cine-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rimiscky/extensioBlokpub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sknsdev/personal_status_predictor_admin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fengyin-go/newsroom-browser-01-bugfix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pennywise-ca/chfri-methodology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dittobyte/Crest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PostureRMM/PostureRMM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnandRawat11/borderGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codeyq/pounce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charsoft/channelflow-adk-patterns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sheikhseeds07/Oronno-nogor-07` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brnxbaranggpubg-ux/baranAC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ullrich-Labs/agent-conductor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ysmouhib/hj-vdw-reproducibility` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlescs/krakarr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dustinfausett/breakoutbeasts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adamdecamp/rmf-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rockin-cat/teclat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JohnsonNguyen-coll/glyphin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Martin-Porsche/JanaRuziskovaWeb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bipaints/biPaints_FRont` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tsegale/cross-border-logistics-system` | GITHUB | Größe: 0 IPs |
| `xcjohnmark/trayse.tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Youssef548/ai-ops-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmihaibv/SOC-Home-Lab-SSH-Authentication-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prime-agentai/agent-approval-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lumenmcsmp/LumenChestToShulker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ap3478/CS690-Jobs-Portal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ayman-daghim/Clipboard-Landing-Page` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayothedoc3/network-triage-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaepsis/portfolio-authentication-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ManashDholey/OrderProcessERP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ViegPhunt/kev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sufyan-motala/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pablovicz/coxia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stocuro/stocuro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kodonghui/corthex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `euovinq/ametrinort-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `touhid9xx/contact-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rashydmusa/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ticagacry/node-ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xMikeTR/designc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rogerleuthner/public-mi-hole` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `link491602/linkdnsdk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mashraq/openmorals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aimware-ai/eulen-backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZanePerrinSmith/SNESTurtlesInTimeEditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vincentnyasani02-sketch/SmartStock-POS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `curtainzhc/dns-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AltiooBV/altioo-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbates130272/qemu-tool-action` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jvcamacho1/bluesky-trends` | GITHUB | IP-Datei 27d alt |
| `jeffthebever2/gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sfotiadis/vexr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ai-automation-tools/houston` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mktcowboy/the_dumpster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArmourPiercer1/dsh-agent-team` | GITHUB | Größe: 0 IPs |
| `usecutora/cutora-facts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `j-kest/bro-backup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benhaube/network-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XEQU4/iz2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruthupavangoud2009-cmd/Kyoka-quest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pratikregmi/satisfying-ai-clipper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yigido213/StatScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pilgrimage123/Flannel-storm3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baverrr/review-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZanePerrinSmith/SNESTurtleTouramentEditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baremikkel/PhoneDeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MasonDarcy/rogue-encampment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ak800i/kestrel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SmartAgentProtocol/AgenticCyberSecurity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anoushka-18/Encrypted-Ephemeral-File-Vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jacob5800/UltimateDraws` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PauseAI/pfp-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShethNJ/AXIOM` | GITHUB | Größe: 0 IPs |
| `pbleisch/writ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PRAteek-singHWY/water-allocator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Weaverlab-xyz/vm-dashboard-community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1338/patchrocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `the-wilful-youth/Keyloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MarkS0485/GridSim` | GITHUB | Größe: 0 IPs |
| `msfbeast/planck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ABadhcode/QuantumScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gustavomfg/prototype-u01` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boraeresici/Darkroom01-superapp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenHATOS/hatos` | GITHUB | Größe: 0 IPs |
| `Mrsultan7890/TMB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `electronmoves/DSC-BNUSD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tabskey/lastro-customers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wiyw/jb-research` | GITHUB | Größe: 0 IPs |
| `amirfatemi/mencherz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codes-by-chetan/GitDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abraham2106/agent-rack-silka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidNiessen/termwire` | GITHUB | Größe: 0 IPs |
| `Teycir/agent-infra-sandbox-auth-bypass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fcavallari/MandacaruScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justachillinguy/ARGUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guesj/guesj` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emriski/mento-schoolflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duong11120/devops-bluegreen-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AadiVIP/VoidFit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waveweaver/telecom-timeseries-forecasting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qbrahym02-cmyk/siryan-release` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Duke-silvador/aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ckgiri/magento2-security-checklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rishil06/SOAR-Driven-Incident-Response-Pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndriiDiakun/mind_os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sayandeep0212/Media-Island` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrblue223/ad-lab-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eludum/aisoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefanoamato93-wq/finance-sankey-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aon-co-jp-backup/RS-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InterviewChamp-AI-Jobs/Software-Engineer-Jobs-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jcastellobranco/agent-guardrail-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uriel285/CRI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adavidson21/wishlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AIdotRUN/xiaomi-ax9000-no-dfs-cac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikitastepuraighorovych-lgtm/laya-k8s-sentinel` | GITHUB | Größe: 0 IPs |
| `FernandesCyberSec/cybershield-dfir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BirdKris/kristinavogel.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NightWhisp/workbuddy2api-panel-mirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhdzayid/ContextSOC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdkayaa/abdkayaa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Boardsweep/summer-2027-internships` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EXepCion/RADAR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dasemu/ferrocord-plugin-clearurls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `catchafallingstar/SourceTrustHiddenContentChecker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aptupgrademe/www_hugo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aptupgrademe/nextcloud_k3s` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kfairley9999/pulse-crm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dotcoincodic/Nuel-Geoffrey-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KhaNguyen-Q/VMT-CV-NSI` | GITHUB | Größe: 0 IPs |
| `robertzas/uniwrt` | GITHUB | Größe: 0 IPs |
| `npavlov/bulletfarm-e2e` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dyanmite/BFSI-agenticAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MRNEYMAR/mistah-neymar-super-script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `general03/dispytchr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drdpj/jfd2hfe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jnrrally1/UG-iEnabler-AI-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SherlingJr/SherlingJr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lrnzsp/globalvisions-agent-data-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamedgamal2248/Healthy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aixisstudio/aixisstudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Disco-beep/Kaans-RimWorld-Mods` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adeife16/Lergga` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmaenz/momentumdesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeaShaman-cyber/theseus-math-research-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ConnorDev1337/mcp-context-poisoning-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nerzhul/nagent` | GITHUB | Größe: 0 IPs |
| `weiyuxuan-jpg/aerial-racing-tracking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhyzx35607/TraceForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lilougagou-prog/pantheon-mythologie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhilanclaude/vibeboard` | GITHUB | IP-Datei 1079d alt |
| `pigeonbox/openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PARTSI14/partsi14` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdarshKumarSr/Kairos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoseManuelBM/HackLabs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codes-by-chetan/track_this_madafaka` | GITHUB | Größe: 0 IPs |
| `rafael-hall/fitness-coaching-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ummad-mk/X-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Makarios44/TravelPipa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Drussell50/grid-patrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uddhavbhoir04/healthsync-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rifaazahmed84/Wyztec-2.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BegdeBekir/SSRF-Hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NEXUS-ECOMMERCE-PROJECT/FSA-NEXUS-BACKEND` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neuralnishann/neuralFCA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aquastar/computing-research-funding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omkarbandikatte/Cognivex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nightfall-wizard/wizard-verification-protocol` | GITHUB | IP-Datei 64d alt |
| `rbqbjyur/fuligin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axiestudio/traiding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `max-global-chat/global-chat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/sucartech-connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OKAYMIMOT/harborlight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abhi22541/Vendor-Payment-Management-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sufficit/sufficit-ai-skills` | GITHUB | IP-Datei 86d alt |
| `steverice/terraform-provider-webos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thepeno/Johanna-och-Gustav-Bro-llopssida` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GinHouPh/srs_genie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kontell/jellyfin-plugin-comseg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mazentalsam/Canada-CS-Internships-New-Grad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KeilerHirsch/KeilerHirsch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5563-jp/lanewright` | GITHUB | Größe: 0 IPs |
| `melocalex/lighteye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlibekS/apartnment-searcher` | GITHUB | Größe: 0 IPs |
| `patidaranand2001/patidaranand2001` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gsor56/openlens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasminetee536-tech/cyber-world` | GITHUB | Größe: 0 IPs |
| `Erotemic/shufflemath` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdelaziz-krarssi/soc-lab-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sz3lp/patchproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vishwanathanirv/packeteye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `christian-wandji/mini-soc-wazuh-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AiAgency-Now/fix-poisoned-repo-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nikhil-Mane/atlas-knowledge-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trialshit24312/KovertShield` | GITHUB | Größe: 0 IPs |
| `DallaSamuel/DallaSamuel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MohamedElashri/doh-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kitwa100/Bank-Marketing-Campaign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newhanimus/LevelUp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Himang707/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eternus-Nox/zekktris` | GITHUB | Größe: 0 IPs |
| `stavT/agentic-due-diligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manor324/secure-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gustavo-em/app-intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hjjhkr/dunnhumby-coupon-causal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `estul-lachin/labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TanveerAsif243/Datheon_Machine_Learning_-_Data_Science_Internship` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nullwhire/Csuite-collector` | GITHUB | Overlap zu gering: 1.2% |
| `hahahahahahahahah6/postal-code-validation-claim-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KankareDEV/threatline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahdinass/hypotrek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nova1Himanshu/AI-Master-Skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `longkum/trending-agent-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mk18dev/article-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eduardomr1/resp-kv-store` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mickywin22/azimuth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sekwatinukere/Customer-Churn-Prediction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mujahid6612/Elite-DBAPI-Gatekeeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eduardomr1/agendacitas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abawer/auto-gw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `subaina2/FYP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dodo0-0/AAI-590-Final-Team-Project-Group3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alvaroteixeiramonteiro-dev/network-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ychampion/warden-zerotrust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaJuloyDedys/anime-queue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TOOSHY2/TOOSHY2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasperGodson/jaspers-sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maazmdx/geopolitical-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kisarasandes1122/Northbound-12th-edition-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zainkafeel711-awan/zainkafeel711-awan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnverburg/OSINT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chineduede/trade_manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jeevan-0508/FOMO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `themanoj-025/themanoj-025` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinniboy021-blip/PEagle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crazy47/CCA-V2-COLES` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TrazTech-Inc/startup-security-policies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siddharth1944/NETGUARD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d1-m4ss/topologifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RogoLabs/SADP-Tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leak-lens/Registry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonasbb/cloudflare-rule-linter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fet0b/oni` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Devolutions/devolutions-gateway` | GITHUB | IP-Datei 43d alt |
| `RogoLabs/CNAPulse` | GITHUB | Größe: 0 IPs |
| `JensonLi-ai/ai-WAF` | GITHUB | Größe: 0 IPs |
| `Ganesh444444/shardperp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `argentii/CMSC_491_691_AI_Based_Vulerability_Severity_Assesment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SuryaVenkataSubramanian/CompetitorIntelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NikitaTQ/tradequopartners` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abjelosevic88/pocket-homelab-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dc-voltage/JODU52140-FORENSIC_RESEARCH_REPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RochaCrypt/RochaCrypt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JinnZ2/study-aperture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haritgarg17/Legal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `techy-ops/AgentGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ghost-Programmer/nadia-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahd71027-oss/SIEM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patriciobrvi/Notas_de_Respuesta_a_Incidentes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuvlero/mark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saintzak/usance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberGrandpas/cybergrandpa-web-extension-antifraud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imarthe75/centinela-ai` | GITHUB | IP-Datei 41d alt |
| `ssh-gaurav/NirodhAI---AI-powered-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edakturk14/eda-consulting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zcsaqueeb/Cybersecurity_Mastery_Hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kunalvaghani/Jarvis` | GITHUB | Größe: 0 IPs |
| `Udhayakumarmurgan123/Realtime-CollabMatrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruishinor/green-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrivacyPortfolio/TrustedSender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miggalvez/unifi-bell-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtprogru/weekly-incident` | GITHUB | IP-Datei 24d alt |
| `tehnologydd-alt/Trading-Core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yahuisme/packages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dembbe/TapUg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JonathanGraniero/kflare` | GITHUB | Größe: 0 IPs |
| `hatan4ik/aws.modules.waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hatan4ik/aws.modules.blueprint-edge-web-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `botvecna47/SDN-Based-DDoS-Mitigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chronos778/nyaya` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrNoname3/openwrt-builds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jrpriestley/curfew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafaeldevnetwork/sre-linux-runbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dotcomscripts/k8s-gitops` | GITHUB | IP-Datei 203d alt |
| `mynameisxox/GitInt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pauldebise/plateforme_foyz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `runget/spi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manasishivarkar/AetherWarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibrarahmad062/iak-3-fraudshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Creeper32767/ElectronicsDetox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cyberlorians/a365-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hrtar0305/Readerboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tjjarvinen/PotentialFrameWork.jl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rcnsnr/uptriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `christiandimasvidillah/soc-automation-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FreecoDAO/freeco-ai-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinayvobbili/hubtriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BabyGrootCICD/cve_validator_patcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siyaskc/NetGit-Web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucas-albers-lz4/usrmanage` | GITHUB | IP-Datei 57d alt |
| `spatiumnorth/spatiumddi.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kukushouhou/DKStore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xdcsystems/light` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somecatguy/ha-unifi-matter-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seungwooooooo/security-brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Masriyan/ExpertRecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iT3E/tnwks-ops` | GITHUB | Größe: 0 IPs |
| `PFISI-Votar/ppt-revision-tecnica` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charlieh0tel/linux_stuff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sergo3030/socker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KafetzisThomas/CTFBoost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eliware/glusterfs-repository` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `damian-buho/report-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HaloSunQAQ/gpu-cpu-tiers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vanchaxy/homelab` | GITHUB | IP-Datei 61d alt |
| `roundbird-security/opsbom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `briwilcox/Rapid_Bunker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `getdovy/dovy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schmug/dmarc.mx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yeomyaloo/bypass-block-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlxrryFxce17/FilmFolks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `V9EQ/package-updates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AyaYumi/OmniSequence-Transfinite` | GITHUB | Größe: 0 IPs |
| `bespex/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrchandrayee/intrusion_detection_alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sindhura18/llm-alert-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rdespres87/rraw` | GITHUB | Größe: 0 IPs |
| `Amine-hammemi/cybersecurity-lab-research-and-projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `surajm2021/terraform-aws-waf-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H4CK-7H3-P14N37/cursecatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moi404/CVE-2026-22686-RemoteCodeExecution-RCE-PoC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `octivi/unfbackup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owrtpc/core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `murdok1982/Exploit-PoC-para-CVE-2024-30085` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `murdok1982/Exploit-en-Python-para-CVE-2023-4147` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imperiumclansoftware/lupa` | GITHUB | IP-Datei 61d alt |
| `boutetnico/ansible-role-unattended-upgrades` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sous-chefs/unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,805 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 2,419 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 2,704 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 763 | 6.2% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 14,535 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,216 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,773 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,108 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,634 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,459 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `mrmarble_proxy_list` | GITHUB | 1,216 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 216 | 12.8% | 109 | 2026-11-29 |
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
| `configserverapps_service_blocklists_bitcoin_nodes_30d` | GITHUB | 15,647 | 0.4% | 10 | 2026-12-08 |
| `pourih_pfs_servers_list` | GITHUB | 1,906 | 4.9% | 10 | 2026-12-06 |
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
| `securitylist1568_fortigate` | GITHUB | 80 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,372 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 101 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `tsg_netsec_public_fgt_repo` | GITHUB | 2,135 | 34.4% | 1 | 2026-12-06 |
| `risaro_checkrkn` | GITHUB | 365,032 | 12.4% | 2 | 2026-12-06 |
| `risaro_checkrkn_blocklist` | GITHUB | 335,766 | 14.0% | 2 | 2026-12-06 |
| `infosecuniversity_block_list` | GITHUB | 1,456 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 70,955 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 155,806 | 28.5% | 1 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 69,439 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 151,423 | 64.5% | 0 | 2026-05-30 |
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
| `cercatrova21_blocklist` | GITHUB | 10,796 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,678 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 35,261 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,129 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 51,582 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,516 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,156 | 46.9% | 0 | 2026-10-25 |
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
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 699 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 3,386 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 352 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 41,440 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 54,480 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,345 | 88.2% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,081 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 399,394 | 46.5% | 0 | 2026-12-06 |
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
| `razorlabs_blacklist` | GITHUB | 42,180 | 19.9% | 0 | 2026-12-07 |
| `itsecuser1_bmblocklistioa` | GITHUB | 394 | 13.7% | 0 | 2026-12-07 |
| `vituperative_i2pplus` | GITHUB | 630 | 53.0% | 0 | 2026-12-07 |
| `ssgsir_ssgs_zararl__ips` | GITHUB | 1,587 | 54.5% | 0 | 2026-12-07 |
| `webgenium_blacklist` | GITHUB | 52,088 | 39.6% | 0 | 2026-12-07 |
| `raphael_attias_clubcyber` | GITHUB | 470,665 | 30.3% | 0 | 2026-12-07 |
| `duesky_blocklist` | GITHUB | 830 | 81.3% | 0 | 2026-12-07 |
| `pebblehost_hunter` | GITHUB | 372 | 58.1% | 0 | 2026-12-07 |
| `tazboyz16_unifi_blocklists` | GITHUB | 16,845 | 13.4% | 0 | 2026-12-07 |
| `axians_support_fw_blocklist` | GITHUB | 1,785 | 11.3% | 0 | 2026-12-08 |
| `oneoncologyit_palo_alto___blocklist` | GITHUB | 6,069 | 12.5% | 0 | 2026-12-08 |
| `facialwash_repot` | GITHUB | 722 | 33.7% | 0 | 2026-12-08 |
| `germanyague_blocklist` | GITHUB | 2,579 | 39.0% | 0 | 2026-12-08 |

---
*Generiert: 2026-12-08 20:24 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| GitHub Discovery | 0.1 min |
| GitHub Fresh Discovery | 2.5 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 4.1 min |
| Code-/Commit-Suche | 1.7 min |
| Code-Treffer | 0.4 min |
| Kandidaten bewerten | 6.0 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,495 |
| 2-Kandidat | 62 |
| 3-Vorfilter | 9,002 |
| 4-Pruefplatz | 1,415 |
| 5-Bewertung | 971 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 351 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 317 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 137 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 124 |
| 1-Suche | Ausschluss-Stichwort 'adblock' | 116 |
| 1-Suche | Ausschluss-Stichwort 'country' | 50 |
| 2-Kandidat | - | 62 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 3,594 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,292 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 798 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 511 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 302 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 203 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 1,415 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 775 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 74 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 54 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 26 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 22 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 13 |