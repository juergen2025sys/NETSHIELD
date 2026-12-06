# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 09:26 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 12 |
| Kandidaten gesamt | **10927** |
| davon GitHub (Topics+Code) | **10729** |
| davon GitLab | **198** |
| davon Awesome-Lists | **2415** |
| Tools/Libraries vor Eval gefiltert | **978** |
| davon Hard-Reject (awesome-Liste etc.) | **154** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **3337** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **537** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **527** |
| davon angenommene Repositories | **5** |
| davon abgelehnte Repositories | **522** |
| Neu angenommene Feed-Dateien | **3** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **113** |
| Abgelehnte Repositories (dieser Run) | **522** |
| davon GitLab abgelehnt | **2** |
| Feeds gesamt (aktiv) | **116** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **181897** |
| SQLite-Refresh-Cache-Hits | **94/119** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **329** |
| IP-Datei veraltet (>21d, Proxy >5d) | **105** |
| Falsche Größe (<30 / >2,000,000 IPs) | **52** |
| Repo zu alt (>30d) | **23** |
| Sonstige | **9** |
| Overlap mit HQ-Feeds zu gering (<20%) | **5** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `adriyansyah_mf_threat_intel` | 3,882 | 2 % | 0.0 % | 1 T | 1,311 | – | ❌ Overlap 2 % < 55 % |
| `tsg_netsec_public_fgt_repo` | 2,135 | 34 % | 0.0 % | 7 T | 491 | – | ❌ Overlap 34 % < 55 %; Datei 7 Tage alt |
| `rohan1252030019_netizen_ram_antivirus` | 100 | 76 % | 0.0 % | 10 T | 0 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 100 IPs; Datei 10 Tage alt |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `rohan1252030019_netizen_ram_antivirus` | [rohan1252030019-netizen/Ram_AntiVirus](https://github.com/rohan1252030019-netizen/Ram_AntiVirus) | GITHUB | 100 | 76.0% | 0.0% | 0 | 🆕 NEU |
| `tsg_netsec_public_fgt_repo` | [TSG-NetSec/Public-FGT-Repo](https://github.com/TSG-NetSec/Public-FGT-Repo) | GITHUB | 2,135 | 34.4% | 0.0% | 1 | 🆕 NEU |
| `adriyansyah_mf_threat_intel` | [adriyansyah-mf/threat-intel](https://github.com/adriyansyah-mf/threat-intel) | GITHUB | 3,882 | 2.0% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ehnwebmaster/stuff` | GITHUB | IP-Datei 78d alt |
| `pipelab-org/pipelock` | GITHUB | IP-Datei 140d alt |
| `wanleung/hklug-sitegen` | GITHUB | IP-Datei 58d alt |
| `Aetherinox/csf-firewall` | GITHUB | IP-Datei 429d alt |
| `reg-chen/clash-resources` | GITHUB | Größe: 0 IPs |
| `dinhquanglam26082004/SOC-AI` | GITHUB | Größe: 0 IPs |
| `everythings-gonna-be-alright/Hostwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a-oneil/IntelFeed` | GITHUB | IP-Datei 66d alt |
| `neilweitzel/xfeeds` | GITHUB | Klon-Verdacht: 96.8% |
| `leebaird/discover` | GITHUB | Größe: 0 IPs |
| `stratosphereips/StratosphereLinuxIPS` | GITHUB | IP-Datei 1404d alt |
| `HydraDragonAntivirus/HydraDragonAntivirus` | GITHUB | IP-Datei 24d alt |
| `Malone-Global-University/MU` | GITHUB | IP-Datei 85d alt |
| `OrderofChaos33/SINCOR2` | GITHUB | IP-Datei 55d alt |
| `ITRoasters/Web-Filter-Categories` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `redhat-best-practices-for-k8s/telco-bot` | GITHUB | IP-Datei 324d alt |
| `bhengubv/CircleAI` | GITHUB | IP-Datei 61d alt |
| `meddle-connect/jev-fault-diagnosis-poc` | GITHUB | IP-Datei 72d alt |
| `ctkqiang/warden` | GITHUB | Größe: 3 IPs |
| `shizukutanaka/Muten` | GITHUB | IP-Datei 148d alt |
| `noobkun034-oss/MiniGuard` | GITHUB | Größe: 0 IPs |
| `corydave/FLCC-CourseContent` | GITHUB | IP-Datei 40d alt |
| `7h30th3r0n3/Evil-M5Project` | GITHUB | IP-Datei 851d alt |
| `Deipedra34/NetSentry` | GITHUB | IP-Datei 84d alt |
| `burakbasal/burakbasal.github.io` | GITHUB | Größe: 0 IPs |
| `HCDestroyer/horus-flow` | GITHUB | IP-Datei 59d alt |
| `tomkabel/tomabel.ee` | GITHUB | IP-Datei 60d alt |
| `kvx17/kvxputer` | GITHUB | IP-Datei 61d alt |
| `tomkabel/google-botguard-security-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `move6729/operational-stack` | GITHUB | Größe: 0 IPs |
| `nickspaargaren/no-google` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `berk-kucuk/Maze-Security` | GITHUB | Größe: 0 IPs |
| `AbdulAHAD968/EV-Charging-Ecosystem-SOC-OCPP-1.6-J---prototype` | GITHUB | IP-Datei 22d alt |
| `Johnng007/Live-Forensicator` | GITHUB | Größe: 0 IPs |
| `Doker367/Deception-Dystopia` | GITHUB | IP-Datei 37d alt |
| `programmingGod-byte/AETHON` | GITHUB | IP-Datei 85d alt |
| `desienkz-slp/unbound` | GITHUB | IP-Datei 50d alt |
| `breachnode/log-triage-tool` | GITHUB | IP-Datei 25d alt |
| `kbysuser/DevProject` | GITHUB | IP-Datei 117d alt |
| `reisonr/BLOCK_PFSENSE` | GITHUB | IP-Datei 685d alt |
| `CurrenlyDying/OPSEC-DEMON` | GITHUB | IP-Datei 26d alt |
| `arelove/goliath-siem` | GITHUB | IP-Datei 70d alt |
| `gmbgustavo/Adlist` | GITHUB | IP-Datei 27d alt |
| `Ganesh030106/LIL_FIREWALL` | GITHUB | IP-Datei 43d alt |
| `TWRoloff/ENHANCED-SHAI-HULUD-SECURITY-SCANNER-PIPELINE` | GITHUB | Zu alt: 443d |
| `yuri-gagarin/sh-node-project-check` | GITHUB | Zu alt: 433d |
| `Hackillinois2k18/FyveBot` | GITHUB | Zu alt: 3202d |
| `starmtp/IOCs` | GITHUB | IP-Datei 618d alt |
| `vvuefdl/Blacklist-IP-Repository` | GITHUB | Zu alt: 96d |
| `NirNova98/Portswigger_Academy` | GITHUB | Zu alt: 505d |
| `rahmec/librachain` | GITHUB | Zu alt: 1300d |
| `FeridMehtiyev/Hybrid-Cloud-Security-Operations-Center-SOC-Laboratory` | GITHUB | Zu alt: 187d |
| `BlackVenom7405/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShuhaibRiyaj/suricata-threat-detection` | GITHUB | Zu alt: 205d |
| `jrm360seclab/aodin-vo1d-malware` | GITHUB | Zu alt: 135d |
| `Kernelization/Bots` | GITHUB | Zu alt: 3423d |
| `Towfienes/TDTU-Coursework` | GITHUB | Zu alt: 38d |
| `mohamedabolyazeed/Ethical-Hacking` | GITHUB | Zu alt: 60d |
| `nhannht/AdvantageNetworkStimulator` | GITHUB | Zu alt: 1883d |
| `NishantKr97/Cloud-Computing---Data-Security` | GITHUB | Zu alt: 2600d |
| `nucats-soc/manor` | GITHUB | Zu alt: 42d |
| `stevehenderson/firehol-ipsets-update-docker` | GITHUB | Zu alt: 1600d |
| `theiren46/blocklist-ipsets` | GITHUB | Zu alt: 4097d |
| `codepete/blacklisted-ips` | GITHUB | Zu alt: 1987d |
| `KC135Q/fluent-public` | GITHUB | Zu alt: 2028d |
| `mehmetali011/Senior-Design-Project` | GITHUB | Zu alt: 213d |
| `cedriccullingworth/BlocklistManager` | GITHUB | Zu alt: 613d |
| `scriptzteam/IP-BlockList-v2` | GITHUB | Zu alt: 3339d |
| `sontek/reputation` | GITHUB | Zu alt: 1253d |
| `njcx/blackip_list` | GITHUB | Größe: 2813273 IPs |
| `naghizadehehsan36-rgb/toobit-trading-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `securonrep/IoC` | GITHUB | Overlap zu gering: 0.9% |
| `malamputih/malamputih-dns` | GITHUB | Größe: 0 IPs |
| `Mohanish7777777/TI_Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdul-Uman/IOC-HUB` | GITHUB | IP-Datei 429d alt |
| `vinne-1/cyber-portfolio-cybersigil` | GITHUB | Größe: 0 IPs |
| `s5technology/network-feeds` | GITHUB | IP-Datei 121d alt |
| `Abdul-Uman/IOC` | GITHUB | IP-Datei 464d alt |
| `dagadjno/ioc_public` | GITHUB | Größe: 1 IPs |
| `JOGit91/sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IronCityIT/ironcity-threat-intel` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `joncummings-OFL/uk-retail-threat-intel-` | GITHUB | Größe: 0 IPs |
| `Kenny306120/surge-c2-threat-intel` | GITHUB | IP-Datei 42d alt |
| `PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector` | GITHUB | Größe: 1 IPs |
| `bayraktarozcan/TC-SGB-API-to-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `welchsec/Fetch_IOCs_Daily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `welchsec/Threat-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybertek605/cybertek-threat-intel` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `RicardoForigua264/IoC-TIR-Securix` | GITHUB | IP-Datei 333d alt |
| `socwexler/IOCs_SIEM` | GITHUB | IP-Datei 332d alt |
| `Proyecto-Laboratorios-Publicos/ATOMUM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-a-feature/Mythic` | GITHUB | IP-Datei 1034d alt |
| `OktayAlver/siberkapan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samrasmail681-sys/solana-pump-fun-sniper-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7onez/cti-expert` | GITHUB | Größe: 0 IPs |
| `EndlessFractal/Threat-Intel-Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mytechnotalent/Hacking-Windows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muchdogesec/txt2stix` | GITHUB | IP-Datei 770d alt |
| `SEKOIA-IO/documentation` | GITHUB | Größe: 0 IPs |
| `s4ntrx/Cybersecurity-Threats-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GreedyBear-Project/GreedyBear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H3llKa1ser/SOC-Assistant-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `secutils-dev/secutils` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomasunise/argus` | GITHUB | IP-Datei 34d alt |
| `chainguard-dev/osquery-defense-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreatDefence/agentic-attack-detections` | GITHUB | Overlap zu gering: 1.8% |
| `Ozark-Connect/NetworkOptimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bestbow35/rackward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wangwanjie/gately` | GITHUB | Größe: 1 IPs |
| `Community-VyProjects/VyManager` | GITHUB | Größe: 0 IPs |
| `ibehren1/fw-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adamm00/IPSet_ASUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Azure/aks-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THORCollective/HEARTH` | GITHUB | IP-Datei 133d alt |
| `muchdogesec/obstracts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thalha-a9/helix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RavinduRathnayaka/LiveThreatMap-dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IOCoin/DIONS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reactiveui/splat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1276486/ZERO-X-Bypass-Jailbreak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spellshift/realm` | GITHUB | IP-Datei 1014d alt |
| `jm33-m0/emp3r0r` | GITHUB | IP-Datei 63d alt |
| `chu0119/Pojun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `F0ran9/forang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nukeratframework/nukerat` | GITHUB | IP-Datei 30d alt |
| `not-sekiun/Consortium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epsylon/ufonet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SimulPiscator/AirSane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manticore-projects/aurscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kdfgjijkdtfh-cmyk/AQW-Packet-Insight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PBH-BTN/BTN-Collected-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gardenfence/blocklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splorp/wordpress-comment-blocklist` | GITHUB | Größe: 0 IPs |
| `VibeTensor/attestix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strongtz/edl-ng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qualcomm/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fortinet/fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seifreed/r2morph` | GITHUB | Größe: 0 IPs |
| `AdvDebug/Brovan` | GITHUB | Größe: 0 IPs |
| `kirillskultan-art/Zemana-Threat-Defense-Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CaptMag/MalDev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevoreilly/CAPEv2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x90skysn3k/brutespray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `animir/node-rate-limiter-flexible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rtulke/AirJack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sensepost/hash-cracker` | GITHUB | IP-Datei 59d alt |
| `mferland/libzc` | GITHUB | IP-Datei 94d alt |
| `0xPugal/fuzz4bounty` | GITHUB | IP-Datei 324d alt |
| `bernardladenthin/BitcoinAddressFinder` | GITHUB | IP-Datei 13d alt |
| `Tuhinshubhra/CMSeeK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chkndrp/OneShot-Extended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberRoute/bruter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiskyMH/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhangjiayang6835-cyber/ai-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OISF/suricata` | GITHUB | Größe: 0 IPs |
| `Vigil-SOC/vigil` | GITHUB | Größe: 0 IPs |
| `AtlasFO/Atlas-Community` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JMousqueton/CTI-MSTeams-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RansomLook/RansomLook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `regantemudo/dfir-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyer-official/Destroyer-DoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RuiSiang/PoW-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Safe3/uusec-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MatrixTM/MHDDoS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Z-Labs/bof-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dn9uy3n/Modern-Red-Team-Infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoasASantos/RTLC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nomi-sec/PoC-in-GitHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bubblegum247/Blaze-Spectra-Automaton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecureWithUmer/Exploit-Index` | GITHUB | IP-Datei 151d alt |
| `Joyboy3d2y/Blaze-Signal-Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Razikatefo/Roobet-Crash-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiptideMC/HORIZON` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CristianHilerio25/spam-mail-detector-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Charcoal-SE/SmokeDetector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prosopo/captcha` | GITHUB | IP-Datei 30d alt |
| `Probesys/agentj` | GITHUB | IP-Datei 453d alt |
| `spamscanner/spamscanner` | GITHUB | IP-Datei 59d alt |
| `LeilaoMi/AutoMergePublicNodes-Optimized` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahdibland/V2RayAggregator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhuhaiuk/free-nodes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `peasoft/NoMoreWalls` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nextcloud/suspicious_login` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hookprobe/hookprobe` | GITHUB | Größe: 0 IPs |
| `macgaver/zfsnas-chezmoi` | GITHUB | Größe: 0 IPs |
| `dawn-lc/ArchivePasswordTestTool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sstklen/trump-code` | GITHUB | IP-Datei 266d alt |
| `skjolber/3d-bin-container-packing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praetorian-inc/brutus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agourlay/zip-password-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiabai2008/ruoyi-scan` | GITHUB | Größe: 0 IPs |
| `artifact-keeper/artifact-keeper` | GITHUB | IP-Datei 7d alt |
| `scottsturrock/open-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nyx-sec/nyx` | GITHUB | IP-Datei 225d alt |
| `agentgg-dev/agentgg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `votal-ai-hq/ai-red-teaming` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomMoulard/fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acepanel/panel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MHSanaei/3x-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shukiv/jabali-panel` | GITHUB | IP-Datei 106d alt |
| `kdwils/envoy-proxy-crowdsec-bouncer` | GITHUB | IP-Datei 249d alt |
| `NotYuSheng/TracePcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Davie3/mikrotik-cloudflare-iplist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrAriaNet/Get-IP-Iran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2GT-Media-Group-LLC/mikrotik-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecOps-7/MikroDash` | GITHUB | IP-Datei 54d alt |
| `hotspotbilling/phpnuxbill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `travisghansen/hass-opnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `O-X-L/ansible-opnsense` | GITHUB | IP-Datei 434d alt |
| `AthennaMind/opnsense-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olivierb46/PyFRC2G` | GITHUB | Größe: 0 IPs |
| `levi-xy/vantage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drduh/config` | GITHUB | Größe: 0 IPs |
| `mrixs/ru_asn_prefixes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lenny-ts/caddy-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hknutzen/Netspoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `firewalld/firewalld` | GITHUB | IP-Datei 5205d alt |
| `nadoo/glider` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexhaydock/pinewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ifritnoises/sara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mirceanton/mikrotik-terraform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliKarami/MikroMCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shriramnirmal927-pixel/ff14-lailai-qq-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Czartriumph/lailai-rpocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MadokaProject/Madoka` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloatTech/ZeroBot-Plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YunYouJun/el-bot` | GITHUB | IP-Datei 24d alt |
| `xmrig/xmrig-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cvar1984/sussyfinder` | GITHUB | IP-Datei 39d alt |
| `marcocesarato/PHP-Antimalware-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carloslack/KoviD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ldpreload/Medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasserbdj96/hiphp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iplocate/free-proxy-list` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `dpangestuw/Free-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tgmtproxy/telegram-mtproto-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxies` | GITHUB | Proxy-Rohscan: 9.2% Cloudflare-IPs (max. 3%) |
| `mauricegift/free-proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skillter/ProxyGather` | GITHUB | IP-Datei 148d alt |
| `vakhov/fresh-proxy-list` | GITHUB | IP-Datei 302d alt |
| `rix4uni/fresh-proxy-list` | GITHUB | Proxy-Rohscan: 8.2% Cloudflare-IPs (max. 3%) |
| `oxylabs/free-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunny9577/proxy-scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fyvri/fresh-proxy-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LoneKingCode/free-proxy-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3proxy/3proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `projectdiscovery/proxify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blacklanternsecurity/cloudcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mvanhorn/last30days-skill` | GITHUB | IP-Datei 12d alt |
| `777genius/social-monitor` | GITHUB | IP-Datei 127d alt |
| `wagga40/LogsTotal` | GITHUB | IP-Datei 70d alt |
| `devops-ia/helm-opencti` | GITHUB | IP-Datei 454d alt |
| `zsazsa-project/zsazsa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beenuar/AiSOC` | GITHUB | IP-Datei 33d alt |
| `elsechord/CyberGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShadowStrike-Labs/ShadowStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/medium-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yogeshojha/rengine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NYBaywatch/AgrusScanner` | GITHUB | IP-Datei 79d alt |
| `AynOps/AynOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `therealdreg/okhi` | GITHUB | IP-Datei 119d alt |
| `Galeax/CVE2CAPEC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OTT-Cybersecurity-LLC/lyrie-ai` | GITHUB | IP-Datei 223d alt |
| `Bert-JanP/Hunting-Queries-Detection-Rules` | GITHUB | IP-Datei 1238d alt |
| `gameworkerkim/CYBER-THREAT-INTELLIGENCE-REPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lilusyon/f-secure-internet-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexRosbach/LanLens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gojue/ecapture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usamaiqb/network-scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nmap/nmap` | GITHUB | IP-Datei 984d alt |
| `BornToBeRoot/NETworkManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrjackwills/havn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badhope/workbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edoardottt/pphack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CybercentreCanada/assemblyline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bdg9412/artex-ko-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utopia-php/abuse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corazawaf/coraza` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shuaiZend/PingWAF` | GITHUB | IP-Datei 64d alt |
| `corazawaf/coraza-spoa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GuardianWAF/GuardianWAF` | GITHUB | IP-Datei 121d alt |
| `ADD-SP/ngx_waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nicolasrodetr-cmyk/py-firewall-network-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deminimis/minimalfirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudflare/wirefilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PowerDNS/weakforced` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DigitalRuby/IPBan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roflcoopter/viseron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `teal33t/osint-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dirtyfilthy/freshonions-torscraper` | GITHUB | IP-Datei 3591d alt |
| `Vette1123/movies-streaming-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cloudchristoph/az-firewall-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chaitin/SafeLine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KnudsenMorten/SecurityInsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benscha/KQLAdvancedHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `offseq/threat-finder` | GITHUB | IP-Datei 31d alt |
| `OWASP/Nettacker` | GITHUB | IP-Datei 458d alt |
| `airbnb/artificial-adversary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/cve-lite-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-socks5-tproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maravento/blackip` | GITHUB | IP-Datei 523d alt |
| `RegadPoleCN/PlumBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heiher/hev-socks5-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel` | GITHUB | IP-Datei 292d alt |
| `macadmins/sofa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crowdsecurity/crowdsec-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/recaptcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t3chnaztea/unifi-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yinwu01/claude-zhibi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mazzy-Stars/lain_c2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `echelongraph/echelongraph-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ostorlab/agent_asteroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-Polska/drakvuf-sandbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skoveit/skovenet` | GITHUB | Größe: 0 IPs |
| `mikrotik-mcp/mikrotik-mcp` | GITHUB | Größe: 0 IPs |
| `danielkutik/qdl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flashnuke/mod-rootkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Linuxfabrik/firewallfabrik` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qmadev/CrabLoader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbelsis/Segmentra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loky-rt/NaxDarks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `looomix/Node-Configs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bader-Idris/nuxt4-fullstack-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m0s4ik/thinksmart-view-debian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zentinelproxy/zentinel-modsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rix4uni/resolvers` | GITHUB | Overlap zu gering: 0.1% |
| `rix4uni/wordpress-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NucleiAv/MalwareHandbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zencefilefendi/zerdecalistops` | GITHUB | IP-Datei 291d alt |
| `ossianericson/netsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `draugr-dev/draugr` | GITHUB | IP-Datei 16d alt |
| `QurtiDev/Xan-RAT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sicuranext/karna` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chsturm/spamfilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmrplens/cs-routeros-bouncer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BoaThor/CVE-Resources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nsasoft/nsauditor-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `StormWorld0/storm-framework` | GITHUB | IP-Datei 242d alt |
| `altcha-org/altcha-wordpress-next` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JMSDOnline/vstacklet` | GITHUB | Größe: 0 IPs |
| `finos-labs/open-eago` | GITHUB | IP-Datei 263d alt |
| `priors-agents/priors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MADEVAL/BotBlocker-Add-on-Developer-Kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zaneGittins/bifract` | GITHUB | IP-Datei 124d alt |
| `qmfire18-source/DEEP-STATE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pipelab-org/agent-egress-bench` | GITHUB | IP-Datei 175d alt |
| `The-Abhishek1/XCLOAK-SECURITY-SUITE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ScorpionC2/ScorpionC2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stvemillertime/cerebro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msalihberk/ShadowLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `osintph/falconeye` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BenjiTrapp/TrashPandaPaws` | GITHUB | Größe: 0 IPs |
| `niuhuan/runbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThomasPoppelgaard/netscaler-ctx697096-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/security-malware-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramit-mitra/blocklist-ipsets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprotest/protest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Argh94/ProxyProwler` | GITHUB | Proxy-Spiegel: 100.0% schon bekannt (max. 95%) |
| `Surfboardv2ray/TGProto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `molangning/fire-av` | GITHUB | IP-Datei 24d alt |
| `fabriziosalmi/zion` | GITHUB | Größe: 0 IPs |
| `KrazePlanet/KrazePlanetLabs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Phishcan/phishcan-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thebristolsound/birdbrain` | GITHUB | IP-Datei 73d alt |
| `wjc2821296948/XMRig-Proxy-Dashboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabriziosalmi/limits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Frost-bit-star/stackedge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wikid82/Charon` | GITHUB | IP-Datei 50d alt |
| `Dynamsoft/mrz-scanner-javascript` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nopoz/pfsense-dnscrypt-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a11mut3d/FullMute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flibustier/jwt-online-cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webxtekstudio/hestiacp-toolkit` | GITHUB | IP-Datei 235d alt |
| `AbdelmonemAwad/os-xgs-npu` | GITHUB | Größe: 0 IPs |
| `ruzfi/vulnsuite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iliya-bashrc/SubZer0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkreileder/cf-ips-to-hcloud-fw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sockrockets/sockrocket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Erikgavs/brutecraber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FusionProxies/free-proxy-list` | GITHUB | Proxy-Rohscan: 8.3% Cloudflare-IPs (max. 3%) |
| `grisuno/beacon` | GITHUB | IP-Datei 26d alt |
| `Nox-HQ/nox` | GITHUB | IP-Datei 297d alt |
| `fortinet/ibm-fortigate-terraform-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NycolazSec/tcpcat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loky-rt/linux-bof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MiyanoShihoo/camty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miguelangel-nubla/ipv6ddns` | GITHUB | Größe: 0 IPs |
| `DejavuMoe/warpsocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xVyper/Mihra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DerKezorm/nexpaper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `archetech/archon` | GITHUB | Größe: 0 IPs |
| `agentnameservice/agent-trust-discovery` | GITHUB | IP-Datei 146d alt |
| `posocap/theVault-Darknet-Market` | GITHUB | Größe: 0 IPs |
| `TEAMBCS/AUTH-NEXUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telesphera/flowsphera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `little-XI-ZHUO/BigRiceScan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pouriyajamshidi/oxipot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arillso/ansible.system` | GITHUB | Größe: 0 IPs |
| `SalamoneJack/NetLedger` | GITHUB | IP-Datei 36d alt |
| `tgmtproxy/mtproxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `officialputuid/KangProxy` | GITHUB | Proxy-Spiegel: 99.7% schon bekannt (max. 95%) |
| `lidless-labs/maltego-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hugobatista/kuma-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1276486/ZERO-X-PoJia-Evasion-Shellcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfazioli/netfox-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-mcp` | GITHUB | Größe: 0 IPs |
| `Pranith-Jain/dfir-threat-intel-platform` | GITHUB | Overlap zu gering: 0.7% |
| `kasuncsb/Live-Malware-DB` | GITHUB | Größe: 0 IPs |
| `exe-cut3/gcp-permissions-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vflame6/bruter` | GITHUB | IP-Datei 358d alt |
| `KKingZero/ARK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TeamDignitas/dignitas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pie-with-jam/PulseProxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tedilabs/terraform-aws-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sattyamjjain/agent-audit-kit` | GITHUB | Größe: 0 IPs |
| `tikoci/quickchr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3vhex/Sentora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gary23w/sentinels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cvdoancyber/zt-trust-framework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Baniur/Writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MojiWasp/WordgenMoji` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vsxsentry/vsxsentry.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricardojoserf/botnet-ssh-control` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucas-albers-lz4/fwlive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joeavanzato/recent_c2_infrastructure` | GITHUB | Overlap zu gering: 0.2% |
| `astroicers/Athena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BestBcz/SteamWatcherX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RioMMO/ProxyFree` | GITHUB | Proxy-Rohscan: 12.8% Cloudflare-IPs (max. 3%) |
| `CERT-Polska/karton-archive-extractor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RitualDev-Lab/AgentShield` | GITHUB | IP-Datei 29d alt |
| `Kikobeats/abusive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajcyberdefense/cowrie-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rakeshrm/osquery-defender-extension` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meSingh/polinrider-scanner` | GITHUB | IP-Datei 56d alt |
| `ariamis/opnsense-themes` | GITHUB | Größe: 0 IPs |
| `jkerai1/DMARC-WallOfShame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dankezo/antiRea` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freesdn/freesdn` | GITHUB | IP-Datei 188d alt |
| `boode-hub/4NTL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quidli/connect-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyprai/vyql` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krahlos/matrix-webhook-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myguard-labs/nginx-error-abuse-module` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VajraSecurity/vajra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agit8or1/m0nitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HACKER2025998/cvedeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Snuffy2/aiopnsense` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JUWEL-CHAT-BOT/BD-BOT-TEAM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inkwall-dev/inkwall` | GITHUB | IP-Datei 22d alt |
| `Jam0k/Ransomware-Intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alonsoir/argus` | GITHUB | IP-Datei 193d alt |
| `lidless-labs/soc-stack` | GITHUB | Größe: 0 IPs |
| `Am0rphous/Bash` | GITHUB | IP-Datei 1294d alt |
| `CatEacc/vps-linux-tuning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kci-lnk/Go-Reauth-Proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GeiserX/statix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmahmud/proxies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JBlond/dnsblacklist` | GITHUB | IP-Datei 78d alt |
| `zts10086/kmf-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3inker/v2ray-subscription` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defensia/agent` | GITHUB | Größe: 0 IPs |
| `rpavlyuk/miktotik-block-login-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iihao/devcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricardocasares/next-https` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hett-patell/ShardLure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShmalexM/Vigil-at-Home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eiler2005/ghostroute` | GITHUB | Größe: 0 IPs |
| `peerhub-org/peerhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fosterchild1/Cryptographer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ebpfsentinel/ebpfsentinel` | GITHUB | Größe: 0 IPs |
| `modem7/crowdsec-troubleshooter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RamadhanAmizudin/python-icap-yara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `detuxsandbox/detux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tencent/HaboMalHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BinaryAnalysisPlatform/bap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keithjjones/visualize_logs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rurik/Java_IDX_Parser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KoreLogicSecurity/mastiff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomchop/unxor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swwwolf/wdbgark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pwnlandia/mhn` | GITHUB | IP-Datei 4576d alt |
| `fireeye/flare-vm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aquynh/capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JamesHabben/evolve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmu-sei/pharos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Defense-Cyber-Crime-Center/DC3-MWCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OMENScan/AChoir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sooshie/packerid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sketchymoose/TotalRecall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rieck/malheur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hempnall/broyara` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cisco-Talos/pyrebox` | GITHUB | IP-Datei 3365d alt |
| `F-Secure/see` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hugsy/codebro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sleuthkit/scalpel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gurnec/HashCheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kpcyrd/sn0int` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `finos/perspective` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `narkopolo/fb_friend_list_scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XD-MHLOO/Osintgraph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KatrielMoses/MailAccess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aydinnyunus/exiflooter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Moresyl/metaclean` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hmaverickadams/DeHashed-API-Tool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OSINTI4L/cupidcr4wl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3nock/SpiderSuite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:phishdestroy/medium-archive-phishdestroy` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gitlab:verdettoqr/link-safety-list` | GITLAB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andriyze/shakerscan` | GITHUB | Größe: 0 IPs |
| `soenneker/soenneker.cloudflare.clamav.openapiclientutil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Vanguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abolfazl-bagheri/Lbank_Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ticoteam/tico` | GITHUB | Größe: 0 IPs |
| `Fuyuki0/unlimitedpipe-feeds` | GITHUB | Größe: 0 IPs |
| `d6falcon/breach-wire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yenvys/LysiaWa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pagyew/pokemon-card-scanner-local` | GITHUB | Größe: 0 IPs |
| `jtmasters3/nfl-news-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HammerTime19/intel60` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oenrico/mikrotik-blacklist` | GITHUB | Größe: 12 IPs |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,138 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,065 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 825 | 6.2% | 60 | 2026-07-04 |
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
| `claudiusdecimius_threatfox` | GITHUB | 49,027 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,367 | 84.4% | 0 | 2026-09-25 |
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
| `gennadii75_sml_network_v2` | GITHUB | 347 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |
| `akedasbt_ioc` | GITHUB | 39,264 | 8.0% | 0 | 2026-12-06 |
| `mead_informatica_ioc` | GITHUB | 53,809 | 37.4% | 0 | 2026-12-06 |
| `journeyover_ip_blacklists_projecthoneypot_blacklist_ip` | GITHUB | 49 | 20.4% | 0 | 2026-12-06 |
| `reportedip_reportedip_blacklist` | GITHUB | 9,127 | 88.2% | 0 | 2026-12-06 |
| `tastydoorian_amazonbot_edl` | GITHUB | 1,293 | 33.4% | 0 | 2026-12-06 |
| `zenmorro_scanner_list` | GITHUB | 3,037 | 33.3% | 0 | 2026-12-06 |
| `arnsec_cti_feed_black_list` | GITHUB | 387,542 | 46.5% | 0 | 2026-12-06 |
| `bancodebogotaint_blacklist` | GITHUB | 35,753 | 6.5% | 0 | 2026-12-06 |
| `tuckernet_blocklists_tor_ip` | GITHUB | 11,406 | 9.8% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet` | GITHUB | 200 | 72.5% | 0 | 2026-12-06 |
| `assisnet_solucoes_ips_suspeitos_assisnet_botnet_list_assisnet` | GITHUB | 141 | 34.8% | 0 | 2026-12-06 |
| `rohan1252030019_netizen_ram_antivirus` | GITHUB | 100 | 76.0% | 0 | 2026-12-06 |
| `adriyansyah_mf_threat_intel` | GITHUB | 3,882 | 2.0% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 09:26 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 5.9 min |
| GitHub Fresh Discovery | 2.2 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 4.8 min |
| Code-Treffer | 0.3 min |
| Kandidaten bewerten | 4.3 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,384 |
| 3-Vorfilter | 6,104 |
| 4-Pruefplatz | 4,276 |
| 5-Bewertung | 539 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 314 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 248 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 136 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 128 |
| 1-Suche | Ausschluss-Stichwort 'adguard' | 110 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 64 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 3,333 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,393 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 824 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 191 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 152 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 77 |
| 4-Pruefplatz | kein Pruefplatz (Zeit-/Budgetgrenze) | 4,276 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 329 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 105 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 52 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 23 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 5 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 5 |