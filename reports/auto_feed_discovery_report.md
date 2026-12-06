# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-06 20:47 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 8 |
| Kandidaten gesamt | **12274** |
| davon GitHub (Topics+Code) | **12075** |
| davon GitLab | **199** |
| davon Awesome-Lists | **2434** |
| Tools/Libraries vor Eval gefiltert | **639** |
| davon Hard-Reject (awesome-Liste etc.) | **191** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **6117** |
| Vorfilter: DI-/IoC-Bibliotheken | **7** |
| EVAL-Kandidaten (nach Stratifizierung) | **1137** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1122** |
| davon angenommene Repositories | **3** |
| davon abgelehnte Repositories | **1119** |
| Neu angenommene Feed-Dateien | **2** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **127** |
| Abgelehnte Repositories (dieser Run) | **1119** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **129** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182961** |
| SQLite-Refresh-Cache-Hits | **115/127** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **491** |
| Repo zu alt (>30d) | **482** |
| IP-Datei veraltet (>21d, Proxy >5d) | **87** |
| Falsche Größe (<30 / >2,000,000 IPs) | **57** |
| Overlap mit HQ-Feeds zu gering (<20%) | **2** |
| Sonstige | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `clownstein_how_to_help_protect_against_ai_assisted_attacks` | 3,170 | 14 % | 0.0 % | 5 T | 2,497 | – | ❌ Overlap 14 % < 55 %; Datei 5 Tage alt |
| `pourih_pfs_servers_list` | 1,080 | 5 % | 0.5 % | 0 T | 806 | – | ❌ Overlap 5 % < 55 %; FP 0.5 % |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `pourih_pfs_servers_list` | [pourih/pfs-servers-list](https://github.com/pourih/pfs-servers-list) | GITHUB | 1,080 | 4.9% | 0.5% | 10 | 🆕 NEU |
| `clownstein_how_to_help_protect_against_ai_assisted_attacks` | [Clownstein/How-To-Help-Protect-Against-AI-Assisted-Attacks](https://github.com/Clownstein/How-To-Help-Protect-Against-AI-Assisted-Attacks) | GITHUB | 3,170 | 13.6% | 0.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sushink70/sde-notes` | GITHUB | IP-Datei 241d alt |
| `Darknode-Official/darknode-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fourjuaneight/wiki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lsszz2100/VibeHacking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bomonike/bomonike.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `topcheer/ggid` | GITHUB | IP-Datei 136d alt |
| `ninedter/pcap-hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stanislav-web/OpenDoor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahadbhuiya/cnsl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tekush1/narayanastra` | GITHUB | Größe: 24 IPs |
| `Avi-222005/Cybershield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Obfinityy/Dark-Matter` | GITHUB | IP-Datei 30d alt |
| `praetorian-inc/julius` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bountyyfi/lonkero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uwaserver/uwas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `homeall/caddy-reverse-proxy-cloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eldarshiraliyev/BugScanner` | GITHUB | Zu alt: 81d |
| `BeeHiveSafety/CloudflareToAbuseIPDB` | GITHUB | Zu alt: 561d |
| `AarambhDevHub/pingora-waf` | GITHUB | Zu alt: 358d |
| `bitslip6/bitfire` | GITHUB | Zu alt: 1346d |
| `SimpleHomelab/Deployrr` | GITHUB | IP-Datei 243d alt |
| `opnsense/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rknightion/opnsense2otel` | GITHUB | Größe: 0 IPs |
| `KaiOppi/os-abuseipdb` | GITHUB | Zu alt: 49d |
| `alokdhir/os-loupe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `optimusprime-nn/opnsense-IDS-Monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybershujin/CTIinaBox` | GITHUB | Zu alt: 114d |
| `zhangqi444/open-forge` | GITHUB | Zu alt: 186d |
| `Tashima-Tarsh/Disha6.6` | GITHUB | IP-Datei 41d alt |
| `dmauser/network-desk` | GITHUB | Zu alt: 39d |
| `CanuteTheGreat/patronus` | GITHUB | Größe: 0 IPs |
| `Sadikn7i/OPNsense-configuration` | GITHUB | Zu alt: 59d |
| `tobydoig/opnsense-gowiththeflow` | GITHUB | Zu alt: 65d |
| `gbanyan/personal-blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elf-express/mcp-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brianbaggs35/AresGate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MVladislav/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gntech-dev/gntech-blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `decal/werdlists` | GITHUB | Zu alt: 844d |
| `netrunn3r/pytbull-ng` | GITHUB | Zu alt: 2014d |
| `kursadaltan/kemalwaf` | GITHUB | Zu alt: 311d |
| `Zstaigah/HIDS` | GITHUB | Zu alt: 384d |
| `zoobean/heroku-buildpack-caddy` | GITHUB | Zu alt: 102d |
| `AkshPatel14/Log-Analyzer` | GITHUB | Zu alt: 158d |
| `FaustoRosado/aws-lab` | GITHUB | Zu alt: 435d |
| `LangerSword/netsieve` | GITHUB | IP-Datei 224d alt |
| `Vaibhavasri2005/college-network-security-idps` | GITHUB | Zu alt: 339d |
| `Abhracodec/Tools` | GITHUB | Zu alt: 258d |
| `munisp/farmer-data-collection` | GITHUB | Zu alt: 125d |
| `kunw4r/LLM_NIDS` | GITHUB | Zu alt: 230d |
| `johnhogan5/cybersecurity-projects` | GITHUB | Zu alt: 737d |
| `popcar2/BadWebsiteBlocklist` | GITHUB | Größe: 0 IPs |
| `hacked-coding/Java_Project` | GITHUB | Größe: 0 IPs |
| `Verguldebarman/custom_ip_blacklist` | GITHUB | Größe: 19 IPs |
| `ChristianF88/flokbn` | GITHUB | IP-Datei 375d alt |
| `jayachandirantv-tech/smart-network-traffic-analyzer` | GITHUB | Zu alt: 154d |
| `Bensaad-Yessine/NetGuard-IDS` | GITHUB | Zu alt: 265d |
| `jakub3137/Email-Phishing-Analyser` | GITHUB | Zu alt: 277d |
| `DPUSEC/DPUSEC-URL-Checker-Browser-Extension` | GITHUB | Zu alt: 550d |
| `TMK-v/Automated-Threat-Detection-and-Log-Analysis-with-Bash-project-` | GITHUB | Zu alt: 567d |
| `Bradford1040/aur-blacklist-scanner` | GITHUB | Zu alt: 50d |
| `shiftbloom-studio/open-hallucination-index` | GITHUB | Größe: 0 IPs |
| `zmike/ecef` | GITHUB | Zu alt: 3569d |
| `ali215haider/Automate-Phishing-Detection-System` | GITHUB | Zu alt: 479d |
| `Jess71902/Lightweight-IDS` | GITHUB | Zu alt: 490d |
| `TechnicallyCoded/Discord-AntiPhishingBot-Public` | GITHUB | Zu alt: 1592d |
| `c-chocolate/bachelor_thesis` | GITHUB | Zu alt: 1658d |
| `facusora01/Pi-Hole` | GITHUB | Zu alt: 337d |
| `michredteam/RTbookNotes` | GITHUB | Zu alt: 889d |
| `curtislbyrd/CyberVault` | GITHUB | Zu alt: 268d |
| `saicharanamaraneni18-source/phishing-mail-incident-response` | GITHUB | Zu alt: 182d |
| `shubham7003/Security-Infrastructure-Observability-Platform` | GITHUB | Zu alt: 187d |
| `bitjbullock/SysAdmin` | GITHUB | Zu alt: 201d |
| `servo/servo` | GITHUB | Größe: 0 IPs |
| `ayus1n9/Security-Monitor` | GITHUB | Zu alt: 69d |
| `ankitkumarsh39-sys/email-analyzer-soc-tool` | GITHUB | IP-Datei 198d alt |
| `yuntianze/dmp` | GITHUB | Zu alt: 460d |
| `mittai17/CENTRALIUM` | GITHUB | Zu alt: 59d |
| `paulrouget/servo-embedding-example` | GITHUB | Zu alt: 3191d |
| `OrgoCreative/Live_Cyber_Attack_Feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lile1321/norton-360-security-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pokemon-unbound-de/glyphwerk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mobadawyx4/MetaClean` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mKs2609/casewright` | GITHUB | IP-Datei 11d alt |
| `igor-valente/linux-hardening-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gen0sec/example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtmasters3/nfl-news-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mfkocalar/havadis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dubstep-626/homelab` | GITHUB | Größe: 0 IPs |
| `baaltazar25/feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azitc-ac/exo-smtp-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenDB-Project/ru-blocklist-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pj3018815-rgb/ti-blocklist-de` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vaishnavi2k25/Phishing-URL-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/AAM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Global-X` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Fidelity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Amplify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abolfazl-bagheri/Lbank_Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/iShares` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gghyxxcgg-creator/AITA-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Radema-Labs/radema` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zrgamer/unedit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HiyokoSauna37/honeypot-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `camilorinconjuan544-bot/novix-digital-store` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prepster675/nightshift-showcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yonatan-cyber/CTIP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leojm7jm9-jpg/polymarket-btc-5m-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shakib316/global-cyber-intelligence-command-center` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aaradhya03/clam-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonathanhsong/AOF_IOCs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spinovation/quarkshield-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Es00bac/QindaFirewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbrarHossainHimself/terraform-scanner-comparison` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quantum-Core-Institute-Inc/CBOM-Benchmark` | GITHUB | Größe: 0 IPs |
| `level43git/Zero_Trust_Security_Suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcopoveiro/sentinel-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `destinedai/DESTINEDFX-ANALYZER5` | GITHUB | Größe: 0 IPs |
| `iukea1/easm-replay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Venu-exe/aptsim` | GITHUB | IP-Datei 35d alt |
| `Mezfinance/Tradingbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danahmed160-create/ScamShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vishakha77/Injection-resilient-ai-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freddy-zapata/home-soc-ml` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vladdraghici383/suricata-pfsense.lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chengxiaoyu1119/Yucedu-Vlunhub-Scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cunnie/sslip.io-blocklist` | GITHUB | Overlap zu gering: 0.3% |
| `de-otio/agent-safety-pack` | GITHUB | Zu alt: 42d |
| `geodesicjames/agents-lab` | GITHUB | Größe: 0 IPs |
| `WebBluetoothCG/registries` | GITHUB | Zu alt: 1209d |
| `fabricedesre/servonk` | GITHUB | Zu alt: 2978d |
| `fahad90fa/Anti-Virus` | GITHUB | Zu alt: 54d |
| `mxmgorin/retsurf` | GITHUB | IP-Datei 449d alt |
| `allenai/dolma` | GITHUB | Zu alt: 104d |
| `seia-soto/dns` | GITHUB | Zu alt: 963d |
| `kakarot-dev/dnsink` | GITHUB | Zu alt: 215d |
| `FrancescoPaoloL/lockfile-analyzer` | GITHUB | Zu alt: 161d |
| `Drew7/url-blocklist` | GITHUB | Zu alt: 1391d |
| `1Jamie/project-lotus` | GITHUB | IP-Datei 225d alt |
| `matiaselebi/Secure-DNS` | GITHUB | Zu alt: 104d |
| `RaafatTurki/dots` | GITHUB | Größe: 0 IPs |
| `fx-dev-playground/gecko` | GITHUB | Zu alt: 1425d |
| `chaitanyaBytes/Slipstream` | GITHUB | Zu alt: 189d |
| `paulrouget/servofocus` | GITHUB | Zu alt: 3283d |
| `jschwe/ServoDemo` | GITHUB | Zu alt: 60d |
| `arthurianresolve/blocklists` | GITHUB | Größe: 0 IPs |
| `eugenehp/webbluetooth` | GITHUB | IP-Datei 76d alt |
| `paulrouget/hnbrowser` | GITHUB | Zu alt: 3449d |
| `FWeinb/BleExt` | GITHUB | Zu alt: 43d |
| `Kenneth-Cho-InfoSec/Legacy` | GITHUB | Zu alt: 36d |
| `ryanyxw/llm-decouple` | GITHUB | Zu alt: 437d |
| `thandanh83-sys/OpenMind` | GITHUB | Größe: 0 IPs |
| `Orvaen/chremo` | GITHUB | Zu alt: 65d |
| `Kenneth-Cho-InfoSec/Antares` | GITHUB | IP-Datei 48d alt |
| `natzarich/servo` | GITHUB | Zu alt: 118d |
| `arwunmarona/servo` | GITHUB | Zu alt: 129d |
| `aleleoemnasejg/servo` | GITHUB | Zu alt: 62d |
| `mickeyszabo/servo` | GITHUB | Zu alt: 123d |
| `anthonyniqmm/servo` | GITHUB | Zu alt: 118d |
| `webbeef/webviewer` | GITHUB | Zu alt: 842d |
| `justinmichaud/ion` | GITHUB | Zu alt: 2968d |
| `securesystemslab/pkru-safe-servo` | GITHUB | Zu alt: 1496d |
| `fschutt/servo_gui_test` | GITHUB | Zu alt: 3358d |
| `Baconana-chan/ferro-browser` | GITHUB | Zu alt: 159d |
| `paulrouget/libsimpleservo` | GITHUB | Zu alt: 3351d |
| `karad/my-servo-embedding-example` | GITHUB | Zu alt: 2713d |
| `jsorg71/waterfox_classic_releases` | GITHUB | Zu alt: 1440d |
| `galadran/tor-browser` | GITHUB | Zu alt: 2689d |
| `Anima-OS/Quokka` | GITHUB | Zu alt: 1440d |
| `kinetiknz/gecko` | GITHUB | Zu alt: 2503d |
| `BenEgeIzmirli/mozilla_central_in_c` | GITHUB | Zu alt: 1440d |
| `ekomsSavior/network_ids` | GITHUB | Zu alt: 302d |
| `RekitRex21/Dino_Scan` | GITHUB | Zu alt: 287d |
| `mimibooma/SPECTER` | GITHUB | Zu alt: 89d |
| `HarikaMurali/Intelligent-Network-Packet-Analyzer` | GITHUB | Zu alt: 398d |
| `Eswar19102005/Scam-Radar` | GITHUB | Zu alt: 238d |
| `GOKU1117/auto_upload_to_virustotal` | GITHUB | Zu alt: 1047d |
| `Donte61/firewall` | GITHUB | Zu alt: 489d |
| `Jyot-tipsoc/honeypot-threat-lab` | GITHUB | Zu alt: 171d |
| `Nihalgiri001/Continuous_Monitoring_IDS` | GITHUB | Zu alt: 209d |
| `mashooquealiamur/blocked-ip-list` | GITHUB | Zu alt: 539d |
| `KhaledSaadeh05/SecureMesh-IPS` | GITHUB | Zu alt: 181d |
| `ipanalytics/DNS-Threat-Intelligence-dataset` | GITHUB | IP-Datei 170d alt |
| `DonDon7755/DonRea` | GITHUB | Zu alt: 599d |
| `Juniorpqp/blocklist` | GITHUB | Zu alt: 60d |
| `Dhanushkumarps/Phishing-detector` | GITHUB | Zu alt: 202d |
| `nextgens/Tor` | GITHUB | Zu alt: 3611d |
| `torproject/torspec` | GITHUB | Zu alt: 258d |
| `palevian/70-_MK1` | GITHUB | Zu alt: 118d |
| `securityinabox/siabguide` | GITHUB | Zu alt: 4234d |
| `spurintel/spur-saas-log-enrichment` | GITHUB | Zu alt: 409d |
| `zencefilefendi/zencefil-sentinel-soc` | GITHUB | Zu alt: 311d |
| `SamPlaysKeys/ip_whois_tool` | GITHUB | Zu alt: 559d |
| `gfazzz/kernel-shadows` | GITHUB | IP-Datei 128d alt |
| `PunamTupe77/security` | GITHUB | Zu alt: 734d |
| `ddagunts/dfirewall` | GITHUB | Zu alt: 416d |
| `slimseidl/NetworkSecurity` | GITHUB | Zu alt: 530d |
| `stratosphereips/Slips-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rajlivee/End-point-detection-and-Response-` | GITHUB | Zu alt: 161d |
| `rawdela/Week_5_Project` | GITHUB | Zu alt: 265d |
| `dimaswahyudi7/IoC-Collections` | GITHUB | Zu alt: 549d |
| `rawdela/Week_11_Project` | GITHUB | Zu alt: 234d |
| `praisel-ekpenyong/SOC-Automation-Scripts` | GITHUB | Zu alt: 303d |
| `khushalbhasin4488/sih_finals_2025` | GITHUB | Zu alt: 363d |
| `Ameesha-ui/-Threat-intelligence-aggregator` | GITHUB | Zu alt: 34d |
| `rawdela/Week_10_Project` | GITHUB | Zu alt: 239d |
| `breezesway/Rules_in_AI_IDEs` | GITHUB | Zu alt: 51d |
| `real-horizon02/PhishGuard-AI` | GITHUB | Zu alt: 271d |
| `Ununp3ntium115/AbuseBlacklist` | GITHUB | Zu alt: 45d |
| `naveen-verma18/URL_detector` | GITHUB | Zu alt: 421d |
| `santhosheyzz/Email-Phishing-Analysis` | GITHUB | Zu alt: 557d |
| `gtriggiano/envoy-authorization-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mokshjalalwani-dotcom/ThreatSenseAI` | GITHUB | Zu alt: 40d |
| `Rajjoshi77/ThreatSense-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DanielV819/Frauddetection` | GITHUB | Zu alt: 548d |
| `AbrhamSayd/tezcatlipoca-auth` | GITHUB | Zu alt: 394d |
| `kans/BitBlinder` | GITHUB | Zu alt: 5493d |
| `youssefbouaouina/dfir-threat-hunting-framework` | GITHUB | Zu alt: 106d |
| `Nikhil-H-N/CIDECODE` | GITHUB | Zu alt: 194d |
| `nauman-nomi/Firewall-FrontEnd` | GITHUB | Zu alt: 442d |
| `CuriousMrBear/My-EDL` | GITHUB | Zu alt: 776d |
| `rdp/sensible-cinema` | GITHUB | Zu alt: 1258d |
| `nicedreamzapp/story-forge` | GITHUB | IP-Datei 89d alt |
| `dlants/magenta.nvim` | GITHUB | IP-Datei 122d alt |
| `mercedes-benz/foss` | GITHUB | Zu alt: 58d |
| `DMeyer-FCH/FCH-EDL` | GITHUB | IP-Datei 39d alt |
| `shyche/-` | GITHUB | Zu alt: 1579d |
| `shrimpshiro-monet/kove` | GITHUB | Zu alt: 113d |
| `footprintanalytics/footprint-web` | GITHUB | Zu alt: 229d |
| `tsiradeghyan-creator/my-first-project` | GITHUB | Größe: 0 IPs |
| `MrPikeTLCC/ununblock` | GITHUB | IP-Datei 172d alt |
| `CVasquezroque/whose-evidence-vlm` | GITHUB | Zu alt: 45d |
| `berthoazeyeh/KEGG-DATA` | GITHUB | Zu alt: 966d |
| `Odinidoer/Annotation_GO.KEGG.COG` | GITHUB | Zu alt: 3315d |
| `BekaValentine/c2_wiki_recovery` | GITHUB | Zu alt: 1509d |
| `maxritter/impfbot` | GITHUB | Zu alt: 1799d |
| `seapagan/lice2` | GITHUB | IP-Datei 825d alt |
| `lich-wang/tb710fu-hyperos` | GITHUB | Größe: 0 IPs |
| `cdefend25/edltext` | GITHUB | Zu alt: 113d |
| `DeepEyes-AI/bi-metabase` | GITHUB | Zu alt: 835d |
| `OmOmofonmwan/jpms-deps-poc` | GITHUB | Zu alt: 878d |
| `yoofa/ave_third_party` | GITHUB | IP-Datei 707d alt |
| `nicoladenisco/Nik-Torque-5.1` | GITHUB | Zu alt: 743d |
| `SamuelYueYu/QO-BRA_1.0` | GITHUB | Zu alt: 165d |
| `OPUM-LABS/OPUM-Browser` | GITHUB | Größe: 0 IPs |
| `abearknowshow/mr-bear-steam` | GITHUB | Zu alt: 44d |
| `zhaohuabing/winery` | GITHUB | Zu alt: 1175d |
| `Cosylab/webca` | GITHUB | Zu alt: 2938d |
| `Patrick-Kelley/ARTEX-NSM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `initconf/misp_intel` | GITHUB | Zu alt: 284d |
| `DAYceng/elk4spark` | GITHUB | Zu alt: 1248d |
| `24520871/NT204-IDPS` | GITHUB | Größe: 0 IPs |
| `wuguobeijing/StratosphereLinuxIPS-dev` | GITHUB | Zu alt: 1279d |
| `migilabs/M-Eyes` | GITHUB | Zu alt: 60d |
| `ervindaprtma/ervindaprtma.github.io` | GITHUB | Zu alt: 210d |
| `ysfulu/Usom-Balcklist-Sc` | GITHUB | Zu alt: 185d |
| `helsecert/blocklist` | GITHUB | Zu alt: 54d |
| `blackhook/nessus-plugins` | GITHUB | Zu alt: 1240d |
| `transit-community/transit` | GITHUB | IP-Datei 47d alt |
| `despacito420/The-Feed` | GITHUB | Zu alt: 332d |
| `InfoSecJay/ai-for-detection-engineering` | GITHUB | Zu alt: 81d |
| `phil-harmoniq/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnbr0phy/driving-test-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cleverg0d/threat-feeds` | GITHUB | IP-Datei 514d alt |
| `sanderzegers/fortianalyzer-dataset-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexlinos/threat-feed-me` | GITHUB | Größe: 0 IPs |
| `KevinGuenay/fortigate-baseline` | GITHUB | Zu alt: 198d |
| `40xperts/external-threat-feeds` | GITHUB | Zu alt: 417d |
| `quack7878/Veille_Techno_H25` | GITHUB | Zu alt: 542d |
| `Local-Hecatron-BCH/IVRLogs` | GITHUB | Zu alt: 824d |
| `abrhim1/malicious-ip` | GITHUB | Zu alt: 533d |
| `malek-annabi/misp-to-fortigate-ebl` | GITHUB | Zu alt: 529d |
| `emberstack/threat-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoeRu/federloom` | GITHUB | IP-Datei 152d alt |
| `mr-rizwan-syed/chomtesh` | GITHUB | Zu alt: 278d |
| `amitambekar510/Malicious-Hash-Threat-List` | GITHUB | Zu alt: 62d |
| `jkerai1/SoftwareCertificates` | GITHUB | IP-Datei 793d alt |
| `GhostKellz/fortigate` | GITHUB | Zu alt: 79d |
| `mustafacagricaliskan/EDL` | GITHUB | Zu alt: 139d |
| `Nyx-Sentinel/threatintel-daily` | GITHUB | Zu alt: 200d |
| `valkyrianlabs/forti-api` | GITHUB | IP-Datei 53d alt |
| `kj299/threat-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BassilekinJean/Configuration-Inter-VLANS-avec-Fortigate-` | GITHUB | Zu alt: 596d |
| `icloolg/Cyber_Machine_Solutions` | GITHUB | Zu alt: 724d |
| `mhmmtctnn/EDL` | GITHUB | Zu alt: 163d |
| `valkyrianlabs/forti-hole` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kboykov/Threatkill` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `swayamiitb/D3coy_Odysssey` | GITHUB | Zu alt: 34d |
| `spatiumnorth/spatiumddi` | GITHUB | Größe: 2 IPs |
| `DASD-Panthers/Fortigate-Threat-Feeds` | GITHUB | Zu alt: 33d |
| `raappo/threat_intel_summarizer` | GITHUB | Zu alt: 92d |
| `MajorAutomation/firewalla-threat-feeds` | GITHUB | Zu alt: 194d |
| `fortinet/aws-lambda-guardduty-v2` | GITHUB | Zu alt: 389d |
| `domis-corp/huntershield` | GITHUB | Zu alt: 460d |
| `peterreyess123/fortigate7.6-chapter-key-takeaways` | GITHUB | Zu alt: 544d |
| `yuvalg72/Cyber_Security-Blocklist-Compilation` | GITHUB | Zu alt: 467d |
| `multani/gcp-changelog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Masriyan/CTI-Product-Assesment-Matrix` | GITHUB | Zu alt: 347d |
| `ETAAcademy/ETAAcademy-Audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zermus/php-banlist` | GITHUB | Zu alt: 79d |
| `chrivand/twitter_search_threatresponse` | GITHUB | Zu alt: 1459d |
| `mariummajid12/cybersecurity-portfolio` | GITHUB | Zu alt: 249d |
| `rry0ku/networking-from-scratch` | GITHUB | Zu alt: 160d |
| `DXC-0/soc-ressources` | GITHUB | Zu alt: 237d |
| `miketigerblue/tiger2go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MattBlack85/goscanner` | GITHUB | Zu alt: 3596d |
| `Avanderheyde/vibeleaderboard-skill` | GITHUB | Zu alt: 49d |
| `sivolko/Threat-intel-dashbaord` | GITHUB | Zu alt: 212d |
| `opencir/Opencir-Threat-Intelligence-IOCs` | GITHUB | Overlap zu gering: 3.0% |
| `iklobato/PythonRequestTor` | GITHUB | Zu alt: 1397d |
| `deveduar/deveduar.github.io` | GITHUB | Zu alt: 246d |
| `naanprofit/sigint-pi` | GITHUB | Zu alt: 240d |
| `anshnt/security` | GITHUB | Zu alt: 49d |
| `insightglacier/Dictionary-Of-Pentesting` | GITHUB | Zu alt: 1234d |
| `nettitude/PoshC2_Old` | GITHUB | Zu alt: 2582d |
| `crowdsecurity/cs-blocklist-mirror` | GITHUB | Zu alt: 313d |
| `chrisintheshell/juniper-srx-session-analyzer` | GITHUB | Zu alt: 330d |
| `VahidTa/firewall_migration_tool` | GITHUB | Zu alt: 50d |
| `openwrt/packages` | GITHUB | IP-Datei 969d alt |
| `isms-core-project/isms-core-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lienol/openwrt-packages` | GITHUB | IP-Datei 969d alt |
| `GChristensen/enso-portable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HackTricks-wiki/hacktricks-cloud` | GITHUB | IP-Datei 44d alt |
| `zjshen14/agy-hq` | GITHUB | Größe: 0 IPs |
| `Basistiy/openstick-installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ramimac/aws-customer-security-incidents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naev/naev` | GITHUB | IP-Datei 144d alt |
| `abdoufermat5/unix-and-linux-sysadmin-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidalonsod/Dalonso-Security-Repo` | GITHUB | IP-Datei 228d alt |
| `forefy/reburp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DigiAi74/tiktok-accounts-creator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Easyere/cubacadabra-wasm-runtime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hercigs/sandbox-forge-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShinMegamiBoson/lookatmyquant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `analysis-tools-dev/static-analysis` | GITHUB | IP-Datei 1300d alt |
| `BigBodyCobain/Shadowbroker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Forescout/eyeExtend-Connect` | GITHUB | IP-Datei 172d alt |
| `terratags/terratags` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pulumi/pulumi-azure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pulumi/pulumi-azure-native` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tyaoo/picker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oracle/mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-Cyber-Instructor-Community/Cybersecurity-Engineer-Handbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AgriciDaniel/claude-seo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HackTricks-wiki/hacktricks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anonaddy/anonaddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TerminalSkills/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kubescape/regolibrary` | GITHUB | IP-Datei 915d alt |
| `GRCEngClub/claude-grc-engineering` | GITHUB | Größe: 0 IPs |
| `ice-wzl/Hacknetics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anonaddy/addy.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xDarkMatter/claude-mods` | GITHUB | IP-Datei 61d alt |
| `bonfy/github-trending` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gizra/drupal-starter` | GITHUB | IP-Datei 198d alt |
| `henson/Scraper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavlof01/jslab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elastic/integrations` | GITHUB | IP-Datei 110d alt |
| `ashishb/osx-and-ios-security-awesome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `microsoft/OpenAIWorkshop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `demisto/content-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nordstjernen-web/southstar-browser` | GITHUB | IP-Datei 30d alt |
| `Azure/Industrial-IoT` | GITHUB | IP-Datei 901d alt |
| `villadalmine/study-cybercirujas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OWASP/AISVS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fwerkor/CapOS` | GITHUB | IP-Datei 261d alt |
| `Muneer320/klicky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jared-woodruff/TA-Reborn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MotaviaWorks/PSIVRecomp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tedneward/Research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhijithvijayan/opendash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `veldra-opensource/veldra-mesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaronphifer/triagewall` | GITHUB | IP-Datei 197d alt |
| `cyfinoid/3ptracer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AfterPacket/war-room` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UIBC/uibc-core` | GITHUB | Größe: 0 IPs |
| `bnema/gordon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Enntity/sparkqwen` | GITHUB | IP-Datei 50d alt |
| `rustfs/auto-testing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cerb/cerb.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tarrant64/abct` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ankaboot-source/wikiadviser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `currentai-org/alpha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZenoWangzy/zenoforge` | GITHUB | Größe: 0 IPs |
| `Montimage/ai4soar` | GITHUB | IP-Datei 123d alt |
| `ankaboot-source/boucle` | GITHUB | Größe: 0 IPs |
| `ParleyDev/parley` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChiefGyk3D/Reach-Around` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrRolid/Rolidium` | GITHUB | Größe: 0 IPs |
| `dees91/posato` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `changweihua/changweihua.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flippingascend/PS5-Firmware-14.00-23-WebKit-Notes` | GITHUB | Größe: 0 IPs |
| `ankaboot-source/boucle.dev` | GITHUB | IP-Datei 101d alt |
| `LaurensDeV/KSArmory` | GITHUB | IP-Datei 28d alt |
| `SuperCowPowers/zat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arkime/arkime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hasherezade/hollows_hunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `slackhq/go-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/botsv3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kolide/fleet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmpireProject/Empire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jandre/brosquery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brexhq/substation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ntop/ntopng` | GITHUB | IP-Datei 1061d alt |
| `salesforce/jarm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SuperCowPowers/data_hacking` | GITHUB | IP-Datei 4573d alt |
| `hunters-forge/OSSEM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PowerShellMafia/PowerSploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4D31/deception-as-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brimsec/brim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/botsv2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `op7ic/BlueTeam.Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bro/bro-osquery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tenzir/vast` | GITHUB | Größe: 0 IPs |
| `beahunt3r/Windows-Hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endgameinc/eql` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rapid7/recog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splunk/botsv1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThreatHuntingProject/ThreatHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corelight/zeek2es` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `draios/sysdig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clong/DetectionLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `endgameinc/eqllib` | GITHUB | IP-Datei 2690d alt |
| `A3sal0n/CyberThreatHunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `microsoft/msticpy` | GITHUB | IP-Datei 324d alt |
| `salesforce/ja3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sysinternals/ProcMon-for-Linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SentenciaSQL/MarkovCalculator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viditpawar/fantasy_premier_league` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuenjacky64-hub/utiltools_api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Unborne-Fetus/Crackshot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctsquire/uk-post-quantum-readiness-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drslid/UPrint_U8_36368_WiFi_Spooler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `israr-codes/ScamShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `athoune/perquisition` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stella112/tendr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anishgoyal0603/ulterior` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vipxpert/Terminal-Only` | GITHUB | Größe: 0 IPs |
| `ai-ecoverse/slicc-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kodie4004-coder/grok-desk-paper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simba-pixl/secret_key_lab_v5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lmmx/mibz2` | GITHUB | Größe: 0 IPs |
| `Swarneil1905/RoleCrew-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lana-pu/rapid-medical` | GITHUB | Größe: 0 IPs |
| `aspauldingcode/SystemSettings2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lirunki/swarm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prithvi100x/pablo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityamehta98/Job-Buddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MarioL-Tech/fuel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hiago-lc/jarvisGPT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solariun/TUIRadio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jesh-27-ghost/Vibe-Check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `do00mer/copix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `budomax14/Wayfarer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mwaseemUC/wikiwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NubsCarson/loomsday` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `palcikia-crypto/polymarket-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuggenM/datakilnworks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nichevo/Forge` | GITHUB | Größe: 0 IPs |
| `MarkVaughn/eotha-meta-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mccleod1290/fupp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SAMIRCDDD/KUBIK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fioer9fjs/AIIM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nick198922/MCP` | GITHUB | Größe: 0 IPs |
| `barberberkut/barberberkut.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Flo234457/My-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LuminaryHype/Luminary-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spectrallogic/ChessAnime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dannyp-dev/internship-job-watcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OPX-Aminul/opx-oss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `operations-ivy/brick-cicd-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stevenoctopus/scapewatch-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dbabi/agentbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cevoka/Claude-BugHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kavopdf/app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YiYang567/Restaurant-Online-Reservation-System-G13` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gb369rtl/cited-answers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaranguha/fantasy-rooting-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tokencraftdata/finbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eliian3009/Gaia-os-tv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `obssa/ledgerly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xcr-org/xcr-core` | GITHUB | Größe: 0 IPs |
| `Bleiglanz/ghostframe` | GITHUB | Größe: 0 IPs |
| `gholameymojtaba-lab/toobit-signal-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saschagrunert/skydemon-connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeekshaSinghBisht/mbse-mas-grid-defender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bombk1nKPI/lab4-java-im44-hrinenko` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhope-ops/archimedes_lever` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raxcode1/Tantalus-Pardon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhijohal09/home-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zunayedul2005/nss-yr3-eportfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marvduck/SMART_ATTENDANCE_SYSTEM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxim91136/nosinglepoint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexwangdev/what-make-me-sick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `e-pylypenko/sequence-inspector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igbaskin/cmf-qsar` | GITHUB | IP-Datei 22d alt |
| `aymeris/nebula-os` | GITHUB | Größe: 0 IPs |
| `apettey/tripwire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MattGrundy/leadkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tanmay-Mhatre/rawjobs-directory` | GITHUB | IP-Datei 52d alt |
| `the-whiz84/hardening-linux-servers-labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lantongxue/php-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RICKYLER/conslab` | GITHUB | Größe: 0 IPs |
| `RaelAles/BTC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Miomio989/ibt-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `David-Cabeza/OpenCovers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schmalle/secman_web_check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `splieth/whisper-sidecar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ethanrxla/bible-terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chan2-create/GSUhub-FDRaMMS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `weilongcl/GateD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tungnguyenlam/tinycut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phassle/multi-code-review` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `modularizer/gopher-slingshot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BRAINmemory-ox/brain-models` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sgarbii/secmentor-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZacharieMenetrier/lucarne` | GITHUB | Größe: 0 IPs |
| `AbsoluteXYZero/DNSZeroList` | GITHUB | IP-Datei 169d alt |
| `Shashaness/project-tango-charlie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshlf/pnp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akuvvet/wwok` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theyappie/yappie-pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shynlee04/opencode-session-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LocoSecurity/PawlObfuscator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alienthrone/sing-box-rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a0m6hbm9/test3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mohamedadel2008/soony` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/kev-gap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AleRoe/ha-global-connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HedgehogRidingAnOwl/no-fly-zone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `delanora/obsyrium-store` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArnaB170/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmorris35/ca-rehearsal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darknight11ish/Epic-Jarvis` | GITHUB | IP-Datei 61d alt |
| `Surabhisaste22/brewster-construction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lightwebinc/bstack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChiefYasser/badger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gamora35/nova-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xusan-077/maktab365-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `midoelhawy/onvif-node-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nubi305/Amika-Watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suyoung1222/UmassLidar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karpfish2/ct07` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aithundersam-ui/SNPNCA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uvite64/dotfiles` | GITHUB | Größe: 0 IPs |
| `Anne117/ai-english-c1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Priyanshu-Kesharwani/video-telemetry-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Onoiro/sportmemo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `l1m00ns/CloudWare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aniketabhangpatil/aniket_portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neilhutabarat/lifegame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kouassitimothe-gif/GAZ-A-DOMICILE-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `braymix/pellewallet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s2000591/pum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhayanithi-svaromance/dhayanithi-svaromance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mariov98/my-handball` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apriliaferdian-lab/April-Mirda-Wedding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AKrishnaK05/ValetIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ClearGla88/ClearGlass-Institute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EIWOUP/EIWOUP-PRODUCT-SITE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `autarkenterprises/takedowns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `almatanjin/huurbaken` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Northwind-Cipher/bastion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sivakumarelango10-art/Nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ordavid-s/wifi-jammer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gullanishravani1-sudo/MailTraceEnterprise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evanwongyf/projecthypeman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brikerr/brikerr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Schtumpfnagel/officialpost-news-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devilking7x/rozgarraksha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `optio/JustChess` | GITHUB | IP-Datei 22d alt |
| `funkatron/empirata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eamax-code/provenance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebastienborne42/leastproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `forestfission/agabai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Domiff/todo-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RUDRANSHU11/ai-voice-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebastienborne42/stackguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SoraStr/ModelPrism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mystery2099/courseboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/linkedsee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Equalsmc2/FightTab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eonhive/toxiply` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elvisteg/carebrief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheForgetfulDev/channelbin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Keev003/nr5-studios` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gabrielbasoli/network-traffic-analysis-wireshark` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `primecrew/Organimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abdulroqeeb19/astraea` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shipbastion/shipbastion-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emii31/Sora` | GITHUB | Größe: 0 IPs |
| `robbiemu/sufficient-work` | GITHUB | Größe: 0 IPs |
| `readysetcomedy-prog/esosave` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skayyyone/pqgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `precogly/precogly-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NareshMaddela021/NM7` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GuruprakashMP/piano-practice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Apihpih96/kantoi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vexrime-gif/mitv-4s-43-android11` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PatrickLaabs/DungeonQuestGuide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CROWInnovations/SecurePC` | GITHUB | IP-Datei 24d alt |
| `ruffo011/Detour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `The-x-35/glyf-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `menna-meligy/control-eval-cross-session` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karpfish2/ct07-keymagisk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benxy031/Gap_miner_v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lmalta/LabPilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YBStolker/swarm-factory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `New-Alex/ad-build-log` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bermudd95/soc-seceng-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nhlakaniphomazibuko63-gif/backend-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `badawycs26/Akhivex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajsaliba/Wildfire-Multi-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HillaryIkhais/Slew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danil-mokoena/FatePilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afterburn25/Adult_Core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nefocp/nefo` | GITHUB | Größe: 0 IPs |
| `vgade267736/capexempt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmuniz570/enterprise-fleet-management-showcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jer-Power1/Mobile-Game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitchellchristina0383/solo-9d0ff4cb-cf103134-eb43-40cb-b14a-6f6735e24aa2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7bgsbm749g-boop/akdbx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmoscote10/carla-fisioterapia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Inf-Network/EscapeFromCraftov` | GITHUB | Größe: 0 IPs |
| `dummycodertech/marketplace-retention-experiment-design` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iukea1/iukea1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tjdawgy/Extinction-Event` | GITHUB | Größe: 0 IPs |
| `htmlfarmer/xyzo.org` | GITHUB | IP-Datei 22d alt |
| `imharshkumargupta/seoaudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `utkarshluthra/floremhospital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jfournier555/belay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pelakom/ci-cd-health-run` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YMKTEAM/WKOSX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nathano11/helix` | GITHUB | Größe: 0 IPs |
| `X-Delta-Core/xdc-dash.server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MyckasP/agent-permit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `choicertipsy-20916/Graveyard-Keeper-2-Ready` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuckjudgment-17/Gods-Death-Reapers-Prototype-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rainer-tammer/decode_cer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shadowtrap1/CubeHarbor` | GITHUB | Größe: 0 IPs |
| `eetu/luoto` | GITHUB | IP-Datei 32d alt |
| `BhaanuG/Academic-Registration-Portal-Y23` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thenkei/putrid-swarm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hslee16/klatch` | GITHUB | Größe: 0 IPs |
| `Sergel1/dispolays` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rginx-io/releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryanetalkar/hercycle-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `annoris/velora-studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ours-labs/tracker-v2-c2pa-evidence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jogiken/akebono` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leitheon/Age-of-War` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aniketyadav20/Restaurant_Saas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kalyan-Deva/paper-trail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunxu/discavium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tcmak/veriObjC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProjectRubyRing/JMeter_Metrics_Container_Script_N_C_N_G_N_C` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umarshahzad-dev/internship-management-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndroidEnthusiast/Wishlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbezpalov/mosdns-pve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Radiokot/aoc-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Edebo/Chessnexa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `king-pro1/Im-abhinav` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pratiikpy/lingxi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nkomons/ECE50877` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hirushasuhan/Project-HUGUR` | GITHUB | IP-Datei 39d alt |
| `ZouCherif/SOC-Engineering-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoBoneZ/riskgate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitcoinresearchkit/stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARIJIT-off/DRIFT_LOCK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krimdomu/repositorio-k8s-operator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProDataMan/CAREN-Act` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rjdunlap/neo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vaevyrr/sanctioned-suicide-osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m-yusufuysal/x402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `venkatesanps/top30ongithub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vsntll/ground-station-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NemoN/Tunerfenster` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `childish-sambino/floorfit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrmoss/btf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kianibound/only-finished-series` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgunnarssonsl/Strategygamething` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sajibsarker-1104003/huurbaken` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mr-Hacker-2/Viora-auth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xavierScript/owoda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaushalkrishnax/flexiyo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-artifacts-ai/open-artifacts-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RaveAgainstTheMachine/splitch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lukasylilli/vox` | GITHUB | Größe: 0 IPs |
| `tcpearce/brain-mesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Antonios-Samarani/Projet-Python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Syntren/runeforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yossefali55555555-droid/Wasla` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phash/protrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nepryoon/ocor` | GITHUB | IP-Datei 85d alt |
| `Supremeai-bd/supremeai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `administrakt0r/pro-skills-repo-administraktor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtbsam150817-coder/omnisight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `efi0ng/agent-factory-tooling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `danielmely/KashSniper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohitrajdeo/lpu-projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MEZTKING/Minecraft-Server-Master` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yato742003/formula-graph-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KhoaPTIT/DATN-Phat_hien_dang_nhap_bat_thuong` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yolol100/HostingerDeployBridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gcd231983/five-bars` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saint2706/Programming-Challenges-6` | GITHUB | Größe: 0 IPs |
| `irislib/iris-market` | GITHUB | Größe: 0 IPs |
| `spreadzp/agentbadge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `requiredtruth/igneos.systems` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haris-admin/skills-rules-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infodreamscapehub-bit/solarteamcore` | GITHUB | IP-Datei 8d alt |
| `trantiendat2902/aeon-security-suite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DK8DE/websdr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harish-1411/CampusX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JAYTHAKAR2004/NyayaAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praveenv2807/Project-Vyuha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sumitgoxlofficial-jpg/Medoro` | GITHUB | IP-Datei 37d alt |
| `abdullahalahsan777-hub/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hwdpjp100123/easy-worship` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `APReddy-AutoBotz/EmailMonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashtayade3105/OSIVault_Plaform_Backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Priyanshu2068/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aman-k-s/JSL-SPARK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AaryanSinghChauhan09/SigmaOS-owe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PainQisGod/jongrai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sujithq/sujithq.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brendadeeznuts1111/project-R-score` | GITHUB | IP-Datei 202d alt |
| `nanonigit/RepoAUDT-Mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anonymous-oracle/sde` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hoangsvit/eplus.dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrioshe42/dlh-cyber_security` | GITHUB | IP-Datei 67d alt |
| `choicenew/yourcallyourrule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LealTiago-git/TCC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `groovy-sky/gmuv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marteinnlundi/soc-in-a-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matylerb/The-IT-Stars-KDAI-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `100-hours-a-week/KTB4-9th-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Akshu1245/Rakshex-complete-codebase` | GITHUB | IP-Datei 16d alt |
| `phupham14/CIC-IDS-BigData` | GITHUB | IP-Datei 34d alt |
| `andybitati/Memoire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RexGuard/SentrAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MUsman054/retrieval-gating-nids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iktahana/aptabase-worker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WTIGER001/teststudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JimilPrabtani/Spotify-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tahax09/network-cloud-engineering-path` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Venkatasai6789/Sentinel-Forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `feilinlp/linear-programming-total-unimodularity` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brayjin/Adaptive-AI-Based-Cyber-Deception-Framework-for-Zero-Trust-Enterprise-Networks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxinebotturi/R5C11` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MakeCloudHQ/cloud-run-training` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bougtoir/acdc_boundary_grid` | GITHUB | IP-Datei 50d alt |
| `rajaguru2004/Fusion_cyber_agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TEAM-CHAKRA/Hackmatrix-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Devleu0/pccp-prep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RobertBoettcherSF/Ada-Algorithms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `serfriz/caddy-custom-builds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibericode/mailchimp-for-wordpress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umutphp/famous-bugs` | GITHUB | Zu alt: 46d |
| `Admin-7/Trimstray-The-book-of-secret-knowledge` | GITHUB | Zu alt: 2474d |
| `DamnYatin/All-in-one-termux-tools` | GITHUB | Zu alt: 229d |
| `Edr4/XSS-Bypass-Filters` | GITHUB | Zu alt: 479d |
| `hudunkey/Red-Team-links` | GITHUB | Zu alt: 2661d |
| `VainlyStrain/Vaile` | GITHUB | Zu alt: 2181d |
| `ProfessionalLinuxUsersGroup/lac` | GITHUB | Zu alt: 421d |
| `costinEEST/almanacs` | GITHUB | Zu alt: 112d |
| `mikeroyal/AWS-Guide` | GITHUB | Zu alt: 1067d |
| `Xewdy444/Playwright-reCAPTCHA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Samsar4/CompTIA-Security-SY0-501-Study-Guide` | GITHUB | Zu alt: 2309d |
| `esbenkc/ai-cyberdefense` | GITHUB | Zu alt: 1253d |
| `alphaSeclab/fuzzing-stuff` | GITHUB | Zu alt: 2496d |
| `alexbieber/Bug_Bounty_writeups` | GITHUB | Zu alt: 1623d |
| `jmitchel3/django-qstash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amrkadry/moraa-ai-offsec-agent` | GITHUB | Zu alt: 34d |
| `n1byn1kt/apitap` | GITHUB | Zu alt: 46d |
| `Starlight143/crucible` | GITHUB | Zu alt: 151d |
| `RajChowdhury240/OSCP-CheatSheet` | GITHUB | Zu alt: 168d |
| `kaismax/-The-Art-of-Hacking-h4cker-` | GITHUB | Zu alt: 1747d |
| `chrisreeves-/scripts` | GITHUB | Zu alt: 149d |
| `Krillsson/monitee-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAPPaaS/TAPPaaS` | GITHUB | IP-Datei 27d alt |
| `iuliandita/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dries-vdh/snort-documentation` | GITHUB | Zu alt: 936d |
| `cyrinux/ichor` | GITHUB | IP-Datei 45d alt |
| `d0ntblink/owl.red` | GITHUB | IP-Datei 48d alt |
| `AaronWu-train/NASA-homework` | GITHUB | Zu alt: 421d |
| `JaelDS/HomeLab` | GITHUB | Zu alt: 214d |
| `Stunspot/nova-the-optimal-ai-mind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adekabang/home-8labs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HooangF4t/ThucTap` | GITHUB | Zu alt: 577d |
| `verifw/docs` | GITHUB | Zu alt: 1186d |
| `1kb2/1kb2.github.io` | GITHUB | Zu alt: 39d |
| `brandoz2255/Obsidian-Notes` | GITHUB | Zu alt: 210d |
| `mahughes23/HomeLab` | GITHUB | Zu alt: 376d |
| `MaheshwariKushagra/securepi-gateway` | GITHUB | Zu alt: 56d |
| `lmoralesa/lmoralesa.github.io` | GITHUB | Zu alt: 273d |
| `oehm-smith/linux-env` | GITHUB | IP-Datei 3576d alt |
| `muzi5622/deploying-web-to-aws` | GITHUB | Zu alt: 402d |
| `G4s01/TheView` | GITHUB | Zu alt: 73d |
| `B3LIOTT/INSOC-doc` | GITHUB | Zu alt: 661d |
| `AntonBjornNilsson/cloud-gitops` | GITHUB | IP-Datei 26d alt |
| `stevehartwell/Configs` | GITHUB | Zu alt: 493d |
| `ekolis/FrEee` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HewlettPackard/foedus_code` | GITHUB | Zu alt: 3450d |
| `ishell/Exploits-Archives` | GITHUB | Zu alt: 4625d |
| `basvandorst/where-is-satoshi` | GITHUB | Zu alt: 967d |
| `yao8839836/KGE-LDA` | GITHUB | Zu alt: 3023d |
| `sashafrey/topicmod` | GITHUB | Zu alt: 4460d |
| `k3nundrum/redteamtips` | GITHUB | Zu alt: 1142d |
| `debojit-dev0/ElevateLabs_CS` | GITHUB | Zu alt: 350d |
| `Blackstarproject/Repos` | GITHUB | Zu alt: 733d |
| `zpahuja/EM` | GITHUB | Zu alt: 3526d |
| `toronto-ai/workshops` | GITHUB | Zu alt: 3330d |
| `aalab/paa` | GITHUB | Zu alt: 4329d |
| `sayanghosh/LDA-SCVB0` | GITHUB | Zu alt: 4452d |
| `SilverLineFramework/benchmarks` | GITHUB | Zu alt: 1153d |
| `berez23/canvas` | GITHUB | Zu alt: 2103d |
| `superkeyor/ez` | GITHUB | Zu alt: 2404d |
| `rauhul/cs498` | GITHUB | Zu alt: 3218d |
| `saiharish587/RAG-Research` | GITHUB | IP-Datei 114d alt |
| `TommyP702/TanPham` | GITHUB | Zu alt: 621d |
| `twothe/SE4-MoreFunMod` | GITHUB | Zu alt: 2744d |
| `Chandan220698/Ineuron-DataScience` | GITHUB | Zu alt: 1585d |
| `yanggao1119/tfidf_cosine_cpp` | GITHUB | Zu alt: 4605d |
| `bobrunner7/Lyndvhar` | GITHUB | Zu alt: 469d |
| `standardgalactic/kitbash` | GITHUB | IP-Datei 344d alt |
| `sivapvarma/cse291d-project-topicmodels` | GITHUB | Zu alt: 3819d |
| `Keyuan125/CS441-AppliedMachineLearning` | GITHUB | Zu alt: 1718d |
| `KanaOzaki/SVI_GLDA` | GITHUB | Zu alt: 2899d |
| `FelipeCarvalhoS/smash-ultimate-api` | GITHUB | Zu alt: 220d |
| `cpsource/postWolf` | GITHUB | Zu alt: 141d |
| `sujaypat/cs498aml` | GITHUB | Zu alt: 2783d |
| `efeslab/ada-portathon` | GITHUB | Zu alt: 309d |
| `lbds137/cos435-final-project-2014` | GITHUB | Zu alt: 56d |
| `nramaker/AML_HW7` | GITHUB | Zu alt: 3162d |
| `thisispriyanshu/saheli` | GITHUB | Zu alt: 672d |
| `LaoWang-Lab/multi-dimensional-topic-model` | GITHUB | Zu alt: 4029d |
| `kyr0/defuss-midi-synth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zdong104/ProfessorGPT` | GITHUB | Zu alt: 857d |
| `jbarke/textfiles.com` | GITHUB | Zu alt: 3310d |
| `bigai-nlco/RAM` | GITHUB | Zu alt: 122d |
| `WuBoytH/SSBU-Dumped-Scripts` | GITHUB | IP-Datei 65d alt |
| `Sanjay-Sanjay/forcaster_app` | GITHUB | Zu alt: 1022d |
| `sixpones/tianyan` | GITHUB | Zu alt: 86d |
| `uddeshsingh/SIA` | GITHUB | Zu alt: 728d |
| `Stephentao-30/NLP-HW3` | GITHUB | Zu alt: 269d |
| `schamberg97/tf-idf-search` | GITHUB | Zu alt: 1455d |
| `YusufCelik/yusufcelik.github.io` | GITHUB | Zu alt: 201d |
| `gavealfan/berkeley-eecs-rag` | GITHUB | Zu alt: 257d |
| `sahib-khan/Document-Search-Engine` | GITHUB | Zu alt: 3055d |
| `itissandeep98/IR2021_A1_34` | GITHUB | Zu alt: 1394d |
| `ochaton/mrjob-tfidf` | GITHUB | Zu alt: 2546d |
| `sjhangiani12/reccomendation_poc` | GITHUB | Zu alt: 1233d |
| `Pconst167/sol-1` | GITHUB | Zu alt: 94d |
| `FeelCrypt/FeelCrypt` | GITHUB | Zu alt: 1476d |
| `vsoch/noob-spark` | GITHUB | Zu alt: 3870d |
| `itissandeep98/IR2021_A2_34` | GITHUB | Zu alt: 1394d |
| `eunjeong100404/gpt-api` | GITHUB | Zu alt: 492d |
| `Dragola/CP423` | GITHUB | Zu alt: 1225d |
| `TonyLi15/llm-peer-review-guidelines` | GITHUB | Zu alt: 434d |
| `sabihdordab/NLP` | GITHUB | Zu alt: 688d |
| `cajohare/AxionLimits` | GITHUB | Zu alt: 314d |
| `samsmithnz/Big10GBRepo` | GITHUB | Zu alt: 2607d |
| `marooned2001/nlp` | GITHUB | Zu alt: 488d |
| `mledl/muppet-show-classification` | GITHUB | Zu alt: 2151d |
| `dmmarti/overview` | GITHUB | Zu alt: 306d |
| `samsmithnz/Big20GBRepo` | GITHUB | Zu alt: 2607d |
| `madnihamza1841/lums-sproj-google-scholar-analytics-project` | GITHUB | Zu alt: 1586d |
| `artir/ramesh-acl15` | GITHUB | Zu alt: 4072d |
| `GhostKellz/arch` | GITHUB | Zu alt: 47d |
| `fortinet-ansible-dev/ansible-galaxy-fortimanager-collection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fortinet-ansible-dev/ansible-galaxy-fortios-sphinxdoc` | GITHUB | Zu alt: 111d |
| `clanto/DNS` | GITHUB | IP-Datei 54d alt |
| `remzicuzdanci/lider-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fortinetdev/terraform-provider-fortimanager` | GITHUB | Zu alt: 80d |
| `n0rppa/XXMXLI` | GITHUB | Zu alt: 276d |
| `Kobii-git/rackpad` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `excalidraw/excalidraw-libraries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fortinet-ansible-dev/ansible-galaxy-fortimanager-sphinxdoc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sunil56224972/Agies-Security` | GITHUB | Zu alt: 35d |
| `RESETHACKER-COMMUNITY/Pentesting-Bugbounty` | GITHUB | Zu alt: 1462d |
| `dathannobrega/CTIFeeds` | GITHUB | IP-Datei 59d alt |
| `GhostKellz/ckelley.dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GhostKellz/ghostkellz.sh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ftnt-dspille/fsr-playbook-framework` | GITHUB | Größe: 2 IPs |
| `weis-victor/naming-conventions` | GITHUB | Zu alt: 856d |
| `pmuellrgitoff/integrations` | GITHUB | Zu alt: 720d |
| `fabriziosalmi/asn-api` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MM0x02/RSS-Push` | GITHUB | Zu alt: 47d |
| `umitaltinozzz/security-monitor` | GITHUB | Größe: 0 IPs |
| `KevinGuenay/fortinet-resources` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pcardotatgit/XDR_Workflows_and_Stuffs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trietptm/Security-News` | GITHUB | Zu alt: 1075d |
| `Bhuvanesh2024/ET-Hackathon` | GITHUB | Zu alt: 139d |
| `sduff/phact` | GITHUB | Zu alt: 2398d |
| `kanishkwaliid-prog/SIH-2026` | GITHUB | Zu alt: 65d |
| `gutsofpratik/Horizon-Skills` | GITHUB | Zu alt: 42d |
| `forticrevs/fmg-profile-comparator` | GITHUB | Zu alt: 121d |
| `freezxp/netinv` | GITHUB | IP-Datei 115d alt |
| `ctaner/kobi-cti` | GITHUB | IP-Datei 46d alt |
| `VigilOSS/Vigil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `automateyournetwork/netclaw` | GITHUB | IP-Datei 57d alt |
| `nericksen/xsoar-cli` | GITHUB | Zu alt: 1403d |
| `kidrek/VigilIntel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jmorin-info/omnitech-siem-setup` | GITHUB | Größe: 0 IPs |
| `Jyoti0525/Kasauti` | GITHUB | Zu alt: 67d |
| `MarcusHoltz/marcusholtz.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `d3ckx1/today-news` | GITHUB | Zu alt: 759d |
| `valkyrianlabs/homebrew-tap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `konradmalik/dotfiles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arpitapaaul/SIEM-Lite` | GITHUB | Zu alt: 157d |
| `TheLurkas/SOC` | GITHUB | Zu alt: 258d |
| `shellsec/SECDaily` | GITHUB | Zu alt: 74d |
| `Mill-Pond-Research/AI-Knowledge-Base` | GITHUB | Zu alt: 110d |
| `Poil/MIBs` | GITHUB | Zu alt: 1528d |
| `algenty/grafana-flowcharting` | GITHUB | Zu alt: 1334d |
| `nullfuzz-pentest/shodan-dorks` | GITHUB | Zu alt: 229d |
| `xqx12/daily-info` | GITHUB | Zu alt: 1007d |
| `TheAlanNix/cisco-security-tools` | GITHUB | Zu alt: 1459d |
| `foyez/networking` | GITHUB | Zu alt: 305d |
| `SumoLogic/cloud-siem-content-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sujnankumar/oem_webscrape_server` | GITHUB | Zu alt: 312d |
| `yao8839836/text_gcn` | GITHUB | Zu alt: 1803d |
| `seemoo-lab/wireshark-awdl` | GITHUB | Zu alt: 2959d |
| `chrivand/talos_blog_to_casebook` | GITHUB | Zu alt: 1294d |
| `dsindex/syntaxnet` | GITHUB | Zu alt: 2035d |
| `rajarshd/Gaussian_LDA` | GITHUB | Zu alt: 2532d |
| `L0p0w3r/Cyber-resource-list` | GITHUB | Zu alt: 684d |
| `xk2600/liballthemibs` | GITHUB | Zu alt: 1897d |
| `CiscoSE/irflow` | GITHUB | Zu alt: 2014d |
| `WordPress/openstation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuvalpinter/Mimick` | GITHUB | Zu alt: 2578d |
| `joisino/wordtour` | GITHUB | Zu alt: 571d |
| `guillaumegenthial/api_ner` | GITHUB | Zu alt: 3303d |
| `andre-fuchs/kerning-pairs` | GITHUB | Zu alt: 921d |
| `asset-group/U-Fuzz` | GITHUB | Zu alt: 520d |
| `zydou/high-frequency-words` | GITHUB | Zu alt: 1704d |
| `awesel/depicto_generation` | GITHUB | Zu alt: 1382d |
| `mooltipass/moolticute` | GITHUB | Zu alt: 87d |
| `Vinod123456183/CSE-Placement-Core-Subjects` | GITHUB | Zu alt: 121d |
| `alfdav/Zines` | GITHUB | Zu alt: 2483d |
| `x-cod3r/Remote-administration-tools-archive` | GITHUB | Zu alt: 1160d |
| `ericproffitt/TopicModelsVB.jl` | GITHUB | Zu alt: 665d |
| `JesusJimenezG/platzidl` | GITHUB | Zu alt: 2227d |
| `freesampul/backwords` | GITHUB | Zu alt: 1139d |
| `rootkiter/phrack` | GITHUB | Zu alt: 1251d |
| `mukesh207/cyber-class-2026` | GITHUB | Größe: 0 IPs |
| `renzon/code_interview_training` | GITHUB | Zu alt: 422d |
| `paolokappa/wazuh-siem-rules` | GITHUB | Zu alt: 472d |
| `dpl0/phrack` | GITHUB | Zu alt: 628d |
| `783cc003ed/catalogue01` | GITHUB | Zu alt: 349d |
| `kpym/FrequencyDictionaries` | GITHUB | Zu alt: 749d |
| `timmahrt/pyAcoustics` | GITHUB | Zu alt: 1240d |
| `laserwave/plsa` | GITHUB | Zu alt: 2865d |
| `xuanlinli17/autoregressive_inference` | GITHUB | Zu alt: 1004d |
| `shresthadilip/CyberSecurity` | GITHUB | Zu alt: 567d |
| `FudanNLP/style-transformer` | GITHUB | Zu alt: 1764d |
| `reza321/T-Miner` | GITHUB | Zu alt: 1002d |
| `CiscoDevNet/ThreatGRID` | GITHUB | Zu alt: 3040d |
| `MiuLab/Lattice-ELMo` | GITHUB | Zu alt: 1394d |
| `arianhosseini/Question-Answering` | GITHUB | Zu alt: 3605d |
| `tech234a/annotation-urls` | GITHUB | Zu alt: 1196d |
| `iiyahya/iiyahya` | GITHUB | Zu alt: 450d |
| `alphyos/CyberStart-2024` | GITHUB | Zu alt: 846d |
| `agent6/CCNP-ENCOR-STUDY` | GITHUB | Zu alt: 104d |
| `evancasey/startup-finder` | GITHUB | Zu alt: 2088d |
| `daviddao/awful-ai` | GITHUB | Zu alt: 654d |
| `moncho/dry` | GITHUB | Zu alt: 93d |
| `nv-tlabs/SCube` | GITHUB | Zu alt: 418d |
| `punishell/bbtips` | GITHUB | Zu alt: 493d |
| `hyunjun/bookmarks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TanStack/charts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sheawinkler/hermes-agent-ultra` | GITHUB | Zu alt: 133d |
| `FlagOpen/FlagData` | GITHUB | Zu alt: 906d |
| `mikeroyal/Parrot-Security-Guide` | GITHUB | Zu alt: 1944d |
| `Abhinavbwj/Claude-skills-for-Computational-Designers` | GITHUB | Zu alt: 255d |
| `guy032/InfraQuery` | GITHUB | Zu alt: 397d |
| `mikeroyal/Fedora-Guide` | GITHUB | Zu alt: 1067d |
| `arstgit/high-frequency-vocabulary` | GITHUB | Zu alt: 2525d |
| `tradle/why-hypercore` | GITHUB | Zu alt: 838d |
| `sookinoby/sentiment-analysis2` | GITHUB | Zu alt: 3358d |
| `dkyazzentwatwa/osint-ai` | GITHUB | Zu alt: 274d |
| `stepfun-ai/Step-3.7-Flash` | GITHUB | Zu alt: 188d |
| `arthurpanhku/DocSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krzysztof-Cieslak/fai` | GITHUB | Zu alt: 44d |
| `qomplx/arkscrape` | GITHUB | Zu alt: 1990d |
| `whiteknight7/wordlist` | GITHUB | Zu alt: 1926d |
| `hwk0809/RGBench` | GITHUB | Zu alt: 129d |
| `krivitsky/professional-agentic-product-engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vektort13/antiOS_batch` | GITHUB | Zu alt: 2787d |
| `yail259/frankensurf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coleygroup/rxn-ebm` | GITHUB | Zu alt: 1452d |
| `LeadGrowGTM/research-process-builder` | GITHUB | Zu alt: 61d |
| `AirtightSecurity/Cyber-Security-Resources` | GITHUB | Zu alt: 1554d |
| `aws-solutions-library-samples/guidance-for-ai-driven-robotic-simulation-and-training-on-aws` | GITHUB | Zu alt: 136d |
| `Forexgod21/YVYC-Claude-Skills` | GITHUB | Zu alt: 123d |
| `CBIIT/NCI-DOE-Collab-Pilot2-MuMMI` | GITHUB | Zu alt: 167d |
| `bolone-sengkuni/hermes-brutal-mod` | GITHUB | Zu alt: 91d |
| `pnthn-ai/polar_llama` | GITHUB | Zu alt: 62d |
| `IndicKangaroo/IBVAP` | GITHUB | Zu alt: 88d |
| `nii-yamagishilab/MIDI-VALLE` | GITHUB | Zu alt: 507d |
| `nineninesix-ai/KaniTTS-Finetune-pipeline` | GITHUB | Zu alt: 398d |
| `lucylow/Deep-Learning-Mahjong---` | GITHUB | Zu alt: 33d |
| `qu-gg/torch-neural-ssm` | GITHUB | Zu alt: 722d |
| `yujia2/PathSim` | GITHUB | Zu alt: 3922d |
| `Azhonaras/soul-engine` | GITHUB | Zu alt: 97d |
| `NSlothuus/agent-bench` | GITHUB | Zu alt: 242d |
| `khuranaharshit123/scamshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `safety-quotient-lab/psychology-agent` | GITHUB | Zu alt: 219d |
| `xinhuagu/AceClaw` | GITHUB | Zu alt: 153d |
| `visgym/VisGym` | GITHUB | Zu alt: 217d |
| `ICWR-TEAM/R-Finder` | GITHUB | Zu alt: 695d |
| `mr-wolf-gb/hybrid-dns-server` | GITHUB | Zu alt: 464d |
| `Arnabh-M/Veridex` | GITHUB | Zu alt: 224d |
| `GetAnima/anima` | GITHUB | Zu alt: 286d |
| `yang/notes` | GITHUB | Zu alt: 3413d |
| `AletheionAGI/aletheion-llm` | GITHUB | Zu alt: 280d |
| `nshiab/journalism` | GITHUB | Zu alt: 45d |
| `HayyanFaisal/SafeCity-prototype-models` | GITHUB | Zu alt: 110d |
| `nirholas/bnbchain-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HassanAbdullahHere/pitchforge` | GITHUB | Zu alt: 161d |
| `mikeroyal/VMware-Guide` | GITHUB | Zu alt: 1818d |
| `poolanithinreddy/ApeironCode` | GITHUB | Zu alt: 117d |
| `Megh2005/Morsel-Cloudinary` | GITHUB | Zu alt: 70d |
| `akmaier/IfCampoKnew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Afawfaq/bug-free-octo-pancake` | GITHUB | Zu alt: 362d |
| `SkillMedev/skills` | GITHUB | Zu alt: 54d |
| `theleetsec/LeetSec-Tools` | GITHUB | Zu alt: 31d |
| `qnbs/WorldScript-Studio` | GITHUB | IP-Datei 25d alt |
| `TakshPatel5821/Auto-Apply-AI` | GITHUB | Zu alt: 34d |
| `galorr/claude-code-starter` | GITHUB | Zu alt: 102d |
| `SHA888/pebesen` | GITHUB | Zu alt: 231d |
| `Dronzer2code/HR-Management-oddo` | GITHUB | Zu alt: 155d |
| `ogu83/inside-the-game-hackathon` | GITHUB | Zu alt: 42d |
| `hephaex/deeplearning-note` | GITHUB | Zu alt: 272d |
| `Krishna2709/project-aria` | GITHUB | Zu alt: 238d |
| `themominpro/universal-skill-creator` | GITHUB | Zu alt: 32d |
| `Karthik-Unni/Loom-gpt` | GITHUB | Zu alt: 182d |
| `Sayandip05/amazon-ml-challenge-2025` | GITHUB | Zu alt: 400d |
| `Obedientononline/Waylens` | GITHUB | Zu alt: 107d |
| `oskardudycz/event-driven.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c7bc/h-jepa-ssm-moe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zuhabul/Fetchium` | GITHUB | Zu alt: 174d |
| `ThanhChuong12/ecommerce-review-analytics` | GITHUB | Zu alt: 137d |
| `ajusa/sanictype` | GITHUB | Zu alt: 3354d |
| `viacheslav-tronko/claude-code-harness` | GITHUB | Zu alt: 209d |
| `forter/security-101-for-saas-startups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trickest/inventory` | GITHUB | Zu alt: 660d |
| `Penetrum-Security/Security-List` | GITHUB | Zu alt: 1717d |
| `zfl9/ss-tproxy` | GITHUB | Zu alt: 325d |
| `runZeroInc/runzero-custom-integrations` | GITHUB | Zu alt: 87d |
| `trustedsec/SysmonCommunityGuide` | GITHUB | Zu alt: 159d |
| `threatexpress/red-team-scripts` | GITHUB | Zu alt: 747d |
| `Aabyss-Team/ARL` | GITHUB | Zu alt: 508d |
| `paracausaltelemetry/paracausaltelemetry.github.io` | GITHUB | IP-Datei 120d alt |
| `r1cksec/cheatsheets` | GITHUB | Zu alt: 43d |
| `unkn0wnh4ckr/hackers-tool-kit` | GITHUB | Zu alt: 1988d |
| `orwagodfather/x` | GITHUB | Zu alt: 1371d |
| `Ostorlab/KEV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nel-tech/Transparex-model` | GITHUB | Zu alt: 566d |
| `RZhu04/TOS-privacy-risk-analysis-tool` | GITHUB | Zu alt: 727d |
| `yaronelh/False-Positive-Center` | GITHUB | Zu alt: 150d |
| `ssasso/stefano.dscnet.org` | GITHUB | Zu alt: 835d |
| `bellistech/vor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agapebondservant/ccdenver_poc` | GITHUB | Zu alt: 300d |
| `PaloAltoNetworks/pan-os-php` | GITHUB | Zu alt: 587d |
| `ibm-cloud-docs/vpc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pdudotdev/aiQA` | GITHUB | Zu alt: 98d |
| `fabferri/az-pattern` | GITHUB | Zu alt: 125d |
| `HON95/wiki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netenglabs/suzieq` | GITHUB | Zu alt: 99d |
| `khalyomede/gridsome-plugin-htaccess` | GITHUB | Zu alt: 1431d |
| `DanielleHuisman/observium-community-edition` | GITHUB | Zu alt: 260d |
| `trevoro/snmp-mibs` | GITHUB | Zu alt: 2607d |
| `lawrence3699/agent-skills-corpus` | GITHUB | Zu alt: 141d |
| `LordED3/LordED3.github.io` | GITHUB | Zu alt: 528d |
| `simonjj/SnmpMibs` | GITHUB | Zu alt: 5428d |
| `thewhitehouse007/junos-config-templates` | GITHUB | Zu alt: 172d |
| `geseib/networkshopdev` | GITHUB | Zu alt: 2827d |
| `k21rs012/netpolicy-lens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `927technology/notes` | GITHUB | Zu alt: 834d |
| `danymello/srx-golden-config` | GITHUB | Zu alt: 2790d |
| `trigger/trigger` | GITHUB | Zu alt: 31d |
| `ccollicutt/mpls-networking` | GITHUB | Zu alt: 3217d |
| `geseib/awsnetworkshop` | GITHUB | Zu alt: 2034d |
| `chuckbag/net` | GITHUB | Zu alt: 140d |
| `czerwonk/junos_exporter` | GITHUB | IP-Datei 755d alt |
| `masumndc1/zim` | GITHUB | IP-Datei 789d alt |
| `cisco-kusanagi/mibs.snmplabs.com` | GITHUB | Zu alt: 2498d |
| `sarveshkamdi7-collab/SHARKSJunosLabspractice` | GITHUB | Zu alt: 32d |
| `gustavos86/gustavos86.github.io` | GITHUB | Zu alt: 405d |
| `rohanbatrain/UPES-ECS` | GITHUB | Zu alt: 46d |
| `brett6320/vcm` | GITHUB | Zu alt: 145d |
| `mulesoft/docs-runtime-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c0ns0le/PowerShell-3` | GITHUB | Zu alt: 3948d |
| `netdisco/netdisco-mibs` | GITHUB | Zu alt: 58d |
| `symysak/blog` | GITHUB | Zu alt: 44d |
| `psaab/xpf` | GITHUB | IP-Datei 43d alt |
| `mechubsec/ssdf` | GITHUB | IP-Datei 24d alt |
| `pgmillon/observium` | GITHUB | Zu alt: 3455d |
| `readloud/Google-Hacking-Database` | GITHUB | Zu alt: 199d |
| `farsonic/pi-disco` | GITHUB | Zu alt: 2163d |
| `scottdware/go-junos` | GITHUB | Zu alt: 2310d |
| `Juniper/junos-mcp-server` | GITHUB | Zu alt: 34d |
| `haussli/rancid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maeklong/maeklong.github.io` | GITHUB | Zu alt: 1134d |
| `davedotdev/blog` | GITHUB | Zu alt: 426d |
| `ndpgroup/juniper-srx-linux` | GITHUB | Zu alt: 5086d |
| `Juniper/healthbot-rules` | GITHUB | IP-Datei 1841d alt |
| `wravoc/harden-freebsd` | GITHUB | Zu alt: 942d |
| `cosmos72/gomacro` | GITHUB | Zu alt: 96d |
| `raw-packet/raw-packet` | GITHUB | Zu alt: 2308d |
| `aprabh92/vsrx-azure-topologies` | GITHUB | Zu alt: 1810d |
| `dvmrry/zscaler-skill` | GITHUB | Größe: 0 IPs |
| `MizaruIT/MIBS` | GITHUB | Zu alt: 1433d |
| `n0-computer/patchbay` | GITHUB | Größe: 0 IPs |
| `six2dez/OneListForAll` | GITHUB | Zu alt: 75d |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,833 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,033 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,555 | 1.9% | 44 | 2026-07-04 |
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
| `sjnhawk_ach` | GITHUB | 179,919 | 14.8% | 0 | 2026-12-06 |
| `itorizinsumit01_spec_malicious_ip` | GITHUB | 130 | 40.8% | 0 | 2026-12-06 |
| `secarchferraroby00_kimengine_threat_feeds` | GITHUB | 856 | 55.0% | 0 | 2026-12-06 |
| `ciphercortex_artex_iocs` | GITHUB | 4,875 | 1.4% | 0 | 2026-12-06 |
| `clownstein_how_to_help_protect_against_ai_assisted_attacks` | GITHUB | 3,170 | 13.6% | 0 | 2026-12-06 |

---
*Generiert: 2026-12-06 20:47 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.2 min |
| GitHub Fresh Discovery | 2.1 min |
| GitLab Discovery | 2.5 min |
| Bestehende Feeds refreshen | 4.0 min |
| Code-Treffer | 0.3 min |
| Kandidaten bewerten | 6.2 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,361 |
| 3-Vorfilter | 9,620 |
| 4-Pruefplatz | 1,503 |
| 5-Bewertung | 1,137 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'vpn' | 271 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 226 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 152 |
| 1-Suche | Ausschluss-Stichwort 'pihole' | 126 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 103 |
| 1-Suche | Ausschluss-Stichwort 'country' | 72 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 6,109 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 2,323 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 448 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 281 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 189 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 150 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 1,503 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 491 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 482 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 87 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 57 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 8 |
| 5-Bewertung | Dateibaum unvollstaendig - keine Ablehnung | 7 |