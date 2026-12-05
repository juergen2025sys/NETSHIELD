# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-05 20:21 CET (Europe/Berlin)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 30 |
| Discovery-Graph neue Kandidaten | 11 |
| Kandidaten gesamt | **10981** |
| davon GitHub (Topics+Code) | **10803** |
| davon GitLab | **178** |
| davon Awesome-Lists | **2447** |
| Tools/Libraries vor Eval gefiltert | **566** |
| davon Hard-Reject (awesome-Liste etc.) | **137** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **5844** |
| Vorfilter: DI-/IoC-Bibliotheken | **6** |
| EVAL-Kandidaten (nach Stratifizierung) | **1076** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **1072** |
| davon angenommene Repositories | **2** |
| davon abgelehnte Repositories | **1070** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **113** |
| Abgelehnte Repositories (dieser Run) | **1070** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **113** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **183377** |
| SQLite-Refresh-Cache-Hits | **110/113** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **939** |
| IP-Datei veraltet (>21d, Proxy >5d) | **74** |
| Falsche Größe (<30 / >2,000,000 IPs) | **53** |
| Sonstige | **7** |
| Overlap mit HQ-Feeds zu gering (<20%) | **2** |
| Klon-Verdacht (Overlap >95%) | **1** |
| Download fehlgeschlagen | **1** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `SecOps-Institute/Tor-IP-Addresses` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/AbuseIPDB-BlackList` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stratosphereips/StratosphereLinuxIPS` | GITHUB | IP-Datei 1403d alt |
| `ctkqiang/warden` | GITHUB | Größe: 3 IPs |
| `a-oneil/IntelFeed` | GITHUB | IP-Datei 65d alt |
| `tomkabel/google-botguard-security-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doker367/Deception-Dystopia` | GITHUB | IP-Datei 36d alt |
| `arelove/goliath-siem` | GITHUB | IP-Datei 69d alt |
| `mitchellkrogza/apache-ultimate-bad-bot-blocker` | GITHUB | Overlap zu gering: 0.4% |
| `cauliflowermossgrape/idrive7-apps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `divinelabio/Aegis` | GITHUB | IP-Datei 67d alt |
| `wokhan/WFN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `8damon/Blackbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OpenFilters/internet-scanners` | GITHUB | IP-Datei 176d alt |
| `qcod/laravel-gamify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `40net-cloud/fortinet-azure-solutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashif4354/StreamStorm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v2macapp/v2mac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JameZUK/os-kea-unbound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tokyoxpa3/5G-Proxy-Pro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opnsense/docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/cti-transmute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SSStingg/SSSing-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maglane-io/maglane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edgenative/mikrotik-irrupdater` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zilleali/mikrotik-laravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaencn/safeline-helmchart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kenairforces/NGL-SPAMMER` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhamenator/ai-scraping-defense` | GITHUB | IP-Datei 493d alt |
| `peterhanily/maccrab` | GITHUB | IP-Datei 203d alt |
| `Rosa-Luxemburgstiftung-Berlin/ansible-opnsense-facts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `castle/disposable-phone-numbers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrpash89/rulescope-fortigate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iankulani/rebellion_bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProjectNu11/Eric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iziedking/Karwan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lopes/lantana` | GITHUB | IP-Datei 33d alt |
| `ethibox/ansible-playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `staack/the-other-dude` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `llm011/buddy-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `captainobvious-sec/wazuh-field-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahvatsalofficial/vigilsutra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prox0959/OmniTriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hal-c2/hal-c2` | GITHUB | IP-Datei 26d alt |
| `awei-robot/SwiftBan-Community` | GITHUB | IP-Datei 14d alt |
| `opena2a-org/a2a-security-examples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Semazz/SYB-Android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lalipa2003-arch/YourFavoriteProxies` | GITHUB | IP-Datei 11d alt |
| `doctena-org/octorules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Asayed36/trading-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikuteto-dev/xgomi` | GITHUB | IP-Datei 104d alt |
| `vile/ofac-sdn-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Data-Unix/MCP-MALTEGO` | GITHUB | IP-Datei 34d alt |
| `760hdz-creator/Project-Blacklist-360` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Synapsecom/aggregated-blacklist-netset` | GITHUB | IP-Datei 23d alt |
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
| `Tim-ip-check/iphone-socks5-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `romit-on/Bsides-Kolkata_Practical-Threat-Hunting-Detection-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichaelYao88/blacklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Denisyoya/Proxy-List-Gamt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohithbaggu56-dot/CrowdStrike-Investigations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freeling10-prog/rogue-ai-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fuyuki0/unlimitedpipe-feeds` | GITHUB | Größe: 0 IPs |
| `JanuszPelc/my-feeds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geterrilo/cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harperaa/ai-cyber-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cameronpsutcliff/magpie` | GITHUB | Größe: 0 IPs |
| `hacker-cmyk-byte/MailShield-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `micahp2/NetworkScanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emadol/NetProbe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErTapanJatakia/ORVIKA` | GITHUB | IP-Datei 19d alt |
| `soumik34343434434/kql-detection-library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SamuelLarsson/kql-custom-detections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataKnifeAI/unifi-network-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewtryder/unifi-netwatcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ingrid-Francis-dfcs/security-investigation-log-analyser` | GITHUB | IP-Datei 23d alt |
| `Dreamdancer100/GLX-Mail-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Siriron/palimpsest` | GITHUB | Größe: 0 IPs |
| `ConfortiAngelo/log-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `extreme-russian-dsh-fandom/dsh-ssh-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chri-hoff/homelab-showcase` | GITHUB | IP-Datei 36d alt |
| `ShinyColorsWiki/mediawiki-extensions-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rusty4444/crowdsec-dsm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mietzen/OPNware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waelGM/wazuh-soc-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hatamiarash7/ipset-exporter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Univers42/invisibility-cloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gpplabs/threat-actor-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Doral-Ciberseguridad/Analisis-de-malware-Phishing-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bunkerity/bunkerweb-zabbix-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Khushter-01/segmented-ip-cctv-surveillance-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noegabriel/scanfeuille` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecH0us3/veripii` | GITHUB | Größe: 0 IPs |
| `Niranjan20061907/ai-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azitc-ac/exo-smtp-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pagyew/pokemon-card-scanner-local` | GITHUB | Größe: 0 IPs |
| `kinshu7777/safepulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dlacksgud11111-tech/news-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `voluhar-hub/blocklists-public` | GITHUB | Klon-Verdacht: 99.7% |
| `Vadim3377/Cross_arbitrage_bot` | GITHUB | Größe: 0 IPs |
| `noorhussamnh-tech/Kijamii-Saudi-Cultural-Intel` | GITHUB | Größe: 0 IPs |
| `Abolfazl-bagheri/Lbank_Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kayitsang1/mail-blacklist` | GITHUB | IP-Datei 59d alt |
| `jwkarr/shelfgap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `digicompkala/dck-threat-denylist-relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bl1ndv3ct0r/ai-phishing-url-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PeterLinccl/Threat-enriched-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igal-abachi-dev/aircurtain` | GITHUB | Größe: 0 IPs |
| `noahoskwarek-bot/more-match-points` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openbashok/attack-vectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maulikthakrar/VT-River-Scanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neilsly/scannerdeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qshiftlabs/qshift` | GITHUB | Größe: 0 IPs |
| `oguzhan-yildirim/mcp-xray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marall2/screeps-queen-controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LOIC-only-one/gonc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nchant8ylowapple/php-abuse-shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erickcano-cpu/log-scanner-abuse-notifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lihulkoso23/abuse-tracker-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/a10-networks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zackbear/DB-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daggerok/Global-X` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alvinxsonny/the.binge.library` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rhed-IT/Cybersecurity-Threat-Intelligence-Analysis-Level-3-Certification` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafaelmoreiraal/-tcc-cti-misp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riyadh1734/ShieldPress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProAdmin007/Poland-Energy-Attack-Visualizer-2025-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mzarem01/soc-home-lab-wazuh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dheeraj880/sentinel-detection-as-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MikeRiveira/unifi-network-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alienpentest5963/AlienRACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6r33z3/ros-abuseipdb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ao3575911/botproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alantgoff/aegis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RocX-Network/rocx-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `taygos818/fortigate-copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephen-barron-cloud/FortiTLDR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RowShack/MonStack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juanjatib-byte/analizzatore-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `umairhaider-dev/hookline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JustAundre/shellcam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codingseeker/ravelin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deivermperniah/cyberguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhamalalaxman/spam-email-detection-nlp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Timikana/rootwarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErenOzgu/asterisk-gcp-iac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saizul/wp-login-limit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phantomvps/vps-first-steps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djylb/slogx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itefix/ulaknode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ewertonbsilva/Sentinela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csy-11/N.E.K.O.-Auto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s3lfcod3r/selfthreatmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `awmiriiw/torsen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wgourley/vps-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArsIS-02/zaslon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamdoubz/nginx-log-crowdsec-blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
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
| `cyberreseller/soc-home-lab-limacharlie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sorcerermedic/nobetci` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lipikasree/adaptive-waf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kevji1337/Agentrouter-unified-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ar4bnet-MK/interworx-secureworx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skand203/CyberSentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OPhish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ralphare/phishing-email-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yaklang/OpenXDR` | GITHUB | IP-Datei 46d alt |
| `Athar-HQ/Athar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vtmocanu/uzi` | GITHUB | IP-Datei 86d alt |
| `Almamu/gtasa-pc-matching` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laaielichter/Gulliver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joelhooks/rat-king` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `floflo777/open-crypto-puzzles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JackRushante/DBZ-Super-Saiya-Densetsu-Rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zXfantasmaXz/solar-harvest-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luyuwang957-stack/guardac-minecraft-anti-enhancement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zahin4/fivem-hwid-spoofer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/fucking-open-source-ios-apps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/fucking-open-source-mac-os-apps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actuallymentor/battery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axllent/mailpit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axllent/mailpit-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xd4rker/MinerBlock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monarc-project/MOSP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `github/codeql-coding-standards` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `D4-project/BGP-Ranking` | GITHUB | IP-Datei 1801d alt |
| `EMS-TU-Ilmenau/isac-uav-dataset` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kklimuk/docx-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JSv4/Docxodus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rjmahesh/ui-redline-walkthrough` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dealfluence/adeu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `budimanjojo/home-cluster` | GITHUB | IP-Datei 302d alt |
| `anthr76/infra` | GITHUB | IP-Datei 370d alt |
| `Luzilla/dnsbl_exporter` | GITHUB | IP-Datei 416d alt |
| `matteocorti/check_rbl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dividebysandwich/sdroxide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishkhinchi/leaked-key-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sous-chefs/ossec` | GITHUB | IP-Datei 3820d alt |
| `ossec/ossec-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wazuh/wazuh-dashboard-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wazuh/wazuh-puppet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossec/ossec-hids` | GITHUB | IP-Datei 46d alt |
| `macadmins/contour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanidhyy/unlock-airtel-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ptarmiganlabs/butler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flozz/rivalcfg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Automattic/sensei` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tw93/Mole` | GITHUB | Größe: 0 IPs |
| `jacklul/asuswrt-scripts` | GITHUB | IP-Datei 156d alt |
| `zscaler/terraform-provider-zpa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/zscaler-mcp-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/terraform-aws-cloud-connector-modules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ccpk1/firewalla-local-ha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n3rada/MSSQLand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaschadub/VectorSmuggle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/KEV_EPSS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/OpenClawCVEs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/monthlyCVEStats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/CVElk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wolfSSL/documentation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vflame6/leaker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ptarmiganlabs/butler-sos` | GITHUB | IP-Datei 22d alt |
| `svetlovtech/capsa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elwinmage/ha-reefbeat-component` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/fucking-android-security-awesome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MISP/misp-objects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SWRT-dev/rtax89x` | GITHUB | IP-Datei 1730d alt |
| `Alos-no/Cloudflare.NET` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/terraform-azurerm-cloud-connector-modules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coolhpj/uu-remote-wol-router-helper` | GITHUB | IP-Datei 97d alt |
| `tc4dy/CVE-2026-0073-PoC-Exploit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/fucking-lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uchkunr/unifi-best-practices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vyos/vyos1x-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `extractumio/terminum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aberoham/fumitm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ksn38/freelance-tag-trends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stamparm/thebleep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/fucking-static-analysis` | GITHUB | IP-Datei 1299d alt |
| `Correia-jpv/fucking-android-open-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/fucking-public-apis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/fucking-build-your-own-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbuijs/routedns-binaries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Euvaz/gitops-home` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Genius-Society/rogsoft_openlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VultureProject/vulture-gui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Genius-Society/rogsoft_cloudreve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Atomicorp/ossec-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/fucking-magictools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/2fas-backup-decryptor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Genius-Society/rogsoft_goofish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/fucking-design-resources-for-developers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rocketflare-dev/rocketflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alsyundawy/openssl-1.0.2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EngineScript/EngineScript` | GITHUB | IP-Datei 28d alt |
| `WaSQL/php` | GITHUB | IP-Datei 1580d alt |
| `MolotovCherry/stegcloak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/fucking-Best-websites-a-programmer-should-visit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BadgerOps/terraform-provider-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaronphifer/triagewall` | GITHUB | IP-Datei 196d alt |
| `jandira-tech/neurotic_docx_bench` | GITHUB | IP-Datei 123d alt |
| `kraloveckey/wazuh-reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alsyundawy/NotepadNext-MacOS` | GITHUB | IP-Datei 27d alt |
| `dweekly/lawn-lapse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/cvelint-action` | GITHUB | Größe: 0 IPs |
| `Asuswrt-Merlin/asuswrt-merlin.ng-3006.gnuton` | GITHUB | IP-Datei 1644d alt |
| `ersinkoc/Agora` | GITHUB | Größe: 0 IPs |
| `kraloveckey/keycloak-extensions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kraloveckey/osprey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noctiro/noctiro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OK1BR/skimmer-for-linux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madworldpay/nfqws2-asus-community` | GITHUB | IP-Datei 46d alt |
| `axllent/simplehtmldom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akshat0011/engineering-internship-india` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `archestack/best-of-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axllent/ssbak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/aegis-backup-decryptor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noctiro/gnunet-rs` | GITHUB | Größe: 0 IPs |
| `alsyundawy/PHP-BindManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alsyundawy/alsyundawy.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERTUNLP/ngen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/NVDAnalysisStatus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alsyundawy/Zimbra-Link-Installer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/terraform-gcp-cloud-connector-modules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luxdotdev/polaris` | GITHUB | IP-Datei 51d alt |
| `maximedeprince/variance` | GITHUB | Größe: 0 IPs |
| `noctiro/nixos-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lethek/FluentCertificates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `L0NE-6/Raccoon-Daily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MagicTeaMC/CatchBall2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jdavid77/home-cluster` | GITHUB | Größe: 0 IPs |
| `tolkonepiu/keencli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alsyundawy/NotepadMac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alsyundawy/SparkleSFTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alsyundawy/SparkNotePad` | GITHUB | IP-Datei 27d alt |
| `alsyundawy/PHP-PDNSManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx` | GITHUB | Größe: 0 IPs |
| `iss4cf0ng/Nday-ToyStore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axllent/silverstripe-scss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chaishpish/free_server_v2ray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tznthou/claude-prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/railrailrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EnosElinsa/mec-research-wiki` | GITHUB | IP-Datei 30d alt |
| `goergen95/seapig` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LittleJake/server-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gvatsal60/Linux-All-In-One-Update-Script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `currentai-org/alpha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/sylvode-plugins` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-voice-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/voice_talk_realtime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openprx/prx-voice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/Omada-Webhook-to-Discord` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `limithit/modsecurity-rule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaskjer/TwitchSentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnnoyTech/AndroMiner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dees91/posato` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertpakalns/redline-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rodolfoconcepcion/unifi-udm-pro-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwisp/ansible-openwisp2-iptables` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GhazaGG/Game-Sound-Effect-for-Claude` | GITHUB | Größe: 0 IPs |
| `Correia-jpv/fucking-golang-open-source-projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cerberus-Cyber-Consulting/DetectionRuleHealth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andersonmavi30/docker_network_automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/terraform-aws-zpa-private-service-edge-modules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jupyterj0nes/faramir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Correia-jpv/Correia-jpv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actuallymentor/chainlist-rpcs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/moecounter.js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikopbx/ModulePT1CCore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thonicdev/kubetower` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctaner/kobi-cti` | GITHUB | IP-Datei 45d alt |
| `gridinsoft/mcp-inspector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/CVE-Publishing-Time-InfoGraph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnonShield/anonshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `btkostner/infrastructure` | GITHUB | IP-Datei 45d alt |
| `anothaDev/zyxel-nwa50be-openwrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rajtiwari0202/VajraDNS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `celikfana-lab/anubis-solver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duongdev/glkvm-web-enhancements` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `M45-Software/M45-Core-Firmware` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiverKawa271828/nura-meizu-m2381` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HeyNaija/heynaija` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actuallymentor/babysit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zhlcba/dsh-raccoon-connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexwaibel/home-ops` | GITHUB | IP-Datei 206d alt |
| `Syxhen/v6watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ekylibre/fourmy` | GITHUB | IP-Datei 28d alt |
| `romainmarcoux/romainmarcoux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rihemfathallah/ris-assisted-uav-cognitive-radio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Opnwall/IPFire-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metril/ha-glinet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corkami/pics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ispras/qemu` | GITHUB | IP-Datei 3551d alt |
| `a0rtega/pafish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misterch0c/malSploitBase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keithjjones/hostintel` | GITHUB | IP-Datei 3731d alt |
| `sroberts/malwarehouse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rurik/Noriben` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `google/binnavi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmersonElectricCo/boomerang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hiddenillusion/AnalyzePDF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `plasma-disassembler/plasma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `williballenthin/EVTXtract` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brad-accuvant/cuckoo-modified` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x64dbg/ScyllaHide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rjhansen/nsrllookup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashishb/android-security-awesome` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hellman/xortool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robbyFux/Ragpicker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fireeye/stringsifter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cisco-Talos/ROPMEMU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lmco/laikaboss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ytisf/theZoo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neo23x0/yarGen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codypierce/hackers-grep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nbeede/BoomBox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uppusaikiran/yara-finder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LordNoteworthy/al-khaser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jpr5/ngrep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rocky/python-uncompyle6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ytisf/muninn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnnykv/mnemosyne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tklengyel/drakvuf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phdphuc/mac-a-mal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `9b/malpdfobj` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tomchop/malcom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CapacitorSet/box-js` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FGRibreau/mailchecker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vstinner/hachoir3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sam-caldwell/samcaldwell-info` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vandaliquidity/armed-into-the-song-dynasty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cpyeoman-crypto/project-25-26-seravo-0-sapor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nebula-operation-station/nebula-operation-station` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `christopherwc/netplanner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeesshhhh/HHz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FerretMedia/linker-edit` | GITHUB | Größe: 0 IPs |
| `aspauldingcode/SystemSettings2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UCNDanny/kreutzmann-img` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DrDustinEdwards/devkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silvanalig95-cmd/Rimworld-Helper` | GITHUB | Größe: 0 IPs |
| `kyvo-app/kyvo-app.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hebelmx/Cubentia` | GITHUB | IP-Datei 24d alt |
| `Dugongue/MathProofs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nadasaidani63/RASTSYP14` | GITHUB | Größe: 0 IPs |
| `MitKIprogrammieren/Schichtlohn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kalika0208/Adversarial-Market-Making-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sohan2311/FPGA-based-CKKS-Homomorphic-Encryption-of-Audio-with-Bootstrapping-using-Cloud-in-Zynq-7000` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v1kt0r-ux/pr0tun1.2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devonflap/RYNOSCAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luthorwa/walrus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wiloon/baton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdalmobinz-max/Smart-RPC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sadiqalisayedgit/himaya` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `premsairock0/Version3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanstraits/BL-Picklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GitHixy/ProAutoInviter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `o-cassad0r/artextest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bintangwp99/starai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `romadrugov/tafl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Badrootz/0roboros---HackITall-DB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoshCollis/wolf-lutris` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kodie4004-coder/grok-desk-paper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `w116tjb/nmap-primer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `javoprog/Swords` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yqwz1/hackathoon-team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `barefacedstorm/pockethole` | GITHUB | Größe: 0 IPs |
| `ebnimaa/hummingbird` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OrxanImanov/XudumaniRecon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SkillzBench/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `claudio140178/libs-referencia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ryvexam/BoothSoft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `venkatesanps/top30ongithub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prolayp7/ai-customer-support-quality-platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dbrvsk-git/creatio-geo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jamesbas/foundry-m365-method6b-apim-chargeback` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meteoriskitalia-netizen/MeteoRisk-Light-v2` | GITHUB | Größe: 0 IPs |
| `gutierrezsebasg/Linux-SOC-Labs` | GITHUB | IP-Datei 83d alt |
| `paulfayres-dev/EMToolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fcshen/news-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `disciplex8403-art/COIN_MODEL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xpnt0/tudo-unintended` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stevenoctopus/scapewatch-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `resanul/Nulvix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `albinoJimy/kamba-plataforma` | GITHUB | IP-Datei 41d alt |
| `ifeelsam/frakx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OnelongX/ESP32-S3-PrintServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parijat007/parijat007.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `THEpranavsomalraju/internship-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `framevoid1312/motion-shelf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MyckasP/agent-permit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markeljan/anonl-chat` | GITHUB | Größe: 0 IPs |
| `foosint/road-alerts-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sozialwelten/werkzeuge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `techtsantana/calculadora-puntos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JFeffe/Sigma2040` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kartik-061/Sentinels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khant735/WCW-Backstage-Assault-RECOMP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leomuguchia/Torlanes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shailu2005/yubi-Adversarial-Market-Making-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raitoxlol/teresis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sssstavrossss/gym-bro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neilhutabarat/lifegame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sg-nation2001/reelbot-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhumika242005-stack/yubi-voice-agent-safety` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tentac0la/psxmaker` | GITHUB | Größe: 0 IPs |
| `harshapex2003-byte/Frency-World-POS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Normods12/Cold-scrape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Babiosik/ReacTank` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashenafi-Bancha/shiromedatibebfc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reserve85/DartsClubPortal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Malwa-re/Bombay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `go-gitsafe/gitsafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Flotrpy/Aero-RLMPC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sai-Hiren/TEAM-ARGUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chr0l/AgentBugHunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fertamax/verdict` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaxRecursion/CSVToParquet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PlatonovTimur/Stomatology_Pearl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rubix-labs-hq/arya` | GITHUB | IP-Datei 25d alt |
| `claudiafarkas/hackathon-stan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaulChristophel/docker-redis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PurdueEsports/spectra-ocr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaravmarfatia-png/GSEF-ISEF1` | GITHUB | Größe: 0 IPs |
| `allyssaacevedo3/Allyssa-s-Grad-Booth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mbambosiphiwamandla-prog/Phishlens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Geosthetic/SunsetSail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xxxistaken/kube` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityamehta98/Job-Buddy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `djpayne242/ticket-junkies-2.0` | GITHUB | Größe: 0 IPs |
| `miolini/openphoton` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rainer-tammer/decode_cer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `belkassaby/provenflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Imran-Munge/DISCHARGE-SUMMARY` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mozgovojilya9-a11y/Deal-Radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kalyan-Deva/paper-trail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lorefile/lorefile` | GITHUB | Größe: 0 IPs |
| `praneethkkrishna-ship-it/docmemory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ohackercego/Datheon_Application_Security_API_Pentesting_Internship` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomas666-beast/vegvisir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jd164/xiaomi-mi-tv-stick-mdz-24-aa-recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tarini-27/MediaMind-GenAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BizzBookz2000/crate-xl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xNexuz/ko-rema` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bombicoder/ELMDash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LuminaryHype/Luminary-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bromenie2026-commits/Cointracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibazhyn/claude-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dukes0O/the-duel-remake` | GITHUB | IP-Datei 73d alt |
| `Old-GenS/dsh-vm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thejackwar/signal-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daddyg88/Starling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `builtby1n0s/R.S.P.A` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajderniz/firmas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `initmartin-skills/catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rzalevsky/n8n-automation-workflows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryan20151/Linux-Log-Forensics-FIM-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `worstenbrood/Klangkern` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ruapotato/hamnix-micro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Berserk-hub150/NetForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Plasmanadesign/RobRun-SessionCacheCleaner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SHAZAN01/pauseguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tusharvaishya222/SUTRA-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sabrinamammino/Data-Visualization` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pirchh/considerate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `franzenzenhofer/fardesk-open-source` | GITHUB | Größe: 0 IPs |
| `bytecoinBCN-community/bcn-stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sayandeep0212/Media-Island` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dog-monitor/dog-monitor.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JJC3321/Agentic-Finance-Hack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KahlubDev/kahlubdev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `howardhayden/fogofsea` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vtttech/standardnotes-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bladeplayz4996/nexus-main` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sweet-Papa-Technologies/FoFo-Sweeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olivermediagroup/roomcraftai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ngoubier/StepSeq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geisera/map-maker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikjbi/nervus` | GITHUB | Größe: 0 IPs |
| `modularizer/gopher-slingshot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zyadmohamed88/SANS-SEC-511` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-show-rig/esphome-midi-usb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adityaakr/proteus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harikrish13/campus-events` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `normahubcc/multi-agent-starter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zAyman01/masroof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshith1432/agricultural-equipment-water-irrigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bishalu/agent-skill-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bjharbison/defiled` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dom428/hallow-printer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xam-dev-ux/quantum-canary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Musaroz2000-ship-it/freeagent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cgore/decaf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kiyan12121/orion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sehoual55-lab/iptv-playlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `originhub-cloud/marrequeiro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheTactician18/Veil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Code-Pause-Inc/QuackXide` | GITHUB | Größe: 0 IPs |
| `beer-sakthai/Sak` | GITHUB | Größe: 0 IPs |
| `donfuldauer/kilohertz-pinball` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgkvibez/mgkvibez` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helixml/ebpf-djinn-microverse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `go-authn/bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SID-2006/Data-Science-mini-projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MFaiqKhan/p256check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `404SecNotFound/Keymaker-v2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffbaumes/pianny` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `phuongdtt194-wq/raccoon-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Maxwellian0/MacroScope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trillion-X/trillion-workshop` | GITHUB | Größe: 0 IPs |
| `AndrewK-orka/slova` | GITHUB | Größe: 0 IPs |
| `DustyStudy/DustyStudy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdjayedgazi/HelpDesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `powerup33/azure-cost-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `walidreg05/CRTA_Writeup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fibtecltd/fibtec-docugen-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bearenbey/hyppuccin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jayrr-Dev/Reddit-s-Game-of-the-Day-Hackathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atrisorb/reforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hami-K/heatlog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nitishub/llm-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chuansuodiqiu/watch_repos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josealm77/miniguardian-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kinshuk18/netsim-rt-csl559` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boongledevelopment/BoongleEnchants` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ideo-org/humbled` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Calafan/ScatoloneQuintet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dattuxd/Shruti-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arshiaghaffari/runfoil` | GITHUB | Größe: 0 IPs |
| `SallahTech/argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Laragopher/rut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarba04/wisushi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SaniAdamou14/AuthBench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jer-Power1/Mobile-Game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jourdanrombough/blackhat-seo-terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitrateinfosec/observatorio-bitrate` | GITHUB | Größe: 8 IPs |
| `EngEleLuiz/Gridsense-simulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maflatv/Isaac-MultiTracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MichaelKirgus/UnifiedNetworkManager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Poltergeist-Team/poltergeist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ant-ciuffreda/homework-5-Lucene` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omsoni18/Internconnect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NacuS23/Cybersecurity-Learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madisionwebstudio/Katharishma-Cleaning-LLC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EugenSleptsov/prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Loriens22/Beyound-Endurance-New-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoaquinHernandez/mcp-agent-auditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JaiPrakashVI/ai-link-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manjunathhk/social-card-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tadki/godot-qa-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cabezoide/cti_daily` | GITHUB | Overlap zu gering: 0.6% |
| `PCWisse/automatic-downloader` | GITHUB | IP-Datei 70d alt |
| `gabrieleviolait/starfront-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bitflora/hash-finding` | GITHUB | Größe: 0 IPs |
| `brunosouzas/stackledger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vukedd/jb-hackathon` | GITHUB | Größe: 0 IPs |
| `rakshitp18/Yubi_Challenge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sheel2007/OMEGA-WB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myronsi/messenger-moderation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cosylanguages/COSYdata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H4D-Silent-Sentinel/roaree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ReenkRathod/yubi-VoiceGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `foenix2018/pink-war` | GITHUB | IP-Datei 23d alt |
| `msorenss/mbl` | GITHUB | Größe: 0 IPs |
| `diki023/long-tail-risk-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `password162156/sentinelaudit_AUDIT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amber67-git/classdesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dan-netrunner/netrunners-blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somebody-is-too-good-2/clan-performances` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stillgbx/genealogie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v0rein/fintech-incident-lab` | GITHUB | Größe: 0 IPs |
| `jayrdeaton/React-Native-Game-Shell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thassanai546/VulnCard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Riteeswar/campus-lost-found` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nclan1/52wav-progress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andre-pb/carboncoach` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `htchamblee/MDATK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rayaan-Raza/TraceLearn` | GITHUB | Größe: 0 IPs |
| `lewei-data/concentric` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H4D-Silent-Sentinel/tango` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `congminh1705/IT-Operation-Hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `machavinay33/Shiv-khailasa-township` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChristophKomenda/ChristophKomenda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `venkat090703-debug/amazon-india-sales-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `easybe/linux-wifi-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Schtumpfnagel/officialpost-news-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seppolanden-debug/303` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunilt808/YDU-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agodiniz/figsom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Solarity-AI/system-stats-widget` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `holroydchase-afk/studio-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bigfatfigtree/Signl-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thinleynorbu610-coder/Thinley-Norbu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cristiangirlea/jobpilot-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Helloitsalia/WordBloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `malikalok1212212-coder/malik-ganteng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ellmos-ai/open-ocean` | GITHUB | IP-Datei 53d alt |
| `erikvullings/procyon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2urn/works` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuanlongdong/PIPU-MemeCoin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmlagatuz/starapple-apps-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `squirrelosopher/nemaleba` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lakshyasinghal08/AI-Startup-Idea-Validator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VishalDeep1377/zevra-official` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nzf210/nafaz_arb_v3_1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Caelvanost/pf1-automation-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ghostnode-labs/ghostenode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `singhdeepaks2293/molecule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joetheproz5/power-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `uahnbu/word-rush` | GITHUB | Größe: 0 IPs |
| `triwahyu45/ARSENAL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hruthik9/snapetite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexbrxdley/Bradley-Analytics-Software-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vivo0982136455-dev/lao-kip-gold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhiroy00/codinghubs` | GITHUB | Größe: 0 IPs |
| `crescentmoongr/crescentmoongr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Reinerbroww/Credora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stephenlclarke/meridian` | GITHUB | IP-Datei 9d alt |
| `arrakistacos/btc-patterns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bvssem/finsight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lgonzalez-silen/stalwart-homeserver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omniversodigital/omniversodigital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epicstudiohelpdesk-arch/GYMDECK` | GITHUB | Größe: 0 IPs |
| `badrinath696/AutoCut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diniaw007/n-queen_P1_09` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcel925/ai-video-editor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rishi2378/Svayamprahari-An-Agentic-Powered-SQL-Injection-Detection-and-Prevention-using-Ensemble-Learnings` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mariomele/blender-product-video` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vhelke/ipblocklist-geofiltered-aggregator` | GITHUB | Sammel-Kopie: nur 0.0% eigene IPs (min. 2%) |
| `astraquantlabs/Mail_Mod` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sourav81R/campus-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anonymous-Arya/RedKross_Task_3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LarsArtmann/nix-email` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/WindscribeWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `is-hp-is-mad/fucloudflare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keshmaSalgado/secure-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RishavK1811/rishav-cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `graphworlok/cve-2021-35394-ecosystem` | GITHUB | Größe: 26 IPs |
| `inamullah06/inamullah06.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toolsaoffical-ssss/mrsaqib242` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benyyeks/Stellun-explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaxiNiz/Profile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HugeFrog24/peertube-plugin-profile-link-review` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Delkatonne/Academie-Diplomatie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AspectionStudios/sovereign-agentic-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InfiniteLoopEnjoyer/mail_on_rails_admin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashverma99/rag-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Older-Statler/CyberDashboard` | GITHUB | Größe: 0 IPs |
| `PolarizedSystems/Security-Operations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helmy7864/helmy7864` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metadatastician/svalinn` | GITHUB | IP-Datei 27d alt |
| `keithknott26/nexal-connector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jjjwelch/Mortal-1-Android-TV-Box-RK3528-3518-Custom-FW` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Farhandir/CrowbarAF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `a32116150-ctrl/verify402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tanandscore/arcade-points` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chiragsingh-profile/chiragsingh-profile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khatebmadhar-eng/SOC-Fast-Triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wn-mitch/one-sixty-two` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vvivekvyas/SKIT-IOT-2023-2027-F-031` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PaddySun/wink-wp-gatekeeper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaadarsh1337/aaadarsh1337` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffthebever2/gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityajha2004/campus-connect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gpt4omni/unsolved-crypto-puzzles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrYellowOwl/SentinelAndroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shourya-Sinha/shourya-sinha-gallery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pikiko14/aolatam` | GITHUB | IP-Datei 22d alt |
| `guidocauli/corehack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dotgibson/dotfiles-Debian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shuvamjana1-ops/SENTINEL_1.0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/sefinek-i18n` | GITHUB | Größe: 0 IPs |
| `hrtar0305/NovelFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/KalmanCVE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulgarg55/northstar-digital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `circuitminds-labs/quettabyte-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yola-org/aws-infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `janpuc/home-ops` | GITHUB | Größe: 0 IPs |
| `Blaakan/farever-bench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `apoorvagidroniya/5g-iot-intrusion-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usmanqasim1468-cloud/donot-apt-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FightMan01/gl-xe3000-op25` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `365zakia/scamcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tarwaredarshan2-a11y/00_ERI_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/SeaHawksML` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityaraikar5555-collab/NetGuard-AI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jeremiah-D/webhook-relay-ts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kalvin1506/DDOS_Mitigation_System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `woodleighschool/woodstar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/BitTorrent-Tracker-List` | GITHUB | IP-Datei 69d alt |
| `CaiSre/QBotMessager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Uncle-Disturbo/router-geofilter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arthrod/redline-endpoint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Koushik-Katkam/Koushik-Katkam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sg16-hub/Scam-Sleuth-Mobile-App` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedforge/antislop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kistapuram/trustshield-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oussamaboukenze/patch-room` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thameemhub/thameemhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hassanaliff-ai/browser-extension-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Acture/homebrew-ac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blaineam/Shepherd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WeixinChen98/LLM4Rec-Papers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rudraj9/veri-forward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/dns-rootzone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manjithasbandara-prog/PhishGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `T145/black-truffles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Git-mahek/onyx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scriptzteam/rfcs` | GITHUB | IP-Datei 494d alt |
| `MahoCommerce/maho-l10n` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chasebuilds/doc-diff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soenneker/soenneker.cloudflare.validators.request` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atimics/runner-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justcamop555-pixel/HookIP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/cve-purl-usage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `romainmarcoux/pages` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clementmouchet/merlin-airprint-canon-mg6100-series-oss` | GITHUB | Größe: 0 IPs |
| `caycehouse/home-ops` | GITHUB | Größe: 0 IPs |
| `vuthevinh2125/vuthevinh2125` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kurtag01/Roam-Router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tasneemalhussain/tasneemalhussain` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `boredpolymath/Block-Docket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Manaiakalani/rainier-bandit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frc-fr/palo-bug-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VRFAUSTO/TCC-Classificacao-Trafego-IoT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `T145/chess-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucka605/iot23-flow-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tmuniz570/enterprise-fleet-management-showcase` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nathan818fr/unifi-network-standalone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ijele-don/stellar-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Santos-008/INTERVALO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sahamon-141/Capstone-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ddrimus/docker-operator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/secret_broadcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sheryar827/fl-iot-trimming-weighting-archive` | GITHUB | IP-Datei 55d alt |
| `nephosolutions/terraform-google-cloud-armor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ParallaxCoreDevelopers/parallax_wallet_miner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dollson-me/Cyber_Infrastructure_Technology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jimmeebingo/qoder-mcp-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryokn/azure-certs-study-ja` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryokn/claude-certs-study-ja` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0-draft/php2shell-anatomy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wouterbouvy/home-ops-old` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GFocacetti/protondb-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PurseChicken/helm-charts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mindattic/OpenCredentials` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vancoder1/scriptsnitch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bhakareashutosh/denial-of-wallet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xelitesystem/secrets-leak-response-runbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xelitesystem/incident-runbook-skeletons` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Weznovskii/skim-deck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ooooooomygosh/wireless-dataset-atlas` | GITHUB | IP-Datei 29d alt |
| `nnaulia/condor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SylphxAI/talos-images` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdamBaali/transparency-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShadowWhisperer/NoRemote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stalyn21/IDS-SCV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actuallymentor/gratis-dolist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `William-De71/gladys-asuswrt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/easy-sitemap-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgunjan/o1-netconfd-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `floreabogdan/sentinatul` | GITHUB | Download-Fehler |
| `archivounix/homelab-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anastanveer653/terraform-aws-starter-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `newsmoneymaker/poolpayminer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maringelix/tx03v2` | GITHUB | IP-Datei 52d alt |
| `not-average-joe/dsh-mindwrite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maringelix/dx03v2` | GITHUB | IP-Datei 50d alt |
| `ravisimhabn/MATLAB_script_Energy_constrained_GFDM_Optimization_6g` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ravisimhabn/aps-gfdm-6g-isac-riemannian-manifold` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ddrimus/ha-tper-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actuallymentor/.agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProperProperProper/mlx-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krulsenpai/diffy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `googlesky/CVE-2026-116196` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Terra-Online/Atlos-Blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DivyeshSenjaliya/cryptopilot-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ezo-mas/Watcht` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RyanH-sudo/ninjatoolkit-case-study` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aquistusfami/Marmot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlphaJack/homeassistant-zyxel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vpsranklab/jfcloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/merkle-tree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2civics/Asus-Nat-View` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HCDestroyer/horus-flow` | GITHUB | IP-Datei 58d alt |
| `CarpediemDyn/njust-zj-openwrt-campus-autologin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kestra-io/plugin-netskope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scottbrown/relay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lentago/betula` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThorstenSauter/mta-sts-eineweltladen-villingen-de` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmediatech/sentry-edge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ddrimus/steam-adopt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anwarj03/Wazuh_Basics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azalexa/Microsoft-Defender-Certificate-Renewal-Checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArtemioPanzini/stopscroll` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mapmodelers/dvcl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanrishi/terraform-provider-glinet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Protocol-Nok/stellar-tripwire-corpus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FrancoJim/sample_code_3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pillow8/interest-watchlist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `michis0806/ha_ulte_sms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r3zgames/jimothythegame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jacky-0227/openwrt-asuswrt-vlan-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roldychn/nightjar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pittzhang20260507/vps-qga-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/balloon-hashing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/balloon-hashing-kotlin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `baud-9600/openwrt-nwa5123` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sushildalavi/sourcery` | GITHUB | IP-Datei 191d alt |
| `Lupo-SysAdmin/JALTRIX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LolipopJ/ffxiv-momotalk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leonlsec/SOC-Detection-and-Incident-Response-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `austin2153/atlas-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fredax07/filmtracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wyiky/xdr-bright` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gulasch404/ha_zyxel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LyricsGod/luci-app-tingshu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-New-Zealand/wordpress-upgrade-race-checker-nz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Australia/wordpress-upgrade-race-checker-au` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Canada/wordpress-upgrade-race-checker-ca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Canada/dmarc-spf-guardian-ca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-USA/wordpress-upgrade-race-checker-us` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-UK/wordpress-upgrade-race-checker-uk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-France/wordpress-upgrade-race-checker-fr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Italia/wordpress-upgrade-race-checker-it` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Mexico/wordpress-upgrade-race-checker-mx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Espana/wordpress-upgrade-race-checker-es` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Portugal/wordpress-upgrade-race-checker-pt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Brasil/wordpress-upgrade-race-checker-br` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MarcusESTC/elastic-sqli-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sololys/epistemic-architectures-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khadafigans/Magento-StyleSmuggler` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GaryOAO/meshroam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vulpurr-network/vulpurr-pool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `unmango/pulumi-talos-native` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/toy_password_cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `usausa/raccoon-auto-port-forward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `casperbiering/ha-unifi-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/RiskAnalyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manea/nis2brief` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RatulSikder97/hostwarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefancrain/infra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/take_a_shot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ismoilovdevml/hangar` | GITHUB | IP-Datei 26d alt |
| `jgamblin/turkey2nap.org` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `googlesky/CVE-2026-134816` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `li-ruijie/stunnel-static-mips64` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eabusham2/asuswrt-merlin-flowcache-doctor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eabusham2/asuswrt-dynbq-v3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zenvara-platform/apt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akoffice933-maker/pto-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/malkontenci.pl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/resx-cleanup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/random-emoji` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/random-animals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/vstarcam-eye4-viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `metril/ha-glinet-comet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlungisi707/ansible-vyos-fabric-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salininehara2003/Network-Monitoring-Dashboard-NOC-style-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khaled970r/snort-ids-deployment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlknn/watch-list` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/microsoft-security-protected-architectures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/essential-eight-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EasySec-SMEs/core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitsurutech/lab-password-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fboiero/artex-caso-de-estudio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2TimesMeta/koolcenter_ddnsgo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zscaler/zscaler-nss-azure-bicep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BrooklynBanana/zabbix-templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mayli/microvm-kernel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bittu5134/NetShip` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dayasinghchauhan/serverless-soc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shain-sec/wazuh-windows-endpoint-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LittleJake/LittleJake` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefinek/sefinek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Technically-Possible/isac-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/2026CVEBlog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jgamblin/H12026CVEBlog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gottschalkfelix4-source/easyradius` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gentryov/interserver-vps-review-cn-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beardthelion/egress-plane` | GITHUB | IP-Datei 51d alt |
| `karimrabiee/AWS-Secure-Scalable-Web-Application-Architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sleepinstead/CineTrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stefanossq/OntoCSIRT-v7` | GITHUB | IP-Datei 30d alt |
| `jgamblin/FirstForecast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BlxckJack0/Wordpress-Website-Takeover-smol-THMLAB-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brianpavane/zscaler-ztgw-aws` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mihirchandra10/network-projects-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hymzh945-hash/clausediff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `donxud/NoisyTCP-Blue-Team-Playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeanmichel4121/network-protocols-expert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bender1011001/GeoAnomalyMapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siakhooi/apt-termux` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ex3lite/DisplayPolish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CLIS-WPI/isac-wall-pilot` | GITHUB | IP-Datei 37d alt |
| `jvch0512/pcap-triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jvch0512/trifecta-guard` | GITHUB | IP-Datei 22d alt |
| `Logihertz-Systems-OPC-Pvt-Ltd/lh-logimail-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Logihertz-Systems-OPC-Pvt-Ltd/lh-env-sanitizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `think-now-ideas/HomeLines` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openwaf-dev/deploy-agent` | GITHUB | IP-Datei 28d alt |
| `WeekAhrin/traceql` | GITHUB | Größe: 0 IPs |
| `sefinek/sefin-one-dark-theme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pJijesh/incident-response-and-dr-playbooks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AayushhMishraa/rewind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ckarefulon/dsh-providers-hub-enhance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DL1TJ/fm-ft8-skimmer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stefaweb/xymon-rblckeck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/NezhaEDRAndroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axllent/ghru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FMainz/IPFire-API` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AakashBhat1/zeroday-intrusion-detection-ssl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enriquemontalvomejias/enriquemontalvomejias.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isazajuancarlos/tumbaga` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-janghoon/sidebar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `9-Security/NAS-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/BalloonHashing.jl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shbu/shield-cm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toprakkara/open-surgeon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `23hp/immutable-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adampielak/wazuh_custom_rules` | GITHUB | IP-Datei 479d alt |
| `MZ-Gen-Labs/WebRevisionDesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cacan/skill-flint2-router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bydundar/Ulak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ooguz/picogit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idham-id/ris-isac-drl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nushypool/npminer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TomHaoZi/TomTrader` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shnrqpdr/sentinel-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SchooiCodes/uxm_r` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdfadhih/home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hanssoto-cyber/linux-hardening-ids-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actuallymentor/gratis-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxinebotturi/R5C11` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `X1pheR/asuswrt-mcp-legacy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `actuallymentor/less-lazy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hitarthbuilds/confident-extract` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrnaeem4/laras` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bright-cn/parsing-xml-with-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sbkuehn/talos-proxmox-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elliotwutingfeng/ccwc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rootless-Ghost/ClusterIQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erh3560/full-school-db-leaked` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MagicTeaMC/maoyue.tw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poaspergillus/soroban-events` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axllent/composer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moradiya-neel/securecart-aws-security-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moradiya-neel/foody-woody-secure-aws-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corifeo/VulnState` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BrAiNeeBug/VigorDSLMonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `santenauta/iliad-unifi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `achandy3/mini-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DuGengXin/Soft-Router` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robert-palka/ai-soc-assistant-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anwesh-Mahapatra/elastic-detection-as-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lex0xF0C/incident-chronology-studio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Morphilab/thefoxup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bartpmika/letsencrypt-duckdns-globalprotect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faizanjutt473/Multimodal-Document-Extraction` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arthrod/n8n-nodes-docx-diff` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JinjaGames/JinjaMine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kioski22/Redundant-Network-Failover-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eminaydin19/Nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zone-Xploiter/minishell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,838 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 1,600 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 1,618 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 462 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 281 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 198 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 16,934 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,330 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,719 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 6,978 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,637 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,351 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,230 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 209 | 12.8% | 109 | 2026-11-29 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 511 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `mohammedcha_proxripper` | GITHUB | 52,471 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 113,099 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,508 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,387 | 0.2% | 36 | 2026-07-05 |
| `xploits3c_vortex` | GITHUB | 348 | 68.1% | 21 | 2026-12-05 |
| `cbuijs_accomplist` | GITHUB | 110,730 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,066 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `ankaboot_source_email_open_data` | GITHUB | 499,127 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,375 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 79,265 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 330,520 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 247,349 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,406 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 581 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,019 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,617 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,294 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 32,769 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,153 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 471 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 156,933 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `solproxy_sol_free_proxy_list` | GITHUB | 725 | 90.5% | 11 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,964 | 2.4% | 9 | 2026-07-05 |
| `nwiecz_c2intelfeedsfgt` | GITHUB | 23,568 | 0.9% | 9 | 2026-12-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 367,968 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,238 | 1.9% | 7 | 2026-11-29 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 763 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,892 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `turntuptechnologies_iocs` | GITHUB | 4 | 97.4% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 103 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,753 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 98 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,345 | 76.5% | 3 | 2026-08-09 |
| `dxc_0_malicious_robots` | GITHUB | 139 | 71.2% | 3 | 2026-12-05 |
| `naravid19_php2shell_ioc` | GITHUB | 294 | 30.6% | 3 | 2026-12-05 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 61,371 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 146,388 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,537 | 48.5% | 1 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,937 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 182,154 | 64.5% | 0 | 2026-05-30 |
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
| `cercatrova21_blocklist` | GITHUB | 9,229 | 44.4% | 0 | 2026-08-08 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,649 | 2.7% | 0 | 2026-08-10 |
| `oktayalver_siberkapan_list` | GITHUB | 34,709 | 23.4% | 0 | 2026-08-12 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,125 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 23,984 | 20.6% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 48,252 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,296 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,072 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 727 | 32.4% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,148 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 199 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,804 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,248 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,124 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,326 | 41.2% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,005 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,773 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 390 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,698 | 37.2% | 0 | 2026-12-01 |
| `gennadii75_sml_network_v2` | GITHUB | 344 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |
| `olizimmermann_decoyra_threatfeed_nginx_deny` | GITHUB | 1,062 | 66.7% | 0 | 2026-12-05 |
| `mwr_cybersec_ai_driven_attack_tracker` | GITHUB | 28,356 | 0.6% | 0 | 2026-12-05 |

---
*Generiert: 2026-12-05 20:21 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 1.0 min |
| GitHub Fresh Discovery | 2.1 min |
| GitLab Discovery | 2.2 min |
| Bestehende Feeds refreshen | 3.9 min |
| Kandidaten bewerten | 6.1 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 1,262 |
| 3-Vorfilter | 7,986 |
| 4-Pruefplatz | 1,905 |
| 5-Bewertung | 1,076 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 263 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 243 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 118 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 104 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 98 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 73 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 5,836 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 1,272 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 429 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 141 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 135 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 101 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 1,905 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 939 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 74 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 53 |
| 5-Bewertung | kein Dateibaum (API-Kontingent/Fehler) | 3 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 2 |
| 5-Bewertung | abgelehnt: Sammel-Kopie: nur N.N% eigene IPs (min. N%) | 2 |