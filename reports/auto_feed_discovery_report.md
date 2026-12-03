# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-03 18:10 CET (Europe/Berlin)

**Suchmodus:** nur Honigtöpfe (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **2770** |
| davon GitHub (Topics+Code) | **2728** |
| davon GitLab | **42** |
| davon Awesome-Lists | **183** |
| Tools/Libraries vor Eval gefiltert | **180** |
| davon Hard-Reject (awesome-Liste etc.) | **31** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **1474** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **560** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **560** |
| davon angenommene Repositories | **1** |
| davon abgelehnte Repositories | **559** |
| Neu angenommene Feed-Dateien | **1** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **145** |
| Abgelehnte Repositories (dieser Run) | **559** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **146** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **179357** |
| SQLite-Refresh-Cache-Hits | **73/145** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **437** |
| Repo zu alt (>30d) | **61** |
| Falsche Größe (<30 / >2,000,000 IPs) | **32** |
| IP-Datei veraltet (>21d, Proxy >5d) | **29** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `raven_gt_ai_agent_attack_signatures` | 1,156 | 37 % | 0.0 % | 1 T | 678 | – | ❌ Overlap 37 % < 55 % |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `raven_gt_ai_agent_attack_signatures` | [Raven-Gt/ai-agent-attack-signatures](https://github.com/Raven-Gt/ai-agent-attack-signatures) | GITHUB | 1,156 | 36.7% | 0.0% | 46 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `maorsarusi/python_pycharm` | GITHUB | Zu alt: 1724d |
| `rivitna/Malware` | GITHUB | IP-Datei 10d alt |
| `timoschick/form-context-model` | GITHUB | Zu alt: 2397d |
| `gsdu8g9/NTP_DDoS_Python` | GITHUB | Zu alt: 4147d |
| `EFI-Demo/Endpoint-Forecasting-and-Interpreting` | GITHUB | Zu alt: 1205d |
| `eyalmazuz/ThreatIntelligenceCorpus` | GITHUB | Zu alt: 2804d |
| `cwbae10-purdue/CTI-EACL24` | GITHUB | Zu alt: 961d |
| `wanleung/hklug-sitegen` | GITHUB | IP-Datei 55d alt |
| `jakobhellermann/hk-fsms` | GITHUB | IP-Datei 68d alt |
| `BoiledElectricity/cowrie-honey` | GITHUB | Zu alt: 283d |
| `BlockchainzGurus/eth-adam` | GITHUB | Größe: 0 IPs |
| `ultrasaurus/flash-cve-analysis` | GITHUB | Zu alt: 2540d |
| `abhirup1707/FootballGame` | GITHUB | Zu alt: 107d |
| `mozartfish/search-engine` | GITHUB | Zu alt: 305d |
| `andre15silva/LMEIC-A` | GITHUB | Zu alt: 722d |
| `Simpag/Search-Engines-Course` | GITHUB | Zu alt: 981d |
| `mushfiqur47/test` | GITHUB | Zu alt: 2751d |
| `HTTPS-GitHub-n/Creating-Crafting-Recipes-` | GITHUB | Zu alt: 876d |
| `HTTPS-GitHub-n/Communication-Protocol` | GITHUB | Zu alt: 876d |
| `HTTPS-GitHub-n/TRANSWIKI` | GITHUB | Zu alt: 876d |
| `RocketGod-git/Flipper_Zero` | GITHUB | Zu alt: 309d |
| `A3h1nt/Dnsrr` | GITHUB | Zu alt: 1585d |
| `7h30th3r0n3/Evil-M5Project` | GITHUB | IP-Datei 848d alt |
| `SHUR1K-N/Flipper-Zero-BadKB-Files` | GITHUB | Zu alt: 825d |
| `dnif-archive/trigger-freshdesk` | GITHUB | Zu alt: 2733d |
| `gustavorodr/fde_luks_lab` | GITHUB | Zu alt: 364d |
| `charlietech255/cscaner` | GITHUB | Zu alt: 77d |
| `burakd81/bsvg` | GITHUB | Zu alt: 1560d |
| `mattbtr/HackingMitPython` | GITHUB | Zu alt: 562d |
| `CurrenlyDying/OPSEC-DEMON` | GITHUB | IP-Datei 23d alt |
| `shivaamsingh/CyberSentinel-AI` | GITHUB | Zu alt: 180d |
| `ojxl/Splunk-Detection-Lab` | GITHUB | Zu alt: 71d |
| `marcoss0ft/ai-techacker` | GITHUB | Zu alt: 58d |
| `Z3BRO/FzDumps` | GITHUB | Zu alt: 1412d |
| `JonasDallmann/abuse-sender` | GITHUB | Zu alt: 692d |
| `DogSoulDev/aresitos` | GITHUB | Zu alt: 426d |
| `Rrp14/Logia_ai` | GITHUB | Zu alt: 235d |
| `nirajmaharz/Splunk-Detection-Engineering-lab` | GITHUB | Zu alt: 183d |
| `sloth632/Bruce-Scripts-Heaven` | GITHUB | Zu alt: 43d |
| `peregrine-hammingbird/incident_ai` | GITHUB | Zu alt: 317d |
| `Abhiijit-06/Secops-guardai` | GITHUB | IP-Datei 31d alt |
| `dantavares/RouterOS-Scripts` | GITHUB | Zu alt: 739d |
| `AbdulAHAD968/EV-Charging-Ecosystem-SOC-OCPP-1.6-J---prototype` | GITHUB | Größe: 0 IPs |
| `ADolbyB/flipper-zero-files` | GITHUB | Zu alt: 890d |
| `T1M3-30M3/RootNotes` | GITHUB | Zu alt: 230d |
| `kvx17/kvxputer` | GITHUB | IP-Datei 58d alt |
| `dinhquanglam26082004/SOC-AI` | GITHUB | Größe: 0 IPs |
| `ritvox-solutions/CyberLLM` | GITHUB | Zu alt: 43d |
| `Sorted1/FlipperStuff` | GITHUB | Zu alt: 1282d |
| `Kaliroot10/Flipper-Zero-RogueMaster-Firmware` | GITHUB | Zu alt: 1419d |
| `luckenzy/Indesejaveis` | GITHUB | Zu alt: 51d |
| `Shajan-2002/Network-Pentest-Commands` | GITHUB | Zu alt: 486d |
| `knightmare2600/d4rkc0de` | GITHUB | Zu alt: 4149d |
| `NullException0/Basic-Penetration-Testing` | GITHUB | Zu alt: 2256d |
| `kbysuser/DevProject` | GITHUB | IP-Datei 114d alt |
| `FlipperSetup/FlipperSetup` | GITHUB | Zu alt: 1166d |
| `cyberseclabor/EthicalHacking` | GITHUB | Zu alt: 673d |
| `Nipunk6/CDC` | GITHUB | Zu alt: 45d |
| `Truvis/Sentinel` | GITHUB | Zu alt: 581d |
| `oisin404/Flipper-Files-For-DEXV-Firmware` | GITHUB | Zu alt: 1412d |
| `emreYbs/Directory_Bruter` | GITHUB | Zu alt: 1076d |
| `Kaliroot10/Flipper-Zero-SquachWare-Firmware` | GITHUB | Zu alt: 1419d |
| `ASP-29/ZeroX32` | GITHUB | Zu alt: 75d |
| `BekaValentine/c2_wiki_recovery` | GITHUB | Zu alt: 1506d |
| `Mrmatiiii/FlipperZero` | GITHUB | Zu alt: 1269d |
| `Oxooi/FlipperZero_BadUSB_scripts` | GITHUB | Zu alt: 1442d |
| `Cocainer/ClippingFracks` | GITHUB | Zu alt: 1491d |
| `JMSDOnline/vstacklet` | GITHUB | Größe: 0 IPs |
| `Abolfazlrwm/live-attack-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salitress/palantir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bud668/vps-mgr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `affinity-ops/OS-Cicada` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nextrap-net/nextrap-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m8team/sendmate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `W0nIE/cowrie-digest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dl-portfolio/plugin-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Meruyert5/penumbra` | GITHUB | IP-Datei 22d alt |
| `Udinocraft/CrackLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShaikhAhmed39/ssh-brute-force-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FarooqAzamdogar/safetycatch-engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UmarFarooqueJi/Umarfarooqueji` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hrinkar01/axion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `imran1846bd/honeyprint-general-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `almericjenith16/login-attempt-limiter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arunprakash2212/SSH-Honeypot-Attack-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Febia-01/honeypot-to-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohrpw/cowrie-ti-feeds` | GITHUB | Größe: 3 IPs |
| `sai-221007/Chain-Sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nawabs11/terrarium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raghulravi08032007/NEON-Ransomware-EWS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LHMisme420/mcp-siu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dadapy04/cekdulu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `honest-honeypot/staynow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spatie/laravel-honeypot-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eko-labs/eko-terminal` | GITHUB | IP-Datei 28d alt |
| `treadcore/orreryq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ricfulop/airgap-pqc-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ini8labs/rot8` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sgarbii/medusa-bruteforce-lab` | GITHUB | Größe: 0 IPs |
| `beatrizb20480-ux/dio-bruteforce-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `riyanabeel/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adelia-pungkas/-ssh-bruteforce-rf-if-llm` | GITHUB | Größe: 1 IPs |
| `kingzic/RDP-Bruteforce-Detection.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lautarobarnech/bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joaohenrique11/medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `montimage-projects/security-rule-generator` | GITHUB | Größe: 0 IPs |
| `muhammadarqam630-afk/Distributed-Security-Log-Analyzer` | GITHUB | Größe: 0 IPs |
| `stylersnico/Custom-Naxsi-Crowdsec-Configs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sachin-sn/guard-dogs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FMBeca/mailsentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sidi-o/Sidi-Honeypot-Investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhitalrk/soc-analyst-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TinaXD1112/Like-Bees` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `princebuilds/threatlens-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Z1AD-Z/Cloud-Honeypot-Digital-Forensics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sp0ko/threat-journal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `B7X7/Honeypot-gp1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Samragya/Final_Year_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Slayerp1/Container-Honeypot-Guide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NOUFAN02/Adaptive-Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Diego-Cavalcanti-Dev/tcc-cowrie-logs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Clevis22/cowrie-honeypot-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strange2000/pot-mimo-tts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NamhyeonKo/haetae` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bebbanburg/bebbanburg` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joel-J-Leiva/Web-App-Firewall-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drtikov/microbrainsforagents` | GITHUB | Größe: 0 IPs |
| `Quixotic7/RemoteFM1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ipv64net/node64` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kajjan7610/Gods-view-sweden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wuyoscar/AISafetyHot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ValkAlvitr/HoneyKiller-AutoPentest` | GITHUB | IP-Datei 30d alt |
| `recastsystems/woof-nam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikolai-vysotskyi/lookout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ichioda/parrier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ASCoding11/ASCoding11.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pawellazarew/pult` | GITHUB | IP-Datei 43d alt |
| `Dushnilin/tachyon-ui` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tassassinno74/Broken-Arrow-Mod-Realism-Overhaul` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `celikfana-lab/anubis-solver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pyzahl/PySyzygos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hxiaowei0102-web/fc3d-bst-kill2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `injmam089/injmam089` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zapplyjobs/Visa-Sponsored-Jobs-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NeoRider12/Nackl-Digger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zakadili/nexus-3d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brodesigns/orca-session-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hxiaowei0102-web/fc3d-kill1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exobhavinss-sketch/TF-141-Heatshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GHOSTZOD12/BAITZERO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ATR-APPS/ATR-MODELFBX-APP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sumit-Chand/Dual-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oliveiratc/Grid402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HathewayWill/MPASConfigurationStudio` | GITHUB | Größe: 0 IPs |
| `HaikalSatrio/Phish-Me-If-You-Can` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hirebrianm/gossipgrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JKWY01/github-trending-hot-daily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Daddyg88/Starling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arsalan-Shamsi/Transformer-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dgsgc/astro-target-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `farmmer938-lgtm/autonomous-zero-baht` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rohinish2005/Minor_Project_07` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaikoepchen/panartic_simulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raghavkhandal72-coder/raghavkhandal72-coder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ClearGla88/HomeLynkMarketplace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wuesteon/sbom-audit` | GITHUB | IP-Datei 17d alt |
| `votecoffee/Studio5000Emulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tehas-app/tehas-factory` | GITHUB | IP-Datei 12d alt |
| `tranhoangtu-it/clawleak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RacineDeA/isomesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AI-Engineering-2026/shiraa-2026-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Theblackcat98/github-stars` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jcastanedacano/agent-zero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duttaanubhab777-code/Email-Sender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FranekJemiolo/nibgrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KyleFerrigan/TimeTil` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saivarun3407/Buggy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Satish-R01/Cybersecurity-Projects` | GITHUB | Größe: 2 IPs |
| `devonflap/RYNOSCAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shardfall-Dev/Shardfall` | GITHUB | Größe: 0 IPs |
| `Ruvelo/laravel-feedback` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `J87NL/laravel-mailing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drakestapleton/omega-principia` | GITHUB | Größe: 0 IPs |
| `EdgeServers/fireflo-releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TiaMarieG/household-bill-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sweetyAT/production-grade-rag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `clpi/software-is-a-closed-loop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanhzkx/esp32-ble-mesh-sensor-network` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CryptoDilis/Climboria` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thepeakiscold/pozitron-market` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aamiruem/AI-Copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hatan4ik/simdream-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahmoudSamour/souq-commerce-swarm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Helios337/PROJECTS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r1shayanr7/DarkWebIntelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harperwil99/workspace-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-suricata` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moonsc112-afk/bug-bounty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oliviareed6959/home-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faizandevx/personal-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `123456ganz/canise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaswad87/core-tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qxity/longtail-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YuriLopess/Medscape-Lilly` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qa-io-vn/xocafe-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChitharaDilneth/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tinybug-m/chinvat-bridge-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Burakhan7/ocak_cbu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryan258/the-website-factory` | GITHUB | Größe: 0 IPs |
| `thelasttwenty/gem-radar-worker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Epineda5/intex_fall2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hxxmns/MyPortfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deyoungjohn/shear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wtaomer-svg/wtaomer-svg.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smtlaissezfaire/fbapreplist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bastianolea/lista_correos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `frankllonch/prototype2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ubermog/secure-static-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zzdothixanhzz-rgb/bili-acoustic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmmanuelMsafiri1992/fastlineclearing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zohnt01/mini-siem` | GITHUB | Größe: 0 IPs |
| `livysurf/mini-fing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `R-GerVex/R-GerVex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IrvinSegura/PriceMonitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcunningham-infosec/tucker-payment-processing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexter13/fichiers-6b` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adamshamos/rsa-exposure-checklist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qeranth/doxland` | GITHUB | Größe: 0 IPs |
| `kamilio/hey-boss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `timurproko/herdr-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marketscanner247/crypto-grabber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hozuedz-dot/vvsm-panel-v4.4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `py7hagoras/quantum-readiness-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Azeezee0925/Metasploitable2-Vulnerability-Assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `genieincodebottle/pqc-readiness-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `destiny4424-netizen/handraldentistry-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nox-opensource/pqc-cloud-scan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vx4500/eo-sevel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rebeccazyr/TaxaResp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zigorminsk-debug/dashboard-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sameer1710-project/ChargeRoute.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Seva0174/algo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `snowskeleton/snowdoku` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohithasannareddy/group_project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EWYB-Corp/SocialBox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DidaceEkotto/tech237` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shivani04shet/SIEM-assistant` | GITHUB | Größe: 0 IPs |
| `strmt7/VulnerabilityScreener` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cahkerj0/vb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mouhammadchehab/windows-forensics-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PGITelecom/pgi-telecom-audiotelpremiumpro.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chosule/algorithm-python` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jtsai1120/flag-protocol-verifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `menon-not-melon/Brute-Force-AES-Decryption` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tony-BELLAL/infrastructure-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MinhThuan2412/DACSN-MinHash-and-LSH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ygor-J/mc859-teoria-computacao` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhartmann1979/FlipperZeroESP32Port` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haddadmassinissa92/pladine-chat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Velqore/layer4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DarrenSuw/drift-anchor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-the-book-of-secret-knowledge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-hacking-lists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-flipperzero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-mobile-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-osint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sagar-Kumar-1107/SSH_brute_force_detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-csirt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CarlosLopez-Ciber/debian-log-monitor` | GITHUB | Größe: 0 IPs |
| `Teraxored/Architecture-secu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s2000591/kirjasto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toussamakram-lab/tems` | GITHUB | Größe: 0 IPs |
| `mendark123/mdshield` | GITHUB | Größe: 0 IPs |
| `chujchujchujpedaljebanykurwamac441234/street-fighter-alpha-2-gold-qol-improvements-patch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hmimthiaz/aws-shortlinks-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thilakmsd66/soc_analyst` | GITHUB | Größe: 0 IPs |
| `fariayasminjui-code/Week-03-Lab-Manual` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MonaLisa-20-04/login-monitoring-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AyushR64/netguard-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmarzook3/security-guardrails` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `authgeist/ato-csa-filter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somebody-is-too-good/clan-performances-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhanujaya738/Neongrid-Arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dodon7867-droid/medical-iot-lightweight-nids` | GITHUB | Größe: 0 IPs |
| `MehdiUI/Write-ups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `indocanadian416/CyberDetect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `govindmaddala2107/microservices` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TubbsH/memtriage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chujchujchujpedaljebanykurwamac441234/vampire-savior-qol-improvements-patch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m0gsy/hydromart-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nimaxaby/usercraft-membership` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `llevintza/credit-desk-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shepaa/veyra-orbital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cherkaoui7/ovix-cinema-original` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shourya-Sinha/shourya-sinha-gallery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coolbams/Enquiry-automation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KingGreenland/GreenCo-concierge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cafe51/homelab-hybrid-zero-trust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-New-Zealand/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Canada/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-UK/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-USA/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Australia/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Belkins/pqcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anywaye/identity` | GITHUB | IP-Datei 29d alt |
| `waw666waw666/geckoshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AI4Collaboration/SwarmCyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Divyanshu-Mishra-24/NETRA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev-sophiaeduitsolution/causeville-tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ar4ft/dashboard-videos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sabingodar/newmlm-main` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Atlas1022/Nextjs-FastAPI-PostgreSQL-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infogservindia-dev/gserv-ai-agency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blendd-agencia/luvia-portugal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sachin-devadiga/thermoscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DonDavis123/LMS_BACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nayan9229/hastcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanii00iv/sentinel-ml` | GITHUB | IP-Datei 61d alt |
| `mabaniprojects-cpu/glex-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ncouture/MockSSH` | GITHUB | IP-Datei 79d alt |
| `referefref/honeyfs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SAP/cloud-active-defense` | GITHUB | IP-Datei 224d alt |
| `schmalle/Nodepot` | GITHUB | IP-Datei 4221d alt |
| `CERT-Polska/hsn2-bundle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bartnv/portlurker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mariocandela/beelzebub` | GITHUB | IP-Datei 90d alt |
| `ahoernecke/ensnare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x4D31/honeylambda` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesparza/peepdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jpyorre/IntelligentHoneyNet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `urule99/jsunpack-n` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deroux/longitudinal-analysis-cowrie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hexgolems/schem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `referefref/SMTPLLMPot` | GITHUB | IP-Datei 1098d alt |
| `aelth/ddospot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mycert/ESPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aplura/Tango` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lcashdol/WAPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SneakersInc/HoneyMalt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hgascon/acapulco` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `free5ty1e/honeypotpi` | GITHUB | IP-Datei 4373d alt |
| `d1str0/drupot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johestephan/VerySimpleHoneypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewmichaelsmith/bluepot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eymengunay/EoHoneypotBundle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gosecure/pyrdp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schmalle/servletpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omererdem/honeything` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataSoft/Honeyd` | GITHUB | IP-Datei 5354d alt |
| `graneed/bwpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MattCarothers/mhn-core-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DataSoft/Nova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hexgolems/pint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mushorg/imhoneypot` | GITHUB | IP-Datei 5109d alt |
| `CERT-Polska/HSN-Capture-HPC-NG` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rubenespadas/DionaeaFR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shiva-spampot/shiva` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miguelraulb/spamhat` | GITHUB | IP-Datei 4598d alt |
| `provos/honeyd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `holmesworcester/karaokeclash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loganwrightx/thRUST` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Masonwabeshana/Penetration-testing-Project--Mediroza-General-Hospital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivanbogdanov051-blip/grappl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muditagrawal-alt/NeuroRoute` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FranciscoPPimenta/SvelteWebsiteFun` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mokashiswapnil/prod-ready-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LewisH44F/1.3.8-Craps-CSA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `generoi/gds-llms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jerry-vrabel-development/unhoused-help` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `T800coder/researchdesk-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itaiag/rc-sheets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i-kacba/effective-heights-lean` | GITHUB | Größe: 0 IPs |
| `gminh715/IS355_DICTATOR_X-SPIDE-G` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuchBasroil/sdn-ddos-openflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karitselmuthu/AI_SDLC_Setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NikhilMath/Pokemon-Career-Team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Radioactive009/DevAgents` | GITHUB | IP-Datei 58d alt |
| `Roniakia/Lu4-Stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `m33ga/pad-tamagotchi-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EngineersNeedArt/ADAM77` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kygura/tradespace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bromenie2026-commits/Cointracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carlosburkart/AIN-S3-Crownfall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `julian-fernandez/strategium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `makers-ev/myverein-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Little-Sufi/OMNIFORGE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vio137/microface-rgb-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amnon89/GearMeter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SujitSaiY2007/RF-Fingerprinting-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soporteralnext-web/soporteralnext-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `plaguedoctorgamelab-lgtm/stardew-longdark-hybrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Echolivity/twin-phasor-76` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `i-kacba/magic-square-curves-lean` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `auric/pr-review-inbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `engrusman00109/engrusman00109` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `otito254/otito254cyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Francocaccia/Francocaccia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tannahsheen/no-nessy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `polemarxos/Evolution` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Markwardt-Labs/Pixel-Sidescroller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khamirdesai/Gauntlet-SEC` | GITHUB | Größe: 0 IPs |
| `antvelm/vscode-md-status` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yashhh999/gradientTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `G-Cracka/Venture-Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Smoketsu/Necropathy-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `j4ku6-7/Ski-resort` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alienheadbill/blockcardsv2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrerakovitch-byte/editeurs-reunis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harigov/everyday` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munamoqbel/Spoof-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chanksyou/Jellyfight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `savagepanda/OpenGoTo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tapankrath/VantEdgeAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tik-choco/tc-mocap` | GITHUB | Größe: 0 IPs |
| `gabrieleviolait/starfront-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Trigger8719/desk_companion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `autonomodotfun/autonomo-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fde-cpu/RA5-Viaje` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ysknoda/akitsushima` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myonathanlinkedin/polyglot-systems-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Konuz/Session-Planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `margusaume/classifieds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mateonunez/pitwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Root-Amritesh/Planning-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jipsierksma/piclo.koplugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dcityuknow/wolfbehindu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quietbytehq/dangal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AagoshRajSri/OnAir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `riverhine1-max/pool-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SDNick484/mcp-server-shared` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MohtashimAli85/solar-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxxheth/dont-trust-me` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `t11-20/poker-risk-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexeyKravtsov95/Veilward` | GITHUB | Größe: 1 IPs |
| `gregmking/counterpoise` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ImanKari/G9SyncData` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DanijelTech/Nia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GrowSpark-Consulting/growspark-sales-crm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliNazar-111/BIM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Janja76/mobaweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siddhitech112026-ui/siddhi-tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `step-quiz/pi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oh3032013/My-Portfolyo-2027` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syncytium2/tonydefazio.com` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `annopchauyin-collab/wedding-invitation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Wobo-ai/Remote-Tech-Jobs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amcconville1/asset-foundry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vkitsul/PlayWithMe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MohamedAmineBenMasseoud/BMS-Creations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amarjedou1993/maurisafe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tripcelona/tripcelona` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `crisnc100/firstcall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afalefesifiofo/gnss-spoofing-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GerardEG9/projecte6-iot-connectivitat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ing-en/potion-storage-tab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sambeltempoyak/cornelieur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ObitoX86/SOC-Detection-Incident-Response-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MacallanTheRoot/beyond-the-fairy-tale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yusufjohn-shaik/AEGIX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jackmaster99/exitlight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dev-Naga/drip-dash` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stylersnico/Wazuh-Antimalware-Stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeerun/loadwise-rover` | GITHUB | Größe: 0 IPs |
| `nurislamgafurov256-web/hello-git-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Blitzshark/slopthing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mylxsw/foliarc-homepage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adesh-Vadekar/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bahimehdi/lazydeals-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MauricioPerera/mcp-sqlite-airtable` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agungvg/check-before-you-buy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goehringcory-lang/Yosemite-Game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hussainsaddamhnd133-beep/Funding` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Json8913/Json8913` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kunjbihari-hirani/DTS-Aircon-New-Updated-Website-Nextjs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Devaansh7/ORBIT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smt-master/smt-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ragavi1930-k/ragavi1930-k` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Re-EL123/Re-EL-Premium-Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `microgssd/sayan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burhan93/saifee-burhani-sbmaa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DagdaDonnDev/prometheus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tydeptrai21042004/lean_open_Ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gshoesshe-tech/2FLYSUPPORT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AndrewNonsence/rassvet-globe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haraldschilly/math-convex-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luofang34/Simulate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MatheusMendesFranco/nexuslp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olitechs/LoopQR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sadrasa833/RoadLine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thuwalabrian/fcce-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darethehair/HelioClock-ChatGPT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monkee123-dash/kestrel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `christinesimbolon/project-sewa-jas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aycooper1-png/Game-Trial` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sunwen1983/merge-attic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlveeeRahman/AliasZero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ZurainaAmber/LURE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maherjawabreh97/ISkan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Brighton-L/Tangle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leejjoon/spherex-fpwcs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `homelab-next/PATH` | GITHUB | Größe: 0 IPs |
| `nikolasvalsamidis97/PastraStack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `asaadkadi68-hub/VQWFN-_theory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JustinZQH974/ai-ops-bastion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShanmukhaAditya1056/ShanmukhaAditya-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sadhwik2462/BEEKEEPER1.1` | GITHUB | Größe: 0 IPs |
| `midya8/bayesian-bandits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `galacticlight/SKYHUD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `makesgamessteve-hash/saucer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Italia/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Mexico/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-France/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TAVARDT-Espana/.github` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ms4ndst/linux-postinstall` | GITHUB | IP-Datei 31d alt |
| `Dominik2056787/Modul_182` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enderPeer/decay-protocol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caretak3r/x-ai-development-tips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ihsypher/project-launcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pirateandfox/pagestack-comments` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TerraLyra/ha-terralyra-ignis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shirandavidovich-oss/Spaceship` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaisyuan-tseng/Inquiry-Form-Inbox-for-Headless-WordPress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diligentic/dovvy-public-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hawks0n/HoneyGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `remolaan/velma` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nikeethgk/Nikeethgk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coolinger2019-wq/AI-SafeGuard` | GITHUB | Größe: 0 IPs |
| `enhansome/enhansome-selfhosted` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShinraInra/cyberlab-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `theogoescoding/physics-demos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amankumarx1/Amankumarx1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nastyazah/socagent-lab` | GITHUB | Größe: 0 IPs |
| `enhansome/enhansome-openclaw` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaadarsh1337/aaadarsh1337` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `guim31/gladys-teleray` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-censys-queries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dollson-me/Cyber_Infrastructure_Technology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pivnoebidlo/scrying-glass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sayantani9/Shine-s_Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Naveen-1003/bearTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CERT-MZ/cve-db` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MuqaddamAaqilSheriff/Decision_Making_Cyber_Deception_Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Moo-Ehab/Moo-Ehab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-python-applications` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrParticle02/MrParticle02` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flavdotexe/flavdotexe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kaikoepchen/panartic_simulations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Demerdashi/RAG_MEDICAL` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LukeDouglas06/tpot-honeynet-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LukeDouglas06/LukeDouglas06` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TahirMars/OrioleStrike` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BOZO-bit/gridpulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drhenriquebraga/photoid-rt` | GITHUB | IP-Datei 60d alt |
| `devstaff-crete/DevStaff-Heraklion` | GITHUB | Zu alt: 66d |
| `clinton9999/Flipper_Zero` | GITHUB | Zu alt: 413d |
| `REGIS-lab/MobSTer` | GITHUB | Zu alt: 3643d |
| `VictorCovalski/exehda-sa` | GITHUB | Zu alt: 2901d |
| `muhammadusamahoyrr/EdgeFlow-IDS` | GITHUB | IP-Datei 32d alt |
| `saksham000/Port-Swigger-Web-Security-Notes` | GITHUB | Zu alt: 515d |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 25,088 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,837 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 4,550 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 5,754 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,623 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 1,013 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 274 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,745 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,459 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,088 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,388 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,644 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,282 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,248 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 411 | 12.8% | 109 | 2026-11-29 |
| `cbuijs_hagezi` | GITHUB | 29,291 | 36.4% | 133 | 2026-12-01 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 1,220 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `mohammedcha_proxripper` | GITHUB | 54,044 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,780 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,305 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 118,903 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,726 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,281 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 141,241 | 0.6% | 20 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 95,396 | 36.7% | 8 | 2026-05-28 |
| `ankaboot_source_email_open_data` | GITHUB | 498,951 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 103,927 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,433 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 157,256 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 80,015 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 119,700 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 328,442 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 71,159 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 244,461 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 26,220 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 17,981 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 16,718 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,257 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,276 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 4,460 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,686 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,417 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,116 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 31,973 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,122 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 790 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 2,305 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,603 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,247 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 154,165 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 29,289 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 5,217 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,860 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,916 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,382 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,382 | 85.0% | 10 | 2026-11-30 |
| `ian_lusule_proxies` | GITHUB | 2,887 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 335,765 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 231,651 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 756 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 599,227 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,859 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,371 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 37 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,830 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,427 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 82 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,532 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,752 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 77 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,294 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 194,532 | 22.4% | 3 | 2026-11-29 |
| `infosecuniversity_block_list` | GITHUB | 1,448 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 187,765 | 51.5% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 56,393 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 112,589 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,743 | 48.5% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 52,101 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,355 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 183,515 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 178,905 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,238 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 16,590 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,341 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,118 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,530 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,224 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 742 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 655 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 737 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 554 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 818 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,474 | 46.7% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 10,010 | 44.4% | 0 | 2026-08-08 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,150 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 41,869 | 49.2% | 0 | 2026-08-09 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,722 | 2.7% | 0 | 2026-08-10 |
| `theseuss_usom_siber_edl` | GITHUB | 16,360 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,323 | 23.4% | 0 | 2026-08-12 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,617 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,086 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 90,191 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 97,241 | 1.9% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 47,210 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,162 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 994 | 46.9% | 0 | 2026-10-25 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | GITHUB | 7,306 | 13.1% | 0 | 2026-11-08 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 623 | 32.4% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,365 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,131 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 189 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,784 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,551 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,732 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,680 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,836 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 6,805 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 13,769 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 554 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,772 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `navaneethkrishnan1_tw_threatfox_iocs` | GITHUB | 4,843 | 1.0% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 15,266 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 193 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,609 | 37.2% | 0 | 2026-12-01 |

---
*Generiert: 2026-12-03 18:10 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 3.9 min |
| GitHub Fresh Discovery | 2.6 min |
| GitLab Discovery | 0.7 min |
| Bestehende Feeds refreshen | 0.6 min |
| Kandidaten bewerten | 4.2 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 120 |
| 3-Vorfilter | 2,145 |
| 4-Pruefplatz | 59 |
| 5-Bewertung | 560 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 27 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 21 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 16 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 12 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 11 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 9 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 1,470 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 409 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 149 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 48 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 31 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 24 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 59 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 437 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 61 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 32 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 29 |
| 5-Bewertung | ANGENOMMEN | 1 |