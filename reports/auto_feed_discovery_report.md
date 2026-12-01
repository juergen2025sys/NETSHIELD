# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-01 17:35 CET (Europe/Berlin)

**Suchmodus:** nur Honigtöpfe (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **2982** |
| davon GitHub (Topics+Code) | **2940** |
| davon GitLab | **42** |
| davon Awesome-Lists | **180** |
| Tools/Libraries vor Eval gefiltert | **193** |
| davon Hard-Reject (awesome-Liste etc.) | **40** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **1423** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **458** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **458** |
| davon angenommene Repositories | **5** |
| davon abgelehnte Repositories | **453** |
| Neu angenommene Feed-Dateien | **5** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **203** |
| Abgelehnte Repositories (dieser Run) | **453** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **208** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **177689** |
| SQLite-Refresh-Cache-Hits | **61/208** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **284** |
| Repo zu alt (>30d) | **111** |
| IP-Datei veraltet (>21d, Proxy >5d) | **40** |
| Falsche Größe (<30 / >2,000,000 IPs) | **16** |
| Sonstige | **3** |
| Overlap mit HQ-Feeds zu gering (<20%) | **1** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **1** |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `ciphercortex_artex_iocs` | [CipherCortex/artex-iocs](https://github.com/CipherCortex/artex-iocs) | GITHUB | 4,753 | 1.3% | 0.0% | 0 | 🆕 NEU |
| `nawabs11_terrarium` | [nawabs11/terrarium](https://github.com/nawabs11/terrarium) | GITHUB | 8,808 | 80.2% | 0.0% | 0 | 🆕 NEU |
| `beartester34_bearbuilds_honeynet` | [beartester34/bearbuilds-honeynet](https://github.com/beartester34/bearbuilds-honeynet) | GITHUB | 22,129 | 68.7% | 0.0% | 0 | 🆕 NEU |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | [beartester34/bearbuilds-honeynet](https://github.com/beartester34/bearbuilds-honeynet) | GITHUB | 8,481 | 69.3% | 0.0% | 0 | 🆕 NEU |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | [beartester34/bearbuilds-honeynet](https://github.com/beartester34/bearbuilds-honeynet) | GITHUB | 8,481 | 69.3% | 0.0% | 0 | 🆕 NEU |
| `inversetangent_honeypot_lab` | [inversetangent/honeypot-lab](https://github.com/inversetangent/honeypot-lab) | GITHUB | 409 | 30.6% | 1.0% | 0 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `sefinek/T-Pot-To-AbuseIPDB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `martidu4/honey-ai` | GITHUB | IP-Datei 165d alt |
| `maorsarusi/python_pycharm` | GITHUB | Zu alt: 1722d |
| `rivitna/Malware` | GITHUB | IP-Datei 8d alt |
| `timoschick/form-context-model` | GITHUB | Zu alt: 2395d |
| `gsdu8g9/NTP_DDoS_Python` | GITHUB | Zu alt: 4145d |
| `EFI-Demo/Endpoint-Forecasting-and-Interpreting` | GITHUB | Zu alt: 1203d |
| `eyalmazuz/ThreatIntelligenceCorpus` | GITHUB | Zu alt: 2802d |
| `cwbae10-purdue/CTI-EACL24` | GITHUB | Zu alt: 959d |
| `wanleung/hklug-sitegen` | GITHUB | IP-Datei 53d alt |
| `f6-dfir/Ransomware` | GITHUB | IP-Datei 8d alt |
| `jakobhellermann/hk-fsms` | GITHUB | IP-Datei 66d alt |
| `BoiledElectricity/cowrie-honey` | GITHUB | Zu alt: 281d |
| `BlockchainzGurus/eth-adam` | GITHUB | Größe: 0 IPs |
| `ultrasaurus/flash-cve-analysis` | GITHUB | Zu alt: 2538d |
| `abhirup1707/FootballGame` | GITHUB | Zu alt: 105d |
| `mozartfish/search-engine` | GITHUB | Zu alt: 303d |
| `andre15silva/LMEIC-A` | GITHUB | Zu alt: 720d |
| `Simpag/Search-Engines-Course` | GITHUB | Zu alt: 979d |
| `mushfiqur47/test` | GITHUB | Zu alt: 2749d |
| `HTTPS-GitHub-n/Creating-Crafting-Recipes-` | GITHUB | Zu alt: 874d |
| `HTTPS-GitHub-n/Communication-Protocol` | GITHUB | Zu alt: 874d |
| `HTTPS-GitHub-n/TRANSWIKI` | GITHUB | Zu alt: 874d |
| `NDY-A/malware-egress-blocklist` | GITHUB | Größe: 0 IPs |
| `NirNova98/Portswigger_Academy` | GITHUB | Zu alt: 500d |
| `RocketGod-git/Flipper_Zero` | GITHUB | Zu alt: 307d |
| `A3h1nt/Dnsrr` | GITHUB | Zu alt: 1583d |
| `7h30th3r0n3/Evil-M5Project` | GITHUB | IP-Datei 846d alt |
| `SHUR1K-N/Flipper-Zero-BadKB-Files` | GITHUB | Zu alt: 823d |
| `dnif-archive/trigger-freshdesk` | GITHUB | Zu alt: 2731d |
| `gustavorodr/fde_luks_lab` | GITHUB | Zu alt: 362d |
| `charlietech255/cscaner` | GITHUB | Zu alt: 75d |
| `burakd81/bsvg` | GITHUB | Zu alt: 1558d |
| `mattbtr/HackingMitPython` | GITHUB | Zu alt: 560d |
| `CurrenlyDying/OPSEC-DEMON` | GITHUB | Größe: 0 IPs |
| `shivaamsingh/CyberSentinel-AI` | GITHUB | Zu alt: 178d |
| `ojxl/Splunk-Detection-Lab` | GITHUB | Zu alt: 69d |
| `marcoss0ft/ai-techacker` | GITHUB | Zu alt: 56d |
| `Z3BRO/FzDumps` | GITHUB | Zu alt: 1410d |
| `JonasDallmann/abuse-sender` | GITHUB | Zu alt: 690d |
| `DogSoulDev/aresitos` | GITHUB | Zu alt: 424d |
| `Rrp14/Logia_ai` | GITHUB | Zu alt: 233d |
| `nirajmaharz/Splunk-Detection-Engineering-lab` | GITHUB | Zu alt: 181d |
| `sloth632/Bruce-Scripts-Heaven` | GITHUB | Zu alt: 41d |
| `peregrine-hammingbird/incident_ai` | GITHUB | Zu alt: 315d |
| `Abhiijit-06/Secops-guardai` | GITHUB | IP-Datei 29d alt |
| `dantavares/RouterOS-Scripts` | GITHUB | Zu alt: 737d |
| `AbdulAHAD968/EV-Charging-Ecosystem-SOC-OCPP-1.6-J---prototype` | GITHUB | Größe: 0 IPs |
| `ADolbyB/flipper-zero-files` | GITHUB | Zu alt: 888d |
| `T1M3-30M3/RootNotes` | GITHUB | Zu alt: 228d |
| `kvx17/kvxputer` | GITHUB | IP-Datei 56d alt |
| `dinhquanglam26082004/SOC-AI` | GITHUB | Größe: 0 IPs |
| `ritvox-solutions/CyberLLM` | GITHUB | Zu alt: 41d |
| `Sorted1/FlipperStuff` | GITHUB | Zu alt: 1280d |
| `Kaliroot10/Flipper-Zero-RogueMaster-Firmware` | GITHUB | Zu alt: 1417d |
| `luckenzy/Indesejaveis` | GITHUB | Zu alt: 49d |
| `Shajan-2002/Network-Pentest-Commands` | GITHUB | Zu alt: 484d |
| `knightmare2600/d4rkc0de` | GITHUB | Zu alt: 4147d |
| `NullException0/Basic-Penetration-Testing` | GITHUB | Zu alt: 2254d |
| `kbysuser/DevProject` | GITHUB | IP-Datei 112d alt |
| `FlipperSetup/FlipperSetup` | GITHUB | Zu alt: 1164d |
| `cyberseclabor/EthicalHacking` | GITHUB | Zu alt: 671d |
| `Nipunk6/CDC` | GITHUB | Zu alt: 43d |
| `Truvis/Sentinel` | GITHUB | Zu alt: 579d |
| `oisin404/Flipper-Files-For-DEXV-Firmware` | GITHUB | Zu alt: 1410d |
| `emreYbs/Directory_Bruter` | GITHUB | Zu alt: 1074d |
| `Kaliroot10/Flipper-Zero-SquachWare-Firmware` | GITHUB | Zu alt: 1417d |
| `ASP-29/ZeroX32` | GITHUB | Zu alt: 73d |
| `BekaValentine/c2_wiki_recovery` | GITHUB | Zu alt: 1504d |
| `Mrmatiiii/FlipperZero` | GITHUB | Zu alt: 1267d |
| `Oxooi/FlipperZero_BadUSB_scripts` | GITHUB | Zu alt: 1440d |
| `Cocainer/ClippingFracks` | GITHUB | Zu alt: 1489d |
| `tachiikoma/nezumi` | GITHUB | Zu alt: 3522d |
| `suspicidy/suspicidy` | GITHUB | Zu alt: 2682d |
| `NotUSEC/CyberDefHelperBot` | GITHUB | Zu alt: 52d |
| `bpbpublications/Mastering-Honeypots` | GITHUB | Zu alt: 788d |
| `MathTauAthogen/autoTOS` | GITHUB | Zu alt: 1619d |
| `TejaShiv/Basic-Honeypot-Tutorial` | GITHUB | Zu alt: 798d |
| `dev4210/search` | GITHUB | Zu alt: 51d |
| `1Woody/Seax` | GITHUB | Zu alt: 2361d |
| `beelzebub-labs/beelzebub` | GITHUB | IP-Datei 88d alt |
| `markets/invisible_captcha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shmakov/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RiskyMH/honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GreedyBear-Project/GreedyBear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DorianChn/shanchuanzhi-agent-canary` | GITHUB | IP-Datei 52d alt |
| `dynatrace-oss/koney` | GITHUB | IP-Datei 337d alt |
| `diamondrubinny/Norea` | GITHUB | Größe: 0 IPs |
| `hedgerow-dev/coldframe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tracebit-com/turingpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adanalvarez/HoneyTrail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roflcoopter/viseron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dirtyfilthy/freshonions-torscraper` | GITHUB | IP-Datei 3586d alt |
| `teal33t/osint-notes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samrasmail681-sys/solana-pump-fun-sniper-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n8n-io/nod` | GITHUB | IP-Datei 46d alt |
| `DataDog/HASH` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telekom-security/tpotmobile` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `random-robbie/docker-ssh-honey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `honeynet/ochi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mattmorris-dev/netwatch-sec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `laugiov/scambuster` | GITHUB | IP-Datei 118d alt |
| `VerifiedJoseph/intruder-alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CleanTalk/security-malware-firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hugefiver/fakessh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qfdk/anubis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ENIACore/server-configs` | GITHUB | IP-Datei 110d alt |
| `zerwes/opnsense-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Frost-bit-star/stackedge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HackingLZ/AgentProvocateur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `karlonovak/whosthat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tracebit-com/tracebit-community-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `telekom-security/telekom-security.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oweitman/fail2bancontrol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infOpen/ansible-role-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darzanebor/mikroblack` | GITHUB | IP-Datei 26d alt |
| `straightchlorine/honeywatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `QabasAK/AWS-HaaS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eliwoodward/honey-artex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aliforever/rdpwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LM1337/Mail-in-a-box-26` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ajcyberdefense/cowrie-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sjinks/tiny-ssh-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lightminedust/Kubo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `madalinpopa/ubuntu-server-automation` | GITHUB | IP-Datei 33d alt |
| `Am0rphous/Bash` | GITHUB | IP-Datei 1289d alt |
| `wp-fail2ban/wp-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersongoncalves/laravel-scanner-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberDataLab/LLMHoney-Engage` | GITHUB | IP-Datei 34d alt |
| `hett-patell/ShardLure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brandontroidl/Propolis` | GITHUB | IP-Datei 64d alt |
| `LeisureLinux/ebook-ssh-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mr-addams/arxsentinel` | GITHUB | IP-Datei 159d alt |
| `tansir-1/vps-security-bootstrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CatEacc/vps-linux-tuning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rpavlyuk/miktotik-block-login-bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Airat71/monitoring-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arnstein99/tinypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PhilGabriel/mailcow_crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `awei-robot/SwiftBan-Community` | GITHUB | IP-Datei 10d alt |
| `roisantoso-id/lock-every-bit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `strangelookingnerd/fail2ban-map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nexurasecurity/nexura-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GinCz/Linux_Server_Public` | GITHUB | IP-Datei 108d alt |
| `alieismy/vps-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JBlond/ban_em_all` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coff0xc/agentharbor` | GITHUB | Größe: 0 IPs |
| `foundata/ansible-collection-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ErcinDedeoglu/proxma` | GITHUB | IP-Datei 624d alt |
| `igor-batrakov/new-vps-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kraynux/omega-jail` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Qyleron/EchidraOSS` | GITHUB | IP-Datei 66d alt |
| `APRme/MULTIBOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `claimshield-ai/claimshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CptNope/JAT-Site-Shield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CESNET/URL_Evaluator` | GITHUB | IP-Datei 518d alt |
| `ctkqiang/PwnCamera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darrehanrasool/Ddos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparkycz1/honeypot-shelf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SniffCatDB/T-Pot-To-SniffCat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vitorius-Crazy-Alchemy/Crazy-Alchemy-AV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prabhath-de/AWS_Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bocajspear1/honeypoke-go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexar76/warden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iamlovelesh24/phantomnet-llm-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kay30000/Honeypot_Project_Design-Structure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rainyan0305/HoneyPot-LLM-wiki` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UnderHost/csf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saraivaruas/sentinel-hids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SyedRashid-YH/cowrie-ssh-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `allsmog/llm-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khalilammarr/Next-Generation_AI_Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KhanAadil21/End-to-End-Threat-Intelligence` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CMD126/roost` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aethernetio/aether-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cran7ax/opaque-deception-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `azmawee/myhoneypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prabhath-de/cowrie-analysis` | GITHUB | IP-Datei 152d alt |
| `aaadarsh1337/threat-harbour` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tenrion618/agent-tarpit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1Birdo/lyrebird-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Andrei-exe/Honeypot-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomascburns/ssc-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `geeks-accelerator/agent-security-pranks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CHAITANYA-KADlAN/honeyscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `really-gabagool/honeycomb` | GITHUB | IP-Datei 17d alt |
| `Vitorius-Crazy-Alchemy/V_Firewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `louisbelot/mm-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zeldaim/wazuh-slack-alertbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bluantinoo/wp-login-hardening` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wp-fail2ban/wp-fail2ban-cli` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msbatal/PHP-Authentication-Class` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ponpaku/wp-easy-slug-protect` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yablonsky-io/yablonsky-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Coinetic-AI-Security/windows-hardening-tools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmirAlpKocak/LoginRateLimit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bulatme/WinIPBan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jandrescodes/Encriptacion_PHP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gi8lino/keycloak-warden` | GITHUB | Größe: 0 IPs |
| `endriu7777/WP-Hard-Guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wxwreak/sshs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kotivahdit/toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `damnalee/CloudTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shahid-Wani/honey-globe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Goodbytes-cyber/honeypot-observatory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FaisalMT3/honeypot-attack-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benjaminchoe123/honeypot-sensor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xmp3/soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dblanko/honeypot-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FAXZD123451/threat-globe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IsDerky/cowrie-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kotivahdit/sessionkind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArdaDuba/scada-honeypot-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HyperionFae/tpot-honeypot-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heyhaiden/firewall-scout-iot-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DavidJKTofan/cf-honeypot-html-identifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexandrmotologa/honeyagent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sxjalxo/Hivemind` | GITHUB | IP-Datei 96d alt |
| `kevinmathew47/trap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeremiahandrew033/Honeynet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhwarkesh4545/PhantomTrap-SOC-Engine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HostBungalow/honeypot-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryangodburn/llm-honeypot-ssh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hamam-Albag/cloud-honeypot-campaign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lprm-ufes/Holoscope-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CipherCortex/artex-iocs` | GITHUB | Identischer Inhalt wie ciphercortex_artex_iocs |
| `GitTimeraider/Looking-Glass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-threat-intelligence` | GITHUB | Identischer Inhalt wie kraloveckey_ipsets_blocklist_bds_atif |
| `OBI2-bot/OBInitiative` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samyxo-bv/ringwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justin0406/oneclick` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LaertRaota/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prachisable/ssh-bruteforce-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Curvelolucas77/medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xbzdyc/bruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jay-min-astrophile/ssh-bruteforce-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poornima022007/SSH_TELNET_Security_Monitor` | GITHUB | Größe: 0 IPs |
| `Mojachieee/go-HoneyPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewmichaelsmith/honeypot-setup-script` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mdp/honeypot.go` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inguardians/toms_honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexbredo/honeypot-ftp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexbredo/honeypot-camera` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mzweilin/ipv6-attack-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GetPageSpeed/nginx-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gfoss/phpmyadmin_honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freak3dot/smart-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `msurguy/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cymmetria/ciscoasa_honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `csirtgadgets/csirtg-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amv42/sshd-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregcmartin/Kippo_JunOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balte/TelnetHoney` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `provos/honeyd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ls1911/GenAIPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `run41/honey_ports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ziemeck/bifrozt-ansible` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Masood-M/yalih` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SecurityTW/delilah` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schmalle/honeyalarmg2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jesparza/peepdf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sefcom/honeyplc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `traetox/sshForShits` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HoneySat/honeysat-deploy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johestephan/VerySimpleHoneypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MalwareTech/CitrixHoneypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jordan-wright/elastichoney` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomaspatzke/Log4Pot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jpyorre/IntelligentHoneyNet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sahilm/hived` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bartnv/portlurker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `torque59/nosqlpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeremyfritzen/Ethereum-honey-pot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WebDecoy/wordpress-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schmalle/MysqlPot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xme/dshield-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sk4ld/gridpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `randogelist/attack-on-stokes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alexhur3535/attack-natural-coldstart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kdhungel/ml-api-threat-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DakotaJ17/threat-hunt-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `isamutheguitar/Resona-ITG-Drop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lamaataturk/SentinelAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BRKCoruk/intentguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arc-depth/arc-depth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sriswathi599penta/Botnet-C2-Traffic-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amitpharswan/endpoint-threat-hunting-irr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sankrityayana/microsoft-sentinel-threat-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NickT45/Tenant-IR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PROONGIT/CodeAlpha_Phishing-Awareness-and-IDS-Setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cdragotta/cyber-attack-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inteera/honeypot-threat-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adityam1810/cloud-honeypot-network` | GITHUB | Größe: 0 IPs |
| `Bigsnack7/AWS-Cloud-Security-Foundation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Termsany/scanner` | GITHUB | IP-Datei 11d alt |
| `sunnatilla2003/Ai.honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thanhloi2055-blip/phish-guardian-ollama` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ANKIT-LAHIRI/aegis-ndr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `corruptions752-creator/memecoin-trading-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FreieGestalterischeRepublik/fgr-antispam` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberonit/getarp-intel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AditiNagpure/wazuh-home-siem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `easysysio/EasyDecoy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `h425h/firmable-sales-intel` | GITHUB | Overlap zu gering: 0.0% |
| `FABIAN-GEORGE-SAJI/SIH26153-Network-Attack-Forecasting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beartester34/bearbuilds-honeynet` | GITHUB | Identischer Inhalt wie beartester34_bearbuilds_honeynet |
| `ksj8i21/honeypot-capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArjunaFransesco/cyber-threat-nids-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sazid63/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `natannn14/blue-team-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elisa0608/Honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `st0o0/ran` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulRasheed03/tripline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-malware-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `siddick369-sys/Projet-Integration-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DanielBandarica02/Honeypot-AI-Analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tommie0079/Tpot-honeypot-setup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Paula123-jpg/Tpot-Honeypot-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `daniela5393/aws-tpot-honeypot-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MilanBalabanovic/ot-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ben-Cranley/tpot-honeypot-network-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucasbaccoistec/honeypots-hpt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `owlsecx/OTarpit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Samosamo200/tpot-azure-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlikespizza/tpot-honeypot-threat-intel-report` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lainnie-Torres/tpot-honeypot-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kush308/Honeypot-Threat-Intelligence-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ugocline1234/tpot-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ugocline1234/tpot-honeypot-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diegosrp/tf-azure-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pintikoff/T-Pot-Writeup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahendranath-Porandla/ehcd` | GITHUB | Zu alt: 517d |
| `husain-barot-786/Honeypot-Server-to-Detect-Attack-Patterns` | GITHUB | Zu alt: 503d |
| `DanielAndrade53/MSc-Cybersecurity-LC1` | GITHUB | Zu alt: 156d |
| `z0rs/get` | GITHUB | Zu alt: 194d |
| `Hackershala-Github/RubyWebPot` | GITHUB | Zu alt: 2224d |
| `burakbasal/burakbasal.github.io` | GITHUB | Größe: 0 IPs |
| `OneDR/kali-web-hacks` | GITHUB | Zu alt: 3257d |
| `Irora-dev/trailer-stage` | GITHUB | Zu alt: 83d |
| `stromwise/Ethical-Hacking` | GITHUB | Zu alt: 1077d |
| `potherca-blog/find-typos-on-github` | GITHUB | Zu alt: 1082d |
| `Mohamed-dhia-saadi/inteligent-honeypot-` | GITHUB | Zu alt: 162d |
| `move6729/operational-stack` | GITHUB | Größe: 0 IPs |
| `rewema/REWEMA` | GITHUB | Zu alt: 2858d |
| `statick88/whoami-labs-writeups` | GITHUB | IP-Datei 30d alt |
| `bakery/archer` | GITHUB | Zu alt: 3939d |
| `lmacken/lewk.org` | GITHUB | Zu alt: 4376d |
| `corydave/FLCC-CourseContent` | GITHUB | IP-Datei 35d alt |
| `oswinoswin/zalnet_analiza` | GITHUB | Zu alt: 75d |
| `refade/Zeus` | GITHUB | Zu alt: 1699d |
| `HCDestroyer/horus-flow` | GITHUB | IP-Datei 54d alt |
| `usamaahmedsh/synthetic-data-langchain-rag` | GITHUB | Zu alt: 352d |
| `rahmec/librachain` | GITHUB | Zu alt: 1295d |
| `ptrickyy/honeypot-field-study-2026-04` | GITHUB | Zu alt: 227d |
| `Panussu/HackathonGroup3` | GITHUB | Zu alt: 171d |
| `jaegeral/osint-timelines` | GITHUB | Zu alt: 1259d |
| `pvpiv/pogo_search_string` | GITHUB | IP-Datei 736d alt |
| `chensy618/HoneyFarm` | GITHUB | Zu alt: 462d |
| `DataHaskell/sabela` | GITHUB | Zu alt: 31d |
| `HaiderAbbas0/FYP` | GITHUB | Größe: 0 IPs |
| `BakerWomack/MultiFactor` | GITHUB | Zu alt: 385d |
| `minhhuysgdev/LLM-TKIG` | GITHUB | Zu alt: 456d |
| `djanluka/FuzzyClassification` | GITHUB | Zu alt: 2091d |
| `filipacarreira/streamlit_football_analytics` | GITHUB | Zu alt: 547d |
| `dcnb/working-sa` | GITHUB | Zu alt: 1272d |
| `Mohd-Taqiuddin/Data-Collection-Bounty-Metamorphosis-` | GITHUB | Zu alt: 1535d |
| `aenoshrajora/vulnhive` | GITHUB | Zu alt: 718d |
| `NaveenJc10/Multi-Protocol-Honeypot-with-ML` | GITHUB | Zu alt: 339d |
| `roots3rg10/HoneypotSEC` | GITHUB | Zu alt: 198d |
| `ArkhamKnightGPC/AHA_Challenge_2026` | GITHUB | Zu alt: 209d |
| `nbaliyan260/VeriCTI-RAG` | GITHUB | Zu alt: 196d |
| `jacobyoby/honeypot-blocklist` | GITHUB | Format: 20.4% |
| `tyxak/remotepower` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nieuport/-Infosec_Reference-` | GITHUB | Zu alt: 2495d |
| `SimplifyMyCloud/GCP-InfrastructureState` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `riramar/Web-Attack-Cheat-Sheet` | GITHUB | Zu alt: 88d |
| `voidrc/Shadow.Wiki` | GITHUB | Zu alt: 99d |
| `kaywoz/home0ps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rep/dionaea` | GITHUB | Zu alt: 4161d |
| `Ravikiran-44/honeypot-attack-monitoring` | GITHUB | IP-Datei 306d alt |
| `ilogus/laravel-honeypotplus` | GITHUB | Zu alt: 90d |
| `rfxn/advanced-policy-firewall` | GITHUB | Zu alt: 193d |
| `ZDK-BH/The-BlackArch-Dictionary` | GITHUB | Zu alt: 165d |
| `Suresh-XII/SOC_HONEYPOT` | GITHUB | IP-Datei 86d alt |
| `YunshiuanOAO/ICS-Honeypot` | GITHUB | Zu alt: 138d |
| `rockballslab/vps-secure` | GITHUB | Zu alt: 97d |
| `cyclefusion/threat_data` | GITHUB | Zu alt: 4251d |
| `BBcan177/pf-IPrep` | GITHUB | Zu alt: 4534d |
| `metalinked/laravel-defender` | GITHUB | Zu alt: 52d |
| `Raiders0786/digibastion` | GITHUB | Zu alt: 51d |
| `Mirage-Source/mirage-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `syedhashmi-bit/Protek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BaiTian6641/MosaicRV` | GITHUB | IP-Datei 59d alt |
| `thanyaramesh09/GUARDIAN-AI-DRIVER-ASSISTANT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zainab9686/CyberSecurity-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RubenDelgadoPareja/threatfeed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ImaterialC/Kyouka-Asset-Explorer-Beta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FunkyJumbo/Raid-Companion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jascolil01/PLCTS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thecode/berthward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `modusmodus/SunkenCostFallacy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neharikaa31gowda-creator/sentinel-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sile735/mod_reforged_new_weapon_masteries` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sugnauk/BoosterPackArmy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prathamp-cyber/Garment_rental_Platform` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-telegram` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `legendtoss/kings-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neilg-cld/MCFC_tickets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IS-Junior-Core-3-5/Intex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hatdagger/Armored-CoreR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xgauravyaduvanshii/leetcode-practice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lhaochen118-ship-it/LeetCode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sagar04-cloud/TALENTPATHSOLUTION` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2AMLogic/gf180-parasynth` | GITHUB | IP-Datei 65d alt |
| `bharathsrivats/shrugbit` | GITHUB | Größe: 0 IPs |
| `sheharyar-shafique/IS-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohamadhajabbasi-dev/unified-platform-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lohith248/bugfix-mini-gym` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `STUNNED9933/afterwish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OllySalanson/escape-from-pallet-town-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `er1cAk/wow-lazy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hm20241/ground-truth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harshba/yojana-saathi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nanaubusiness/free-exam-revision-sites` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eriklive/ibama-game-open` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `6b74/packet-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AhmetEmin1088/Zero-Trust-Edge-Workload-Enforcement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AeroBeat-Workouts/aerobeat-web-gameplay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sakinmia93/botmatrix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GreenFrazer/sword-and-dragon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elgrgawyehassan-cmyk/top-zero-store` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JadNabil14/Lab-6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `storytold/craft-libs` | GITHUB | Größe: 0 IPs |
| `Nassim55/il-mazzo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kyvo-app/kyvo-app.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lu-dos/veille-logement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jackcatt97/KULU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Caminare/desk-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `santanughorai699-cmd/billing-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `falco81/ZIGMon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ericchen1121/tft84-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cgbeaulieu/ACCServer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sothis/fenestal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VD171/VD-dropbear` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `felmonex/felmonex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `klyrostack/browse-clean` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Messenger02/splunk-credential-compromise-ir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `woodenbehere/WrymBattle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kianibound/only-finished-series` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zkhishy/CyberneticCommonwealth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dhanush10D/dfir` | GITHUB | IP-Datei 59d alt |
| `Giannis-Panou/the-colour-archive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jinayrshah/heatshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `enhansome/enhansome-ai-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xaleh/gumgumfight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `n95460754/games` | GITHUB | Größe: 0 IPs |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 23,474 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist_ssh` | GITHUB | 4,387 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,799 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,883 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,540 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_http_anonymous` | GITHUB | 592 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 1,236 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 675 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_elite` | GITHUB | 577 | 8.5% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl_elite` | GITHUB | 490 | 9.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 291 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 15,745 | 1.4% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_http` | GITHUB | 5,887 | 1.9% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks4` | GITHUB | 6,662 | 2.0% | 51 | 2026-07-05 |
| `tuanminpay_live_proxy_socks5` | GITHUB | 7,260 | 2.9% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,614 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,701 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,111 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,644 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,260 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,238 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 511 | 12.8% | 109 | 2026-11-29 |
| `mohammedcha_proxripper` | GITHUB | 54,634 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,811 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 118,100 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,071 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,721 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,319 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 137,979 | 0.6% | 20 | 2026-05-28 |
| `bilsectr_sgb_api_bridge` | GITHUB | 16,974 | 5.7% | 9 | 2026-08-03 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 92,620 | 36.7% | 8 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_emerging_threats` | GITHUB | 586 | 36.7% | 8 | 2026-07-03 |
| `ankaboot_source_email_open_data` | GITHUB | 499,767 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 102,164 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,038 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 156,476 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 80,919 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 116,569 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 327,777 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 68,474 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 242,967 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 25,616 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 13,589 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 12,671 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,215 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_forums` | GITHUB | 15,409 | 5.5% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,511 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 1,857 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,535 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,348 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,055 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 31,820 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_attacks_bots` | GITHUB | 1,343 | 29.5% | 10 | 2026-07-06 |
| `configserverapps_service_blocklists_attacks_ssh` | GITHUB | 3,992 | 86.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_abusers_1d` | GITHUB | 3,090 | 4.1% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,108 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 893 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_attacks_imap` | GITHUB | 4,753 | 40.8% | 10 | 2026-07-09 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 3,918 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,929 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 2,963 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 152,996 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_attacks_bruteforce` | GITHUB | 750 | 47.1% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 29,161 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 4,892 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,857 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_attacks_mail` | GITHUB | 5,946 | 64.3% | 10 | 2026-10-11 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,456 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,332 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,835 | 85.0% | 10 | 2026-11-30 |
| `ian_lusule_proxies` | GITHUB | 2,805 | 2.4% | 9 | 2026-07-05 |
| `ian_lusule_proxies_socks5` | GITHUB | 1,515 | 3.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 386,252 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 230,915 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_cidr_agg` | GITHUB | 239,313 | 9.4% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_blocklist_honeypot_ip4_stale_ip_over_90days` | GITHUB | 206,988 | 4.0% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 754 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 591,597 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,514 | 1.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_medium` | GITHUB | 9,847 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,358 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 73 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,898 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,425 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 94 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_malicious_ip` | GITHUB | 107,725 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,762 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,721 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 73 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,210 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 193,832 | 22.4% | 3 | 2026-11-29 |
| `infosecuniversity_block_list` | GITHUB | 1,445 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 183,569 | 51.5% | 1 | 2026-10-11 |
| `klonet_it_ip_threat_lists_blocklist_apache` | GITHUB | 9,888 | 9.7% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 50,300 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `aozora_kenzu_threats_collections` | GITHUB | 179,755 | 64.7% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 2 | 28.5% | 1 | 2026-11-29 |
| `armor_64_rosenritter_ipv4last30` | GITHUB | 94,919 | 53.4% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,281 | 48.5% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 50,865 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 67,619 | 13.1% | 0 | 2026-05-24 |
| `kraloveckey_ipsets_blocklist_dm_tor` | GITHUB | 7,274 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 179,756 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 178,905 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_blocklist_net_ua` | GITHUB | 194,520 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,105 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,238 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_2` | GITHUB | 38,145 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 16,420 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_3` | GITHUB | 16,662 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_4` | GITHUB | 7,400 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,341 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_yoyo_adservers` | GITHUB | 6,614 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_30d` | GITHUB | 3,250 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_updated_30d` | GITHUB | 3,117 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,120 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,531 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum_5` | GITHUB | 2,454 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,153 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_bds_atif` | GITHUB | 463 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_c2intel_unverified` | GITHUB | 10,518 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_gpf_comics` | GITHUB | 972 | 13.1% | 0 | 2026-07-02 |
| `kraloveckey_ipsets_blocklist_tor_exits` | GITHUB | 1,268 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 738 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 655 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 733 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 554 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 791 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_7d` | GITHUB | 1,297 | 40.9% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_iblocklist_onion_router` | GITHUB | 605 | 41.2% | 0 | 2026-07-05 |
| `kraloveckey_ipsets_blocklist_cleantalk_7d` | GITHUB | 997 | 4.9% | 0 | 2026-07-31 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,464 | 46.7% | 0 | 2026-07-31 |
| `kraloveckey_ipsets_blocklist_cleantalk_updated_7d` | GITHUB | 498 | 8.1% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 12,337 | 44.4% | 0 | 2026-08-08 |
| `feezony_feezony_ip_inbound_blocklist_split` | GITHUB | 94,117 | 1.3% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_19` | GITHUB | 93,232 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_30` | GITHUB | 92,887 | 2.5% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_35` | GITHUB | 95,743 | 1.4% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_20` | GITHUB | 89,786 | 2.1% | 0 | 2026-08-09 |
| `feezony_feezony_ip_inbound_blocklist_split_ipinboundblocklist_part_28` | GITHUB | 93,894 | 1.4% | 0 | 2026-08-09 |
| `taylored_itmail_blacklists` | GITHUB | 111,324 | 5.9% | 0 | 2026-08-09 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 10,461 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 39,308 | 49.2% | 0 | 2026-08-09 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,735 | 2.7% | 0 | 2026-08-10 |
| `kraloveckey_ipsets_blocklist_cleantalk_new_7d` | GITHUB | 500 | 5.7% | 0 | 2026-08-11 |
| `theseuss_usom_siber_edl` | GITHUB | 16,380 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,947 | 23.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_all_feed` | GITHUB | 17,470 | 53.4% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_honeypot_feed` | GITHUB | 10,933 | 46.6% | 0 | 2026-08-12 |
| `oktayalver_siberkapan_list_nginx_feed` | GITHUB | 3,188 | 71.1% | 0 | 2026-08-12 |
| `zgzyh_malicious_website_detection` | GITHUB | 33,747 | 3.1% | 0 | 2026-08-15 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,540 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,063 | 9.3% | 0 | 2026-09-13 |
| `brandontroidl_blocklist` | GITHUB | 2,539 | 67.4% | 0 | 2026-09-24 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 90,678 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 96,247 | 1.9% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_31` | GITHUB | 93,215 | 2.2% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_22` | GITHUB | 94,528 | 2.1% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 45,771 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 6,999 | 84.4% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_ai_infra` | GITHUB | 2,507 | 76.9% | 0 | 2026-09-25 |
| `brandontroidl_blocklist_all_90d` | GITHUB | 5,791 | 61.9% | 0 | 2026-10-11 |
| `helio4k_bad_ip` | GITHUB | 1,301 | 43.3% | 0 | 2026-10-25 |
| `verkombr_block_list_firewalls` | GITHUB | 3,021 | 46.9% | 0 | 2026-10-25 |
| `blawoblowa_blackened` | GITHUB | 1,975 | 56.0% | 0 | 2026-11-01 |
| `kraloveckey_ipsets_blocklist_secops_tor_nodes` | GITHUB | 7,306 | 13.1% | 0 | 2026-11-08 |
| `kraloveckey_ipsets_blocklist_secops_tor_exits` | GITHUB | 1,231 | 69.7% | 0 | 2026-11-08 |
| `claudiusdecimius_ioc_ipsets_firehol_level4` | GITHUB | 157,193 | 1.6% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level2` | GITHUB | 15,417 | 19.8% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 579 | 32.4% | 0 | 2026-11-22 |
| `kraloveckey_ipsets_blocklist_myip_full` | GITHUB | 198,010 | 2.0% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_ultimate_hosts_ips0` | GITHUB | 144,543 | 0.1% | 0 | 2026-11-29 |
| `kraloveckey_ipsets_blocklist_myip` | GITHUB | 1,099 | 57.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,491 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,114 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 170 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,769 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,646 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 8,249 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,616 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,794 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 6,782 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 13,484 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 553 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,753 | 1.3% | 0 | 2026-12-01 |
| `nawabs11_terrarium` | GITHUB | 8,808 | 80.2% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet_blocklist_7d` | GITHUB | 8,481 | 69.3% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |

---
*Generiert: 2026-12-01 17:35 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 4.2 min |
| GitHub Fresh Discovery | 5.3 min |
| GitLab Discovery | 0.7 min |
| Bestehende Feeds refreshen | 0.7 min |
| Kandidaten bewerten | 2.3 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 133 |
| 3-Vorfilter | 1,847 |
| 4-Pruefplatz | 670 |
| 5-Bewertung | 458 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 31 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 24 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 16 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 14 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 12 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 10 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 1,418 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 153 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 153 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 40 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 40 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 23 |
| 4-Pruefplatz | kein Pruefplatz (Quote der Quelle voll) | 670 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 284 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 111 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 40 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 16 |
| 5-Bewertung | ANGENOMMEN | 3 |
| 5-Bewertung | abgelehnt: Identischer Inhalt wie ciphercortex_artex_iocs | 1 |