# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-04 23:13 CET (Europe/Berlin)

**Suchmodus:** nur Honigtöpfe (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **2772** |
| davon GitHub (Topics+Code) | **2730** |
| davon GitLab | **42** |
| davon Awesome-Lists | **226** |
| Tools/Libraries vor Eval gefiltert | **259** |
| davon Hard-Reject (awesome-Liste etc.) | **19** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **1093** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **322** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **322** |
| davon angenommene Repositories | **0** |
| davon abgelehnte Repositories | **322** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **147** |
| Abgelehnte Repositories (dieser Run) | **322** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **147** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **181930** |
| SQLite-Refresh-Cache-Hits | **145/147** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **228** |
| Repo zu alt (>30d) | **45** |
| Falsche Größe (<30 / >2,000,000 IPs) | **27** |
| IP-Datei veraltet (>21d, Proxy >5d) | **20** |
| Overlap mit HQ-Feeds zu gering (<20%) | **1** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **1** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `RocketGod-git/Flipper_Zero` | GITHUB | Zu alt: 310d |
| `A3h1nt/Dnsrr` | GITHUB | Zu alt: 1586d |
| `7h30th3r0n3/Evil-M5Project` | GITHUB | IP-Datei 849d alt |
| `SHUR1K-N/Flipper-Zero-BadKB-Files` | GITHUB | Zu alt: 826d |
| `dnif-archive/trigger-freshdesk` | GITHUB | Zu alt: 2734d |
| `gustavorodr/fde_luks_lab` | GITHUB | Zu alt: 365d |
| `charlietech255/cscaner` | GITHUB | Zu alt: 78d |
| `burakd81/bsvg` | GITHUB | Zu alt: 1561d |
| `mattbtr/HackingMitPython` | GITHUB | Zu alt: 563d |
| `CurrenlyDying/OPSEC-DEMON` | GITHUB | IP-Datei 24d alt |
| `shivaamsingh/CyberSentinel-AI` | GITHUB | Zu alt: 181d |
| `ojxl/Splunk-Detection-Lab` | GITHUB | Zu alt: 72d |
| `marcoss0ft/ai-techacker` | GITHUB | Zu alt: 59d |
| `Z3BRO/FzDumps` | GITHUB | Zu alt: 1413d |
| `JonasDallmann/abuse-sender` | GITHUB | Zu alt: 693d |
| `DogSoulDev/aresitos` | GITHUB | Zu alt: 427d |
| `Rrp14/Logia_ai` | GITHUB | Zu alt: 236d |
| `nirajmaharz/Splunk-Detection-Engineering-lab` | GITHUB | Zu alt: 184d |
| `sloth632/Bruce-Scripts-Heaven` | GITHUB | Zu alt: 44d |
| `peregrine-hammingbird/incident_ai` | GITHUB | Zu alt: 318d |
| `Abhiijit-06/Secops-guardai` | GITHUB | Zu alt: 31d |
| `dantavares/RouterOS-Scripts` | GITHUB | Zu alt: 740d |
| `AbdulAHAD968/EV-Charging-Ecosystem-SOC-OCPP-1.6-J---prototype` | GITHUB | Größe: 0 IPs |
| `ADolbyB/flipper-zero-files` | GITHUB | Zu alt: 891d |
| `T1M3-30M3/RootNotes` | GITHUB | Zu alt: 231d |
| `kvx17/kvxputer` | GITHUB | IP-Datei 59d alt |
| `dinhquanglam26082004/SOC-AI` | GITHUB | Größe: 0 IPs |
| `ritvox-solutions/CyberLLM` | GITHUB | Zu alt: 44d |
| `Sorted1/FlipperStuff` | GITHUB | Zu alt: 1283d |
| `Kaliroot10/Flipper-Zero-RogueMaster-Firmware` | GITHUB | Zu alt: 1420d |
| `luckenzy/Indesejaveis` | GITHUB | Zu alt: 52d |
| `Shajan-2002/Network-Pentest-Commands` | GITHUB | Zu alt: 487d |
| `knightmare2600/d4rkc0de` | GITHUB | Zu alt: 4150d |
| `NullException0/Basic-Penetration-Testing` | GITHUB | Zu alt: 2257d |
| `kbysuser/DevProject` | GITHUB | IP-Datei 115d alt |
| `FlipperSetup/FlipperSetup` | GITHUB | Zu alt: 1167d |
| `cyberseclabor/EthicalHacking` | GITHUB | Zu alt: 674d |
| `Nipunk6/CDC` | GITHUB | Zu alt: 46d |
| `Truvis/Sentinel` | GITHUB | Zu alt: 582d |
| `oisin404/Flipper-Files-For-DEXV-Firmware` | GITHUB | Zu alt: 1413d |
| `emreYbs/Directory_Bruter` | GITHUB | Zu alt: 1077d |
| `Kaliroot10/Flipper-Zero-SquachWare-Firmware` | GITHUB | Zu alt: 1420d |
| `ASP-29/ZeroX32` | GITHUB | Zu alt: 76d |
| `BekaValentine/c2_wiki_recovery` | GITHUB | Zu alt: 1507d |
| `Mrmatiiii/FlipperZero` | GITHUB | Zu alt: 1270d |
| `Oxooi/FlipperZero_BadUSB_scripts` | GITHUB | Zu alt: 1443d |
| `Cocainer/ClippingFracks` | GITHUB | Zu alt: 1492d |
| `ThreatDefence/agentic-attack-detections` | GITHUB | Overlap zu gering: 1.8% |
| `jtg007/rcbot2-empires` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iAm-182/cracksentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bonjoski/argus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RealXKenny/Arrakis-Control-Bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MariusTBjercke/sh4-60fps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArrakturIL/regional-osint-feeds` | GITHUB | Größe: 0 IPs |
| `aidarshakirovr/honeypot-lab` | GITHUB | Größe: 0 IPs |
| `0sumTX/agent-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Undertook4718/cf-ban-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/witen-blocker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlelanno/sol-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TomIntel6/intelasist-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noahoskwarek-bot/more-match-points` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mkaneria6/mcp-readiness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `treadcore/orreryq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mikesosacr/MKS-Ultimate-WebOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeffersonlouissh/DesafioDIO-BruteForce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Romario-Curiosidade/dio-desafio-bruteforce-kali-linux-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afuhtt/desafio-ciberseguranca-dio-bruteforce-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `g0d-damn/MD5_bruteforce_on_CPU_and_GPU` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manjotsodhi39/soc-windows-rdp-bruteforce-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aarohasapkota/threat-hunt-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `5t1ck/infocon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gamai-io/gamai-tripwire` | GITHUB | Größe: 0 IPs |
| `wafaa0FA/ai-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jayveervasava/CP-DFIR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BakarCipher/ThreatHunt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valerie2201/phishing-email-investigations` | GITHUB | Größe: 0 IPs |
| `theodore-brucker/threat-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tj-nova-labs/web-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thamas97/verimetry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Marlen000/smart-ssh-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `salticidae-io/owl` | GITHUB | Größe: 0 IPs |
| `fahammir112-art/wazuh-ssh-honeypot-detection` | GITHUB | Größe: 0 IPs |
| `NaiWuPu/honeypot-blocklist` | GITHUB | Format: 15.2% |
| `Kunal70616c/esp32-honeypot-logger` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amirsadra-dev/seller-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ragnarokv2/rust-eqemu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marcos-nunes-dev/albion-rage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JAReyes86/stalker-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BaaRai/ARTEX` | GITHUB | Größe: 0 IPs |
| `ljagiello/lastwar-client` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Terngi-AI/tergniai-multilang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dicklesworthstone/franken_alignment` | GITHUB | IP-Datei 51d alt |
| `scarletnx/ucas` | GITHUB | Größe: 0 IPs |
| `hartj77-blip/CardPuter-OS.4ME-U` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matteobaccan/FinalCommander` | GITHUB | Größe: 0 IPs |
| `buldezir/remote-agent` | GITHUB | IP-Datei 54d alt |
| `Amitrajeetpaul/war-council` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `noire342/openrac-mods` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ExxML/AutoApply` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roge-rm/SnapRacers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exobhavinss-sketch/TF-141-Heatshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seanrobertwright/Quay-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devmogged/moddedMC-rust` | GITHUB | Größe: 0 IPs |
| `ericseandevlin/lookout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meiling0131/Poker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stxrmik/antigravity-plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TYEclipse/dsh-plugins-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `varshithaaaagedda/Vyuham` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `efops/capsule` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Soliton0382/A.U.R.O.R.A.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waldenthenerd/GiraffeRampage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Relentless757/SurvivorCommunity` | GITHUB | Größe: 0 IPs |
| `dgsgc/astro-target-planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaksimGalatin/padam-nocturne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Utkarsh56016/homenet-aiss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `davidnadhon/masterclass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jvea03/tetrisphere-godot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hdmihai/radarcry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GingerGraham/workbench-core` | GITHUB | IP-Datei 40d alt |
| `blam23/DoubleAgent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heidrickla/ha-ai-console` | GITHUB | Größe: 0 IPs |
| `JamikKhidirov/TravelGo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrSturn/ObsidianX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dugongue/MathProofs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Theblackcat98/github-stars` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gak88/GaleCFD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `allansomensi/snook-legend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Pillar-Chinese-Bible-Church/pcbc-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drakestapleton/omega-principia` | GITHUB | Größe: 0 IPs |
| `moffatwarren/HaakonLife` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tikitikitrey04/d-and-d-character-tracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chadmcox/Copilot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nonanik112/Network-Analyzer` | GITHUB | Größe: 0 IPs |
| `thepeakiscold/pozitron-market` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MahmoudSamour/souq-commerce-swarm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaykk99/recon-anything` | GITHUB | IP-Datei 32d alt |
| `Dysteria23/kendex_v1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youthmy11-ai/youthmy11-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mractivitiestz/mractivities` | GITHUB | IP-Datei 35d alt |
| `malek9art/Arafat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quarry-design-group/quarry-marketing-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atomiquest/shed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pooo000/heurastudios-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ulasnsr/nasvel-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `solwhalelabs/evm-token-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ihusnainalii/terraform-oci-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `belovedtoluwanimi/Koin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AldinSkripter/olkontor.eu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anygershousekeeping/anygershousekeeping.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Collinsthe4th/virtual-sign-out-web-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `s4ztz4bnf6-maker/longtail-sentinel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adambernier/aegis-ci` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ammaryasser263/aws-enterprise-security-architecture` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `florianwillms0/fact-config-audit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AppNestLabs/anl-kageai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HolecekProjects/agent-antivirus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RuNick7/navidrome-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `V7-Awad/Hummus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lu-dos/veille-logement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `issinoho/vms-grep` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ossebosse/smako` | GITHUB | Größe: 0 IPs |
| `rafaabou/talk-to-me-portugues` | GITHUB | Größe: 0 IPs |
| `thepaypay420/MetaDeals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RafaVPDev/guardai-dio-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DiegoCalixta/dio-kali-medusa-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Network-Detection-and-Response/machine_learning` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Network-Detection-and-Response/frontend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xpu48/Network-System-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pen-alchemist/timetravel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `InfoSecMastery/Mini-Splunk-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piyushonsol/appyi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ysmouhib/hj-vdw-reproducibility` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RafaelVilque/desafio-medusa-kali` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `datadiego/raccoon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DonutDan1/reconx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrimitiveTechExperience/CSC413-Final-Project-Leaning-Unknown-Cyberattacks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnashyaRDevnath/caesar-cipher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fatmabaccari/ProjetMCP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Craikan/voip-suricata` | GITHUB | Größe: 0 IPs |
| `xanderhendriks/treat-dispenser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raghulnataraja-cmd/ENERGY-THEFT-DETECTOR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AliTaheriMotlagh/streetquest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wildshark/ServerOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vkk5880/Sartham` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abishek20061010-collab/Off-The-Map` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `H090904/OFF-THE-MAP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brucemoses01-lab/OFF-THE-MAP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rg1garland/AI_LabAndLessonsInCyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MAngelVillegasTorres/SDN-ONOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/biznova-popups-popup-builder-opt-in-forms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HS1HYDRAX7/monocross-studios` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cheeseonamonkey/fucking-minimal-linux` | GITHUB | Größe: 0 IPs |
| `Priyanshu2068/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Belkins/pqcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ARYAN852963/systems-engineering-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lpcms/gocar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Atlas1022/Nextjs-FastAPI-PostgreSQL-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SilentC0bra/NetScout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloviaLee/HoneypotProject` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fidelchilpe04-web/taller-mecanico-grupo-10` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Revaltus/Stephen-P.-Pryor-CPA` | GITHUB | IP-Datei 95d alt |
| `Revaltus/Berg-Advisors` | GITHUB | IP-Datei 73d alt |
| `Revaltus/TruCount-CPA` | GITHUB | IP-Datei 92d alt |
| `Revaltus/Kinexus-CPAs-Advisors` | GITHUB | IP-Datei 100d alt |
| `Revaltus/BussCPA` | GITHUB | IP-Datei 95d alt |
| `Revaltus/Aurora-Consulting-Group` | GITHUB | IP-Datei 100d alt |
| `Revaltus/Accord-Advisors` | GITHUB | IP-Datei 106d alt |
| `herkesisikecem/Sorrel-BWK-tryout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Revaltus/Abramson-Company-LLC` | GITHUB | IP-Datei 112d alt |
| `kralstar369-hub/JIMI-DEX` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nbonamy-google/ai-in-5-days-assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SachinSenthilkumar01/ENERGY_THEFT_DETECTOR-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rakibul-rahi/hybrid-blockchain-thesis` | GITHUB | Größe: 0 IPs |
| `MrSpy00/mrSpyCC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keegandonley/hacker-news-reports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `feather-tunnel/feathertunnel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `long2know/poly-vector-racer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Z-E-7-0-7-R-O/ZeroResearch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fl9ppy/NeutronCore` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wafaa0FA/ai-security-copilot` | GITHUB | Größe: 0 IPs |
| `trueopenseat/openseat` | GITHUB | Größe: 0 IPs |
| `vaibhav4046/humpty-dumpty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PedroYP/hauntkit` | GITHUB | Größe: 0 IPs |
| `timothydevQ/rootbound-plant-co` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aidarshakirovr/aidarshakirovr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `skmurthy1/nexora-softwares-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1VIRUS7/VIRUS-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bromenie2026-commits/Cointracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Alexbl00m/coachvy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `santhosh12133/portpofio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thelasttwenty/gem-radar-worker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YzbaH/lina-compliance-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomasa413-max/transit-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bavishkmr/BIZIBUSS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `auraauvarose/portofolioV2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `roht0515/home_assesment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RippleStudioLLC/darza-translations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nl-source/pip-kitchen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tuner12/halcyon-days` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sleepy-clemzer/PokeInvest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `spicouc/glp1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gillesmagneville/zfs-toolbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ToroVtn/cchobi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `northlinehydrology/swatplus-bmi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tapankrath/VantEdgeAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dewerwork/guild_game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pulsexperiment/pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miracuzzy/fair-table` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evodube/WastelandWagers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tentac0la/psxmaker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sticksimsai/trenched` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elmacs/Roadbook-4x4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kowalczykbartek74-cpu/skrot-bm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `viplegend56-glitch/collapse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `freemansoft/maestro-webusb-control-center` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seojinl0625/cozyrobloxbaking` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FernbankLINKSRobotics/BEST2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucasrosafix-ux/LandindPageKaiabiClienteFinal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ShinraInra/cyberlab-x` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EkpesJames/value-stock-vault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BoomForge/TassieNow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DmitriyDzhambek/DIMVEXOR-Life-HUB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kpmulligan23-creator/spiral-forms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sahing/arceling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `friends4fantasy/onesandzeroes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `petedevop/pagerpete` | GITHUB | Größe: 0 IPs |
| `dengjunqian2/word-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benhartwich/allskyhub-homeassistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ardikusuma25/news-image-20261204` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elionhutnguyen/nixos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shreyascode11/SRM-Redesign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dmitryduev/waffle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `satan666000/Radar-Y-Mapa-Satelital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dek-admin-dkeller/apsis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `makesgamessteve-hash/saucer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `plaguedoctorgamelab-lgtm/stardew-longdark-hybrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Krishna-1812/fungames` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yildirimsamet/astera-online` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chvvkumar/GalactiLog-Desktop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnmorrisdotca/dougu-sports` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jeerun/loadwise-rover` | GITHUB | Größe: 0 IPs |
| `vasilyevstan/LiveTrafficStan` | GITHUB | Größe: 0 IPs |
| `Konuz/Session-Planner` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kizu-gatekeeper/news-image-20261204` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0x5t4l1n/evergreen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `auth-Afham/space-stress-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbhinavSingh1176/Astronomy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `johnmorrisdotca/senshu-jerseys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nairashwin9297/Follow-Up-Priority-Board` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ItzReallyTime/lab-rats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munkacsymj/origin2sl` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olgunozoktas/laravel-security-check` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reihooneh/daily-challenges` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DINH-iy/zonneplan_energie_ofzo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nanaubusiness/free-exam-revision-sites` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdultuasikal/-Rensenware-Reverse-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `suzukir987/School-Hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GamerDAC/neon-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DucAnhLe1992/webhook-delivery-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MidNaiT02/AI-driven-software-engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `souhaibothmani/mail-orca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Roniakia/Lu4-Stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `auric/pr-review-inbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mp3928482/flight-sim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hexawar/lames-et-lanternes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `deforddm/from-the-ranks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `upenn-embedded/final-project-f26-t07` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hemanth2423/GTM-evals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ManoloEightBits/whirl-tour-ps2-decomp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ngagesdk/PhantomKingdom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `partrita/warant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kalex051/applied-ai-system-final` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sonountaleban/FiatG91Y` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sejall-089/voice-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `proof402/proof402` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CipherOcto/craftkit` | GITHUB | IP-Datei 40d alt |
| `devstaff-crete/DevStaff-Heraklion` | GITHUB | IP-Datei 3977d alt |
| `clinton9999/Flipper_Zero` | GITHUB | Zu alt: 414d |
| `REGIS-lab/MobSTer` | GITHUB | Zu alt: 3644d |
| `VictorCovalski/exehda-sa` | GITHUB | Zu alt: 2902d |
| `muhammadusamahoyrr/EdgeFlow-IDS` | GITHUB | IP-Datei 33d alt |
| `saksham000/Port-Swigger-Web-Security-Notes` | GITHUB | Zu alt: 516d |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 22,841 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ustc_blacklist` | GITHUB | 8,506 | 1.8% | 49 | 2026-07-04 |
| `antoinevastel_avastel_bot_ips_lists` | GITHUB | 499,800 | 0.2% | 120 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list` | GITHUB | 3,570 | 1.9% | 44 | 2026-07-04 |
| `vmheaven_vmheaven_io_free_proxy_list_https` | GITHUB | 4,682 | 1.9% | 44 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list` | GITHUB | 956 | 6.2% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_all_ssl` | GITHUB | 508 | 8.6% | 60 | 2026-07-04 |
| `vpslabcloud_vpslab_free_proxy_list_socks5_all` | GITHUB | 259 | 12.8% | 60 | 2026-07-04 |
| `tuanminpay_live_proxy` | GITHUB | 16,934 | 1.4% | 51 | 2026-07-05 |
| `gitrecon1455_fresh_proxy_list` | GITHUB | 234,400 | 0.2% | 106 | 2026-07-05 |
| `noctiro_getproxy` | GITHUB | 4,573 | 1.3% | 116 | 2026-07-05 |
| `noctiro_getproxy_socks5` | GITHUB | 7,153 | 2.6% | 116 | 2026-07-05 |
| `mitchellkrogza_nginx_ultimate_bad_bot_blocker` | GITHUB | 10,635 | 93.4% | 4764 | 2026-07-22 |
| `hookzof_socks5_list` | GITHUB | 5,316 | 22.1% | 1030 | 2026-08-04 |
| `criticalpathsecurity_public_intelligence_feeds` | GITHUB | 32,778 | 3.8% | 133 | 2026-09-04 |
| `alsyundawy_mikrotik_blacklist_emerging_threats` | GITHUB | 584 | 19.0% | 49 | 2026-11-22 |
| `mrmarble_proxy_list` | GITHUB | 1,191 | 79.4% | 109 | 2026-11-29 |
| `mrmarble_proxy_list_http` | GITHUB | 402 | 12.8% | 109 | 2026-11-29 |
| `cbuijs_hagezi` | GITHUB | 29,119 | 36.4% | 133 | 2026-12-01 |
| `criticalpathsecurity_zeek_intelligence_feeds` | GITHUB | 726 | 73.4% | 408 | 2026-12-01 |
| `raven_gt_ai_agent_attack_signatures` | GITHUB | 1,156 | 36.7% | 46 | 2026-12-03 |
| `mohammedcha_proxripper` | GITHUB | 54,527 | 0.3% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks4` | GITHUB | 112,670 | 0.1% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_http` | GITHUB | 117,985 | 0.2% | 36 | 2026-07-05 |
| `mohammedcha_proxripper_socks5` | GITHUB | 119,051 | 0.2% | 36 | 2026-07-05 |
| `cbuijs_accomplist` | GITHUB | 110,728 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 6,932 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 143,022 | 0.6% | 20 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 92,949 | 36.7% | 8 | 2026-05-28 |
| `ankaboot_source_email_open_data` | GITHUB | 498,703 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 104,073 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,402 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 156,157 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 80,144 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 120,319 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 329,849 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 70,775 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 246,536 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 25,789 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 15,193 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 13,806 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,370 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,499 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 3,695 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 30,936 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,548 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,248 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 32,514 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,155 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 686 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 2,763 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,540 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,037 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 156,109 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 28,770 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 5,293 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,868 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,343 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,308 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,475 | 85.0% | 10 | 2026-11-30 |
| `ian_lusule_proxies` | GITHUB | 2,866 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 353,217 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 231,927 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 763 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,894 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,374 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 30 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,316 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,427 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 71 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,440 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,753 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 70 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,345 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 192,964 | 22.4% | 3 | 2026-11-29 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 187,292 | 51.5% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 58,224 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 144,818 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,533 | 48.5% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 51,897 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,937 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 184,368 | 64.5% | 0 | 2026-05-30 |
| `kraloveckey_ipsets_blocklist_iblocklist_level1` | GITHUB | 24,168 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_ipsum` | GITHUB | 184,367 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level2` | GITHUB | 3,104 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_edu` | GITHUB | 1,236 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_level3` | GITHUB | 495 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_threatview_high_conf` | GITHUB | 15,869 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_yoyo_adservers` | GITHUB | 8,690 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_cleantalk_30d` | GITHUB | 6,332 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_ads` | GITHUB | 2,116 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_iblocklist_spyware` | GITHUB | 2,531 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_socks_proxy_30d` | GITHUB | 2,155 | 13.1% | 0 | 2026-06-28 |
| `kraloveckey_ipsets_blocklist_php_bad_30d` | GITHUB | 656 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_spammers_30d` | GITHUB | 576 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_php_commenters_30d` | GITHUB | 653 | 13.1% | 0 | 2026-07-03 |
| `kraloveckey_ipsets_blocklist_sblam` | GITHUB | 1,162 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_php_dictionary_30d` | GITHUB | 500 | 13.1% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_sslproxies_30d` | GITHUB | 798 | 6.0% | 0 | 2026-07-04 |
| `kraloveckey_ipsets_blocklist_tor_exits_30d` | GITHUB | 1,469 | 46.7% | 0 | 2026-07-31 |
| `cercatrova21_blocklist` | GITHUB | 9,358 | 44.4% | 0 | 2026-08-08 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,378 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 39,305 | 49.2% | 0 | 2026-08-09 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,666 | 2.7% | 0 | 2026-08-10 |
| `theseuss_usom_siber_edl` | GITHUB | 16,420 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,588 | 23.4% | 0 | 2026-08-12 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,633 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,103 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 89,612 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 96,950 | 1.9% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 47,751 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,223 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,025 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 631 | 32.4% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,539 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,154 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 193 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,795 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,420 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,124 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,722 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 95,890 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 8,183 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 13,895 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 555 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,773 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `navaneethkrishnan1_tw_threatfox_iocs` | GITHUB | 4,843 | 1.0% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 15,266 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 325 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,619 | 37.2% | 0 | 2026-12-01 |
| `kyos0109_bad_bad_ips` | GITHUB | 55,012 | 58.3% | 0 | 2026-12-04 |
| `gennadii75_sml_network_v2` | GITHUB | 337 | 62.0% | 0 | 2026-12-04 |

---
*Generiert: 2026-12-04 23:13 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 3.5 min |
| GitHub Fresh Discovery | 2.3 min |
| GitLab Discovery | 0.7 min |
| Bestehende Feeds refreshen | 0.3 min |
| Kandidaten bewerten | 1.7 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 126 |
| 3-Vorfilter | 2,447 |
| 5-Bewertung | 322 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 26 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 26 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 16 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 12 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 11 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 11 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 1,093 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 925 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 238 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 88 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 68 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 19 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 228 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 45 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 27 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 20 |
| 5-Bewertung | abgelehnt: Overlap zu gering: N.N% | 1 |
| 5-Bewertung | abgelehnt: Format: N.N% | 1 |