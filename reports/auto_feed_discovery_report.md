# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-05 11:22 CET (Europe/Berlin)

**Suchmodus:** nur Honigtöpfe (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **2902** |
| davon GitHub (Topics+Code) | **2860** |
| davon GitLab | **42** |
| davon Awesome-Lists | **184** |
| Tools/Libraries vor Eval gefiltert | **184** |
| davon Hard-Reject (awesome-Liste etc.) | **28** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **1439** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **393** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **393** |
| davon angenommene Repositories | **0** |
| davon abgelehnte Repositories | **393** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **146** |
| Abgelehnte Repositories (dieser Run) | **393** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **146** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182388** |
| SQLite-Refresh-Cache-Hits | **48/147** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **265** |
| Repo zu alt (>30d) | **85** |
| Falsche Größe (<30 / >2,000,000 IPs) | **24** |
| IP-Datei veraltet (>21d, Proxy >5d) | **18** |
| Format-Qualität zu niedrig (<30% IP-Zeilen) | **1** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `ptrickyy/honeypot-field-study-2026-04` | GITHUB | Zu alt: 231d |
| `Panussu/HackathonGroup3` | GITHUB | Zu alt: 175d |
| `jaegeral/osint-timelines` | GITHUB | Zu alt: 1263d |
| `pvpiv/pogo_search_string` | GITHUB | IP-Datei 740d alt |
| `chensy618/HoneyFarm` | GITHUB | Zu alt: 466d |
| `DataHaskell/sabela` | GITHUB | IP-Datei 155d alt |
| `HaiderAbbas0/FYP` | GITHUB | IP-Datei 22d alt |
| `BakerWomack/MultiFactor` | GITHUB | Zu alt: 389d |
| `minhhuysgdev/LLM-TKIG` | GITHUB | Zu alt: 460d |
| `djanluka/FuzzyClassification` | GITHUB | Zu alt: 2095d |
| `filipacarreira/streamlit_football_analytics` | GITHUB | Zu alt: 551d |
| `dcnb/working-sa` | GITHUB | Zu alt: 1276d |
| `Mohd-Taqiuddin/Data-Collection-Bounty-Metamorphosis-` | GITHUB | Zu alt: 1539d |
| `aenoshrajora/vulnhive` | GITHUB | Zu alt: 722d |
| `NaveenJc10/Multi-Protocol-Honeypot-with-ML` | GITHUB | Zu alt: 343d |
| `indieweb/wiki` | GITHUB | IP-Datei 24d alt |
| `Stickano/ArchCheatSheet` | GITHUB | Zu alt: 2820d |
| `WPCloudDeploy/wp-cloud-deploy` | GITHUB | Zu alt: 938d |
| `mothsART/wiki-corrector` | GITHUB | Zu alt: 658d |
| `fmateo05/provisioner-opentelecom` | GITHUB | Zu alt: 1463d |
| `smoses45/TeamAwesomeNovember2014` | GITHUB | Zu alt: 4041d |
| `mspreij/d` | GITHUB | IP-Datei 165d alt |
| `zhi666/linux` | GITHUB | Zu alt: 1265d |
| `6Tmik/6tmik` | GITHUB | Zu alt: 688d |
| `DebandeAurelienHeh/projet_linux` | GITHUB | Zu alt: 569d |
| `robingreig/raspi-git` | GITHUB | IP-Datei 1494d alt |
| `gadgino/ubuntu-fr-doc` | GITHUB | Zu alt: 3126d |
| `ojeytonwilliams/provisioning-scripts` | GITHUB | Zu alt: 2711d |
| `maebsy/linux-server-ops` | GITHUB | IP-Datei 25d alt |
| `tripLr/fedora_server_tools` | GITHUB | Zu alt: 2596d |
| `tushartushar/dbSmellsData` | GITHUB | Zu alt: 3333d |
| `EnsarYIRTICI/docs` | GITHUB | Zu alt: 175d |
| `joved-git/howto-howto` | GITHUB | Zu alt: 55d |
| `talha-riaz/secure-gpu-stack` | GITHUB | Zu alt: 36d |
| `PabloVLS/AtaqueForcaBruta-MecanismosDefesa` | GITHUB | Zu alt: 165d |
| `ribafs2/material` | GITHUB | Zu alt: 850d |
| `Darkhorse31/Tracelyn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyrilvincent/skema` | GITHUB | Zu alt: 52d |
| `wujun728/jun_k8s_docker` | GITHUB | Zu alt: 621d |
| `tinaponting/ai-robots-scrapers` | GITHUB | Zu alt: 34d |
| `denkoushi/RaspberryPiSystem_002` | GITHUB | IP-Datei 335d alt |
| `xe1phix/LPIC-2-Exam-Notes` | GITHUB | Zu alt: 773d |
| `cosmos-esi-2026/sigeru` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r0g18/linuxB2` | GITHUB | Zu alt: 690d |
| `littlebizzy/slickstack` | GITHUB | Größe: 0 IPs |
| `meditator3/devops_scripts` | GITHUB | Zu alt: 203d |
| `Hussein2112/text` | GITHUB | Zu alt: 850d |
| `iveteran/HelloWorldSquare` | GITHUB | Zu alt: 179d |
| `OverlordAkise/website-sources` | GITHUB | Zu alt: 424d |
| `RohitGaj/Enterprise-Network-Defense-Secure-Application-Monitoring` | GITHUB | Zu alt: 301d |
| `ilyabobrusev/alpha` | GITHUB | Zu alt: 565d |
| `txomon/lede-docs` | GITHUB | Zu alt: 3310d |
| `MrKay12/holbertonschool-cybersecurity` | GITHUB | IP-Datei 23d alt |
| `icodeforlove/slickstack` | GITHUB | Zu alt: 690d |
| `AKASH991833/linux-projects` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c0m4r/iptables-analyzer` | GITHUB | Größe: 0 IPs |
| `bspeelm/silverblue-sentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Machi-Systems/wpcd-community-edition` | GITHUB | Zu alt: 832d |
| `developvi/dvi-cloud-deploy` | GITHUB | Zu alt: 80d |
| `fmateo05/provisioner-linphone` | GITHUB | Zu alt: 1087d |
| `jacobyoby/honeypot-blocklist` | GITHUB | Format: 20.4% |
| `interplains/Zero-Breach-Toolkit` | GITHUB | IP-Datei 38d alt |
| `hyscaler/HyScribe` | GITHUB | Größe: 0 IPs |
| `stamparm/ipnoise` | GITHUB | IP-Datei 38d alt |
| `zyvorai/zyvor-kavach` | GITHUB | Größe: 0 IPs |
| `romit-on/Bsides-Kolkata_Practical-Threat-Hunting-Detection-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ozayyyy/Jargon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `can-yazicioglu/authlog-watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nagarajant37/Nagarajant37` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Crypto90/NovaShield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eren200106/ssh-honeypot-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sameeksha708/email-spam-detection-tfidf` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wrenagent-app/wren` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `altrudev/PostQuantum` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybernerd-josh/wazuh-siem-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mehmetaksy/soc-lab` | GITHUB | Größe: 0 IPs |
| `YuVea21/Home-lab-infosec` | GITHUB | Größe: 0 IPs |
| `jrosario179/Wazuh-SOC-Home-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jusso-dev/blueboard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MohamadHammoura/pi5-network-sensor-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Putta03/tryhackme-ai-security-threats-writeup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simra-imran-1/CounterShift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fatzzi/clickfix-campaign-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hound-from-the-underground/is-this-shell-even-real` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exinorg/antibot-ia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Termsany/scanner` | GITHUB | Größe: 0 IPs |
| `infosec4tc-hub/cs365-sarab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `surejam1/ssh-honeypot-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thejabrics-jpg/solana-preswap-coingecko-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `W-M-R/rankings-hub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PxA-Labs/sl5-metamorphic-threat-eval` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poorvimishra15/MuleGuard--Mule-Ring-Detection-System` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jantursky/le-sus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AIDotNet/Octopus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ValkAlvitr/HoneyKiller-AutoPentest` | GITHUB | IP-Datei 32d alt |
| `PDZRestored/PerfectDarkZeroRestored` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `colonelpanichacks/oui-spy-recon-app` | GITHUB | Größe: 0 IPs |
| `hxebolax/PuertoBravo` | GITHUB | Größe: 0 IPs |
| `Stratus-Security/Sift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MotaviaWorks/PSIVRecomp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haroldo-ok/sonic-md-gbc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rndinfosecguy/BlackSignal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DAVOE75/AltGraph` | GITHUB | IP-Datei 60d alt |
| `ChipsAhoiMcCoy/arcana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mohadexter/PixieCoreX` | GITHUB | Größe: 0 IPs |
| `ASCoding11/ASCoding11.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dashidhy/UWB-Self-Localization` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VSHT3/flipper-one-emu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kn1ghts-Org/ctfd-locked` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vlang/zed.v` | GITHUB | Größe: 0 IPs |
| `joe1chief/taste-your-taste` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mauryarahul007/trip_tracker_2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nordic-crypto-org/nordic-crypto` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mantiq-com/herdr-telescope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mazi3012/Pumpkin-Shell` | GITHUB | Größe: 0 IPs |
| `KaraZajac/FlipperOneEmu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `soonerorlaternb/rucctf-misc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praveenthan45/LinkQ-Consulting-Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lucas1313-git/Pool-master-counter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `victorastren/medium-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dongwookim-ml/Phonics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `revilend/teachermuzaffaruz` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `se7enxweb/create-exponentialcms` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neoground/pqcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hartj77-blip/CardPuter-Apps.4ME-U` | GITHUB | Größe: 0 IPs |
| `Ganmu191/AIgc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlGhozaliRamadhan/artex` | GITHUB | Größe: 0 IPs |
| `nycoagung/zoraxy-analytics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UK-Cyber-Defence/wazuh-zeek-node` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akileshanand302006-sketch/Akilesh-A-Software-Systems-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vylonvygh/zephyrveil-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cmlagatuz/starapple-apps-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brainmox/agent-365` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `senisinx/fog-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anshgangwar786/Tech-Vedha-Admin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AOShei/go-fast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakobskerbis/Evklid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mtg101/KTBT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinaydm416/html-2-videos-templates` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hugalafutro/Harmony3StrictCompat` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `axd1967/vendor-branching` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arnav-M10/Twindex` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhishekkumar0123/new-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Chibey-max/Quaestor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oliviareed6959/home-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leon7571/cheatsheet-6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r00tb0ss/GlobalThreatMap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `leojohnson5115/aliases-2024` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `markeljan/anonl-chat` | GITHUB | Größe: 0 IPs |
| `GHLists/new-mcp-servers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `saisevasangh/operations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seois011011-hue/solana-tailguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TrungHieu163/Recommend-Book-Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nhatanhvietsg-dotcom/xehalong` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pcmoan70/BirdsWhere-rc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blurdec/Prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `schmyga/samsung` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CalethGANDAHO/El-fuego` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashishchauhan890/asmionix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lukaszcyber1/mazovia-fintech-security-program` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sufyan-Ali1/articles-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hashim-baya/Vineyard_TTC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HarshBhushan2007/hb-build-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fadysamir95/royal-aluminium` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aswathy441/classic-furnishing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RBox-Agent/twin-flame-protocol` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munenemithamo/ShoalHomes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seniorzdev-sys/SeniorzDev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CHIPltd/Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `u9321233668-ctrl/nettruder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `v3rm1/tn-hud-android` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulkareemKR/ci-workflows` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jpbndl/vibe-coding-reliability` | GITHUB | Größe: 0 IPs |
| `zulhardy-lab/private-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OGD09/radiolack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sozialwelten/werkzeuge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oussamasaidguerni-cyber/oussamasaidguerni-cyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LecyonM/multitool` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `burniern/FitWebApp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mashraq/openmorals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yoelpranatawork/project_mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monkey1911/Sidetone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blckdvc/Naslab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xuange-hu/hookvet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xuange-hu/sshdguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AswinRP777/VAPT-Fieldbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chuidi-12/1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cognirail/gitgator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kete-org/kete-loom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `atmarx/a-site-of-ones-own` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `waleedhassan-dev/ThreatVision-AI` | GITHUB | Größe: 0 IPs |
| `denisseram/fuzzy-sets-explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zankls777/dymes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dannieujang/cloud-soc-lab` | GITHUB | Größe: 0 IPs |
| `Shikigami1606/VectorDB-Vector-Database-with-RAG-Pipeline-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanjeet215/leetcode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anjum-k/Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pandolien/project_amr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mehdi-Khan-Ahamdi/SOC-Analyst-Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joyboyid/catata-bandit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `iwasborninbali/oeis-A______-maximal-no-three-in-line-by-size` | GITHUB | IP-Datei 23d alt |
| `archizzl/kylemaclachlanphotography` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SYaoJun/indexes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4B72697368/bruteforces` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kushal-MR/dsa-el-semantic-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simonkoszu/liveuamap-osint-monitor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cyberswat141/jims-assignment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rizwannshaik/Enterprise-SOC-homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vanshgotit/SynPassport` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aadith1422/cybersecurity-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `somebody-is-too-good-2/clan-performances` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drsumaiya/drsumaiya.com-upptime` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jeet6421/cybrot-soc-core` | GITHUB | Größe: 0 IPs |
| `rizko-d/ctipivot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muaz-32/hirelens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `balakodavati123-ops/Website-Rules` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rossaddison/invoice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ULTRAAAA3000/vaneapp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PyMite6941/social-safe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertpezdirc12-design/radioclyde` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mkcs28/evalsuite-python` | GITHUB | Größe: 0 IPs |
| `Tfadaka/Active-directory-pentesting-1-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LuD1161/SimpleEvents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `silintsarojkumar/Kanaka-trv` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IwillBeGoogler/Backend` | GITHUB | IP-Datei 26d alt |
| `vnral/vnral` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `straightflushplumbing03/-Up2datewebsiteseo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mars69kk/Scamurai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gl1tch0x1/nextguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `httpmonish/TripLine` | GITHUB | IP-Datei 49d alt |
| `adoology/adoology-wp-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ProximaCA/artex-copatelonline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lou2225/myPortfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rayetun/rayetun-crm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudraa0604/khojbeen.ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vermapiyush18/veyra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `internfyin-alt/pic-pro-photography` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kaviarasuzedx/kaviarasueditor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xondell/moldagrotech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mabaniprojects-cpu/glex-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kanav-rvce/PaperZero` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amitsaini2025/bansal_lawyers_latest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ItzBrezzX/Report-Web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GUOJUNGROUP/GUOGROUP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grrlkk/writing-agent-arxiv-daily` | GITHUB | IP-Datei 108d alt |
| `Kazi-Rayhan/ugvrich` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hsdhdxhhx/tailpulse-coingecko-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jikrilar/hoaxlin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shakthi-raja/cns-lab-coursework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `KevLift/upuls-international` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haridev98/haridev98.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Volam-Rakshith/SmartFlow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AuronixCommerce/auronixwebsite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MagicalWig34653/newsletter-rs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rudraezz22/claimcheck` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simon4040/tailfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `harshithnegi/CEH-v13-Learning-Repository` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `himanshu75990/truthlens` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Supa-Media/context` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thijil-Thejaswi-MN/Agent_Governance` | GITHUB | IP-Datei 43d alt |
| `arshansiddiqui347/quiettrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HenryCooper86/oxAudit` | GITHUB | Größe: 0 IPs |
| `ismile94/universal-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `7Eshaan/Tabnaut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `divhanimajokweni-ctrl/vvu-pre-sale-orders` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ADRI2LX/NEXUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ChasePassion/local-runtime-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AkshatP-Dev/BlueWatch-SOC-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chiwong2050-max/classifieds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sinajokarr/porfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NasirUddin93/zylvexa_frontend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wittemann/bretten-kangaroos.net` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muskanjindal22/lehansdh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Crash-Cart/Crash-Cart` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bermudd95/soc-seceng-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `melsavetisyan/HoneyTrace` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `andrewmadume/Personal-Fitness-Training` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fivestarcam/fivestarcam.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fakemail2341678-oss/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zbeszbes12-cell/savdo_sayt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `josttt17/misfire` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AI-worker-repos/AI-sylotea` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Junaid7798/Freelance-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arctic90/lokalo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mahmudultopu/kaalbela` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RKLUXMNL/RK-luxmnl-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ekinsipahi/dental-tourism.tr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `priyanshu8586/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mousainternational/surmusic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DJilanov/discord-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `olitechs/LoopQR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kayyuo55-stack/vdh-distill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AptiloOfficial/NeDE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `magidmroueh/games` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Avijit0104/7_guti` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nishaj2896/recipe-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arm799/nightfall-camp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CaszGamerMD/golems_plus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsetza/Sportle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shlitay/motzkin-legends` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dan-Ukendi/Dnd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tusov-home/Budgeting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trumfa/poupencamp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wray-lee/stool-gno` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FireFoxx150/MintCare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arkbil/SmartPot-IoT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrJimmmySmitts/number-go-up` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mitateg/PAD_Project_2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agonizingpill/wangxu-0060-fan-pu-she-qu-shi-nei-zhi-wu-jiao-huan-biao-qian-wu-tie-fu-he-xnxs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `codyjgreen/garden-planner-prototype` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `psummo/drive-tube` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `growth-marketer-builds/fairpromo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `poletseib-ui/koni` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prathmeshhumane-6967/redkross-task3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PrimelPJ/snare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Hamzabinmaqsood/The-Azadi-Times` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanjay-125/uiimprove` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mariappanbcompa/Master_Mindz_Landing_Page` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rstoi/lina-confere` | GITHUB | Größe: 0 IPs |
| `danielarruda07/seginfo-study` | GITHUB | Größe: 0 IPs |
| `DIO07-0309/roguelike-cpp-3d` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shyamsarkar241462-svg/dental-website-design-6` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BulletTeam/Green-Bull-Algo-Builder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BaffledHedgehog/govnozhevanie` | GITHUB | Größe: 0 IPs |
| `inzombieland/omo-ai-security-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `udeudeude/solving-count-to-10` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rezzix/forge-of-the-eight-stones` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luongnv89/ahead-of-time` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `legluondunet/SpiderMan2k2Fix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Nidhi-Reddy/Adaptive_memory_landscape_network_cyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hunar2006/Memoir` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Peyton997/gigglo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lochangowda10/Neural-Nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mh-Earth/stringforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aleksei-severin/Severin_Nixie_Clock` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jcrush911/LegendsArena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `librewolfsigma/stockfish-teacher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eye-of-rah88/CloudReview` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `c4glars/bloomguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eli3360593302-hue/published-preprints` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maharjansamish/Personal-portfolio-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Michaellovestocode/fixit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samiabdulnour/au-site-analysis` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `systemslibrarian/crypto-lab-compression-leak` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `h4ck0lympus/browser-exploitation-dojo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JiteshJain123/Ashvini` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joegoggin/goggin-os` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JohnGavin/astrostatistics` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wescom-matt/ember` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/debounce-io-email-validator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JORJ1989G/GSD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rTorms12/fish-nasty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idryssj31/DataTest` | GITHUB | Zu alt: 619d |
| `CragonGame/CasinosClient` | GITHUB | Zu alt: 1263d |
| `rktjmp/hotpot.nvim` | GITHUB | Zu alt: 129d |
| `pietroepis/ml-project-work` | GITHUB | Zu alt: 1507d |
| `canghongjian/beam_retriever` | GITHUB | Zu alt: 968d |
| `cjoakim/data` | GITHUB | Zu alt: 71d |
| `Innixma/autogluon-benchmarking` | GITHUB | Zu alt: 1789d |
| `13carpileup/wikiscraper` | GITHUB | Zu alt: 715d |
| `fayizck/rag-error-diagnosis` | GITHUB | Zu alt: 66d |
| `AndreaCrotti/recipe-search` | GITHUB | Zu alt: 565d |
| `revanofabiansyah/TubesDataMining` | GITHUB | Zu alt: 344d |
| `benpdavies/recipe-search` | GITHUB | Zu alt: 570d |
| `MORO-66t/AI_Master` | GITHUB | Zu alt: 107d |
| `screemix/Wikontic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hankelvin/complex_question_decomposition` | GITHUB | Zu alt: 636d |
| `javedali99/python-data-visualization` | GITHUB | Zu alt: 706d |
| `Data-Science-Eurecat/HoNCAML` | GITHUB | Zu alt: 968d |
| `jchen006/shenanigans` | GITHUB | Zu alt: 1432d |
| `RECONupm/Seg4D` | GITHUB | Zu alt: 50d |
| `OpenDCAI/DataFlow-KG` | GITHUB | Zu alt: 158d |
| `corneliocristina/OAK_MEND` | GITHUB | Zu alt: 193d |
| `AntMur00/LoanStatus` | GITHUB | Zu alt: 566d |
| `amrrashed/Comparative-evaluation-of-automated-machine-learning-techniques-for-breast-cancer-diagnosis` | GITHUB | Zu alt: 661d |
| `danhtranhong/evaluate_ml_models` | GITHUB | Zu alt: 725d |
| `LuisE503/descripciones` | GITHUB | Zu alt: 325d |
| `Gabriellanaro/Social-Graphs-Fall23-FinalProject` | GITHUB | Zu alt: 1094d |
| `YounJun-Seong/WWW` | GITHUB | Zu alt: 45d |
| `yifan-guo01/EvalQA` | GITHUB | Zu alt: 1949d |
| `Yard1/mgr-autopipeline-benchmark` | GITHUB | Zu alt: 1545d |
| `ndhuy05/VibeRAG` | GITHUB | Zu alt: 343d |
| `RicksMLC/RicksMLC_AdHocCmds` | GITHUB | Zu alt: 208d |
| `The-Attorney07/PVZ-fusion-ios` | GITHUB | Zu alt: 140d |
| `shrivastava95/clip-tests` | GITHUB | Zu alt: 1175d |
| `webmobileai/UnityGame` | GITHUB | Zu alt: 1592d |
| `hotcappuccinodev/holdem-texas-project` | GITHUB | Zu alt: 1272d |
| `Trongnhat191/beam_retrieval` | GITHUB | Zu alt: 366d |
| `emgrasmeder/recipe-search` | GITHUB | Zu alt: 1723d |
| `balabanom/wikontic-turkish` | GITHUB | Zu alt: 171d |
| `bu-528-sp19/DevSecOps-Secure-Cloud-Enclaves` | GITHUB | Zu alt: 2768d |
| `PNatarajan123/Cyberaegis-Titanium` | GITHUB | Zu alt: 1010d |
| `marcman03/SEAX-Security-and-network` | GITHUB | Zu alt: 786d |

---
## 📋 Alle aktiven Auto-Feeds

| Feed | Plattform | IPs | Overlap | Stars | Hinzugefügt |
|---|---|---|---|---|---|
| `alsyundawy_mikrotik_blacklist` | GITHUB | 48,653 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_blocklist` | GITHUB | 22,889 | 1.8% | 49 | 2026-07-04 |
| `alsyundawy_mikrotik_blacklist_ipsum` | GITHUB | 18,078 | 1.8% | 49 | 2026-07-04 |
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
| `cbuijs_accomplist` | GITHUB | 110,730 | 0.6% | 20 | 2026-03-27 |
| `cbuijs_accomplist_adblock_ip_v2` | GITHUB | 8,066 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip_v3` | GITHUB | 113 | 0.6% | 20 | 2026-05-24 |
| `cbuijs_accomplist_adblock_ip` | GITHUB | 142,463 | 0.6% | 20 | 2026-05-28 |
| `ziyadnz_threat_intel_ip_feeds_blacklist` | GITHUB | 92,063 | 36.7% | 8 | 2026-05-28 |
| `ankaboot_source_email_open_data` | GITHUB | 499,127 | 2.0% | 13 | 2026-07-06 |
| `configserverapps_service_blocklists_blocklist_webcrawlers` | GITHUB | 220,071 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_outbound` | GITHUB | 101,773 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_abusers_30d` | GITHUB | 173,375 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level4` | GITHUB | 156,298 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_all` | GITHUB | 79,265 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level1` | GITHUB | 119,253 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_http_365d` | GITHUB | 330,520 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_master` | GITHUB | 68,427 | 2.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_telnet_365d` | GITHUB | 247,349 | 29.7% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2` | GITHUB | 25,718 | 94.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level2_v2` | GITHUB | 14,957 | 62.6% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_all` | GITHUB | 13,813 | 60.8% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_ftp_365d` | GITHUB | 277,406 | 35.9% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_level3` | GITHUB | 12,482 | 65.2% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_blacklist_today` | GITHUB | 581 | 78.1% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_rdp_365d` | GITHUB | 31,019 | 55.4% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_highrisk` | GITHUB | 5,631 | 2.3% | 10 | 2026-07-04 |
| `configserverapps_service_blocklists_vnc_365d` | GITHUB | 17,617 | 62.1% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_smtp_365d` | GITHUB | 15,294 | 62.2% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_sip_365d` | GITHUB | 32,769 | 57.4% | 10 | 2026-07-05 |
| `configserverapps_service_blocklists_botscout_30d` | GITHUB | 3,153 | 4.6% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_blocklist_v2` | GITHUB | 471 | 77.2% | 10 | 2026-07-08 |
| `configserverapps_service_blocklists_http_1d` | GITHUB | 3,257 | 5.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_greylist` | GITHUB | 8,790 | 78.1% | 10 | 2026-07-31 |
| `configserverapps_service_blocklists_telnet_1d` | GITHUB | 3,235 | 29.9% | 10 | 2026-08-02 |
| `configserverapps_service_blocklists_ssh_365d` | GITHUB | 156,933 | 54.2% | 10 | 2026-08-08 |
| `configserverapps_service_blocklists_blocklist` | GITHUB | 28,772 | 40.5% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_all_1d` | GITHUB | 4,803 | 64.6% | 10 | 2026-08-09 |
| `configserverapps_service_blocklists_ssh_bruteforce_attackers` | GITHUB | 4,849 | 79.4% | 10 | 2026-09-24 |
| `configserverapps_service_blocklists_level3_v2` | GITHUB | 11,454 | 43.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_level4_v2` | GITHUB | 5,140 | 63.0% | 10 | 2026-11-26 |
| `configserverapps_service_blocklists_blocklist_v3` | GITHUB | 1,706 | 85.0% | 10 | 2026-11-30 |
| `ian_lusule_proxies` | GITHUB | 2,964 | 2.4% | 9 | 2026-07-05 |
| `gazpitchy92_ip_blocklist` | GITHUB | 367,968 | 22.0% | 6 | 2026-07-08 |
| `lula73_bot_detector` | GITHUB | 232,238 | 1.9% | 7 | 2026-11-29 |
| `romainmarcoux_misc_ip_lists` | GITHUB | 3,584 | 19.8% | 5 | 2026-08-03 |
| `sky_poppy_fwfeed` | GITHUB | 308,223 | 11.7% | 5 | 2026-11-29 |
| `sky_poppy_fwfeed_hosts_vulnerability_scanners_list` | GITHUB | 763 | 14.1% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch` | GITHUB | 596,892 | 4.5% | 5 | 2026-11-29 |
| `aptwatcher_aptwatch_aptw_apt_ips_all` | GITHUB | 13,884 | 1.1% | 5 | 2026-11-29 |
| `realizelol_torblocklist` | GITHUB | 1,372 | 40.4% | 3 | 2026-07-08 |
| `turntuptechnologies_iocs` | GITHUB | 4 | 97.4% | 4 | 2026-03-29 |
| `maximewewer_heimdallblocklists` | GITHUB | 108,213 | 69.0% | 4 | 2026-03-29 |
| `agent6_6_6_wordpress_login_blocklist` | GITHUB | 23,428 | 1.4% | 4 | 2026-03-29 |
| `turntuptechnologies_iocs_scanner` | GITHUB | 103 | 97.4% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_romainmarcoux_alienvault_ssh_bruteforce` | GITHUB | 3,314 | 69.0% | 4 | 2026-05-24 |
| `maximewewer_heimdallblocklists_spamhaus_drop` | GITHUB | 1,753 | 69.0% | 4 | 2026-06-28 |
| `securitylist1568_fortigate` | GITHUB | 98 | 28.1% | 2 | 2026-08-02 |
| `runtechx_dns_runtech_ao` | GITHUB | 21,345 | 76.5% | 3 | 2026-08-09 |
| `anaveragebeing_openshield_blocklists` | GITHUB | 192,964 | 22.4% | 3 | 2026-11-29 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 189,175 | 51.5% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 61,371 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 144,818 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,537 | 48.5% | 1 | 2026-11-29 |
| `idleadmin_threatfeed` | GITHUB | 51,897 | 41.9% | 0 | 2026-04-09 |
| `kraloveckey_ipsets_blocklist_r2_drop2_scanners` | GITHUB | 68,937 | 13.1% | 0 | 2026-05-24 |
| `openprx_prx_sd_signatures` | GITHUB | 182,154 | 64.5% | 0 | 2026-05-30 |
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
| `cercatrova21_blocklist` | GITHUB | 9,229 | 44.4% | 0 | 2026-08-08 |
| `obarve_rr37_malicious_ip_blocklist` | GITHUB | 23,284 | 73.5% | 0 | 2026-08-09 |
| `kennybayram_soc_feeds` | GITHUB | 39,200 | 49.2% | 0 | 2026-08-09 |
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,666 | 2.7% | 0 | 2026-08-10 |
| `theseuss_usom_siber_edl` | GITHUB | 16,300 | 5.8% | 0 | 2026-08-11 |
| `oktayalver_siberkapan_list` | GITHUB | 34,709 | 23.4% | 0 | 2026-08-12 |
| `infosec_tr_usom_ioc_sync` | GITHUB | 7,633 | 7.6% | 0 | 2026-09-04 |
| `claudiusdecimius_ics_ip` | GITHUB | 19,125 | 9.3% | 0 | 2026-09-13 |
| `blessedrebus_krawl` | GITHUB | 20,944 | 20.6% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_36` | GITHUB | 89,760 | 1.5% | 0 | 2026-09-24 |
| `feezony_feezony_ip_blocklist_split_ipblocklist_part_23` | GITHUB | 97,012 | 1.9% | 0 | 2026-09-24 |
| `claudiusdecimius_threatfox` | GITHUB | 48,252 | 1.5% | 0 | 2026-09-25 |
| `zikmadol_trapline_ioc_indicators` | GITHUB | 7,296 | 84.4% | 0 | 2026-09-25 |
| `verkombr_block_list_firewalls` | GITHUB | 1,072 | 46.9% | 0 | 2026-10-25 |
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 631 | 32.4% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,539 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,154 | 10.1% | 0 | 2026-11-29 |
| `edanwong_ip_list` | GITHUB | 199 | 93.4% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist` | GITHUB | 6,804 | 35.9% | 0 | 2026-11-29 |
| `neo_wabow_security_blocklist_waf_blocklist` | GITHUB | 3,248 | 30.8% | 0 | 2026-11-29 |
| `kotivahdit_blocklist_ipv4_high_7d` | GITHUB | 9,124 | 56.6% | 0 | 2026-11-29 |
| `olizimmermann_decoyra_threatfeed` | GITHUB | 1,326 | 41.2% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split` | GITHUB | 96,028 | 17.7% | 0 | 2026-11-29 |
| `feezony_feezony_ip_outbound_blocklist_split_ipoutboundblocklist_part_01` | GITHUB | 5,745 | 3.9% | 0 | 2026-11-29 |
| `emth361h_honeypot_iocs` | GITHUB | 14,005 | 74.1% | 0 | 2026-11-29 |
| `mannan_adnan_c2_honeypot` | GITHUB | 152 | 67.1% | 0 | 2026-11-30 |
| `yanivil_home_threat_feed` | GITHUB | 557 | 55.9% | 0 | 2026-11-30 |
| `ciphercortex_artex_iocs` | GITHUB | 4,773 | 1.3% | 0 | 2026-12-01 |
| `beartester34_bearbuilds_honeynet` | GITHUB | 22,129 | 68.7% | 0 | 2026-12-01 |
| `inversetangent_honeypot_lab` | GITHUB | 409 | 30.6% | 0 | 2026-12-01 |
| `navaneethkrishnan1_tw_threatfox_iocs` | GITHUB | 4,843 | 1.0% | 0 | 2026-12-01 |
| `offensiveaihunter_offensiveaihunter_github_io` | GITHUB | 16,110 | 0.9% | 0 | 2026-12-01 |
| `brandontroidl_blocklist_all_90d_v2` | GITHUB | 390 | 46.7% | 0 | 2026-12-01 |
| `blawoblowa_blackened_ip_list` | GITHUB | 2,698 | 37.2% | 0 | 2026-12-01 |
| `kyos0109_bad_bad_ips` | GITHUB | 55,012 | 58.3% | 0 | 2026-12-04 |
| `gennadii75_sml_network_v2` | GITHUB | 344 | 62.0% | 0 | 2026-12-04 |

---
*Generiert: 2026-12-05 11:22 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 3.2 min |
| GitHub Fresh Discovery | 8.9 min |
| GitLab Discovery | 0.7 min |
| Bestehende Feeds refreshen | 0.6 min |
| Kandidaten bewerten | 1.8 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 135 |
| 3-Vorfilter | 2,503 |
| 5-Bewertung | 393 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 31 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 27 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 16 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 13 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 12 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 10 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 1,435 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 646 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 156 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 96 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 80 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 49 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 265 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 85 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 24 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 18 |
| 5-Bewertung | abgelehnt: Format: N.N% | 1 |