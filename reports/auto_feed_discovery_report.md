# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-05 16:28 CET (Europe/Berlin)

**Suchmodus:** nur Honigtöpfe (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **1680** |
| davon GitHub (Topics+Code) | **1638** |
| davon GitLab | **42** |
| davon Awesome-Lists | **228** |
| Tools/Libraries vor Eval gefiltert | **188** |
| davon Hard-Reject (awesome-Liste etc.) | **17** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **402** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **387** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **387** |
| davon angenommene Repositories | **1** |
| davon abgelehnte Repositories | **386** |
| Neu angenommene Feed-Dateien | **1** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **155** |
| Abgelehnte Repositories (dieser Run) | **386** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **156** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182822** |
| SQLite-Refresh-Cache-Hits | **145/155** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **350** |
| IP-Datei veraltet (>21d, Proxy >5d) | **20** |
| Falsche Größe (<30 / >2,000,000 IPs) | **15** |
| Klon-Verdacht (Overlap >95%) | **1** |

---
## 🏅 HQ-Prüfung (nur Vorschlag, wird nicht automatisch gesetzt)

Kriterien: Overlap ≥ 55 %, FP 0 %, Datei ≤ 2 Tage, ≥ 500 IPs, eigene IPs (keine Kopie), kein Proxy-/Bot-Feed, in 14 Tagen an ≥ 7 Tagen geändert.

| Feed | IPs | Overlap | FP | Dateialter | Eigene IPs | Änderungstage | Ergebnis |
|---|---|---|---|---|---|---|---|
| `dxc_0_malicious_robots` | 139 | 71 % | 0.0 % | 0 T | 24 | – | ❌ wirkt wie Kopie (kaum eigene IPs); nur 139 IPs |

---
## ✅ Angenommene Feeds

| Feed | Repo | Plattform | IPs | Overlap | FP-Rate | Stars | Status |
|---|---|---|---|---|---|---|---|
| `dxc_0_malicious_robots` | [DXC-0/malicious-robots](https://github.com/DXC-0/malicious-robots) | GITHUB | 139 | 71.2% | 0.0% | 3 | 🆕 NEU |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `zhangjiayang6835-cyber/ai-research` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zencefilefendi/zerdecalistops` | GITHUB | IP-Datei 290d alt |
| `Tzeentchnet/BruteForce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `honeydbio/honeydb-python` | GITHUB | IP-Datei 58d alt |
| `flibustier/jwt-online-cracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Erikgavs/brutecraber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `posocap/theVault-Darknet-Market` | GITHUB | Größe: 0 IPs |
| `TEAMBCS/AUTH-NEXUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pouriyajamshidi/oxipot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vflame6/bruter` | GITHUB | IP-Datei 357d alt |
| `exe-cut3/gcp-permissions-checker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MojiWasp/WordgenMoji` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CyberKiska/lxmf-vanity-address-generator-py` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `defensia/agent` | GITHUB | Größe: 0 IPs |
| `fosterchild1/Cryptographer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yottajunaid/Master-Darknet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SMSerg2000/LockWall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ForexRobotics/kevward` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loeschirodrigues/netforce-wardialer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GH05T-HUNTER5/ziplips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Destroyer-official/Destroyer-wordlist-generator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Parsa-Emami/Miragemesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ayzeta/csf-autogroup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ctkqiang/huo_jian_qiang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gregorwolf1973/ha-guardian` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rundiz/device-cookies-example` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jasurbek2208/Rust-password-brute-force` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `catachresis-colloquium/Safe-Brute-Force` | GITHUB | IP-Datei 130d alt |
| `OmenTwwnmfm/vaultwarden-hardening-manager` | GITHUB | Größe: 0 IPs |
| `cl3m4x1l/IPbandit` | GITHUB | IP-Datei 158d alt |
| `darknessvio/honeypot-project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gajdziaa/python-mariadb-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grimh3xx/cr4ckreap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toxyl/ossh-swarm-wordlists` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0sumTX/agent-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xuanxuan205/archive-password-recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ge0rgino/RustyCracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Abhrankan-Chakrabarti/ec2-host-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gistrec-cloud/infra` | GITHUB | IP-Datei 140d alt |
| `luisnzx/SnapAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Eng-SadatHasakya/Pearl-Tech-Hub-Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `majidgurbanov/tpot-ml-reproducibility` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zayan9484/SOC-Detection-Engineering` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Furox-Art/evidence-ledger-policy-gate` | GITHUB | IP-Datei 56d alt |
| `FrancescoCorbosiero/prd-web-eu1-01-crowdsec` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mushtaq6220/Wazuh-Windows-Threat-Detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pusendut/Teori-Graf-C20` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Americo05/Pishhh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `erendemirel/password-security-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `natancabral/brute-force-lab-resilience-tests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pratik982/wazuh-ssh-bruteforce-detection-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Closegamer/btcpuzzle_snake_gpu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xlondra/BasicBruteforce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `praveen22goal/DSA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tldr-it-stepankutaj/jwt_inspector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Naseer-Abbas/Bash-IDS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `seameafst/agent-deaddrop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ryanvmorais/portfolio-dinamico` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mcore1976/ollama-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybagard/cyba-phantom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Level6me/portguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `monero-love/monerod-scanner-research-github` | GITHUB | IP-Datei 13d alt |
| `GretelMK4/DarwinSystem` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beamreach-ai/compass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `LookoutAkatsuki27/Norton-Password-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rube-heap-2/BruteForcePanels-Multi-Tool-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Prithamredy1/failed-login-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bombebreaks/bombe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shantanusaha108/LeetcodeSolutions` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0v3rgod/medusa-bruteforce-lab` | GITHUB | Größe: 0 IPs |
| `AbdulRasheed03/tripline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rafael-TOZATO/lab-brute-force-medusa-kali-dio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AyeshaChughtaiIsMe/PasswordCracker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `3589009-alt/RDPDefender` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infrafence/infrafence-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joaohenrique11/medusa-bruteforce-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lohan-ribeiro/lab-force-brute-kali-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mehmethirkali/simple-c-classifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Luca-css/soc-automation-scripts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RAKSHITH808/wazuh-soc-home-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kanywst/brtc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kalidas806/ssh-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NuhaAedh15/Cashback-Rewards-Optimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mariecreatee/logsentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rahulhiray04-vw/RecoverySeed-V2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ridaabbas000000-cloud/Active-Directory-Attack-Detection-using-Microsoft-Defender-for-Endpoint` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sidneypsilva/dio-simulacao-brute-force-medusa` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JakubMalisz/Simple_SSH_Brute_Force_Detector` | GITHUB | Größe: 0 IPs |
| `dgcosenza/fail2ban-docker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IRL4YOU/srtla-receiver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbilonda/ansible-ssh-hardening` | GITHUB | Größe: 0 IPs |
| `tomcat1984/ipwhois-threat-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aprakasa/uservin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `radimkulaviak/linux-hardening-baseline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Undertook4718/cf-ban-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oliverthiele/server-install` | GITHUB | IP-Datei 159d alt |
| `jessegonzalez/small-box-blocklist` | GITHUB | Klon-Verdacht: 98.9% |
| `x0jonatanfp/fail2ban-notifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `2TimesMeta/koolcenter_loginshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `richardevs/debian13-ansible` | GITHUB | IP-Datei 55d alt |
| `Rickkendall/ha-login-analyser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HandyDoctor/uban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kotivahdit/sessionkind` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IsDerky/cowrie-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bunenjan/darkweb-guide-darkweb-anleitung-guide-darkweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `alextitonis/fly.ai` | GITHUB | IP-Datei 83d alt |
| `javierbits/repobeagle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mamcjr/BOTWRecompAndroid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JackRushante/DBZ-Super-Saiya-Densetsu-Rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ohmybahgosh/TiviBro` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itarqos5/Falcon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artguru-tech-team/factory-oss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rackmarten/PerkeleRim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zofrea1/DS1-FPS-Unlock-PTDE-Remastered` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sshd-123/AnimeWwise-Dialogue-mapping-version` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khanhonthetrack/acr-daily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zofrea1/DS1-Prepare-to-Coop-PTDE-Remastered` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xAizam/FOMO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nimbase/nimcypher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vulnesis/belai` | GITHUB | Größe: 0 IPs |
| `OllySalanson/escape-from-pallet-town-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-coder-ai/chock-catalog` | GITHUB | Größe: 0 IPs |
| `RacineDeA/isomesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darknight11ish/Epic-Jarvis` | GITHUB | IP-Datei 60d alt |
| `kure1919/drift2alert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ajakovski/GrowHub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dionyziuz/proof_harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Soliton0382/A.U.R.O.R.A.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IMmercato/Anonymous` | GITHUB | IP-Datei 549d alt |
| `Thv0n9K1nG/TryHackMe` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RicOla5/oprezh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pmh2612/Hold-til-Dawn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `successaje/bearer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raghavkhandal72-coder/raghavkhandal72-coder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `votecoffee/Studio5000Emulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OlyMarco/vschat-host-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adalberto069/Adalberto069` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeployCoop/vigilante` | GITHUB | IP-Datei 61d alt |
| `MallickSayan407/bankshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlirezaRg/sentinelbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coderockers/netapi-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qntsoftware/fastpcap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SummerwaveOrg/Summerwave` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JohnWangggg/magpie-council` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Morph699/Morphs-Datavault` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shodadio/Curate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WardBeckSystems/XTM.WBSps.ca` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mandoof1/mandoof1` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rizom-ai/rizom-brain.nvim` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ryan-Clinton/telescopeyoke` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jackyko1991/tensorizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yuiseki/ultrastronomy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AssembleEngine/AssembleEngine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dbabi/agentbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dreadcaptjames/oracle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YoshKoz/ro-miyoo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Christbowel/CVE-2026-127148-POC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thedhanushkiran/VENOM` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `b-isry/Gasha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zoeanderson1884/misc-5` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DidiG03/Bast.al` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ellagarcia264/projects-2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thatquietkid/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ar4ft/dashboard-videos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulRahman-glitch677/ou_study_rag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `grantstephens/parley` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pavelsilinskiiwork/pavelsilinskiiwork` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `webwinkelzakelijk-del/dollarvibeclubhackathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TristanAlkomse-maker/tarek-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faaatopoa-byte/long-tail-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kodie4004-coder/grok-desk-paper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MattStyles44/Website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ramzy-Aitidir/site-vitrine-nettoyage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jerry-vrabel-development/unhoused-help` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nikhilbundel/glamping-resort` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robleto/designreturns` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zufarrizal/portofolio-pertahanan-server` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hibaqomar/klan-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-pickle-rickk/S1n` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zainmeuroshub-ops/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raphntc/VEXZORD-M5STICK-S3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idemefe/nursing-cbt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `13alancastro/IE_Lucagasa_Web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jfdr-fkt/cooltek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JKershaw/lighthouse` | GITHUB | IP-Datei 67d alt |
| `geisera/map-maker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Real-Mug/viora` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ltd-2005/ile-serene` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dhaulagani/omni` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Fattah-S/PQC-Compass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bintangwp99/starai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertocyanes/desafio-ciberseguranca-santander` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haris-admin/skills-rules-repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `efefdev/kapand` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tokens-4-patches/tokens-4-patches` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `haad/claude-sandbox` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jprejsnar/security-mcp-fixer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tahircengiz/delixcrew` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hamidmatiny/JANUS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parsabe/Separ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NyrfHello/retro-uninstaller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beneauflinux/nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diveintonull/mcp-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshuawowk/sentinel-components` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Kant84/zabbix-monitoring` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GMshield/GMshield-pipeline` | GITHUB | Größe: 0 IPs |
| `Aervorn/MacOS_Octopus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BROCKUGANDA/Terrafield-Atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ibrahim404-cyber/Ibrahim404-cyber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ibrahim404-cyber/Ibrahim404-cyber.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khaneilcampbell/khaneilcampbell` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YuvanChaudary/Fuel-Optimizer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Harshal-Maru-2303113/BTP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ysmouhib/hj-vdw-reproducibility` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Edizhanssy/qaoa-maxcut` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Al-sharkawi/Data-Privacy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `omaryahi/pfe_yahia_izem` | GITHUB | Größe: 0 IPs |
| `akira-connect/marsha` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luistrge/ddos-stream-detection` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `delahn/sesame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rginx-io/releases` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bobcom2/hestia-mailcraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beherarajesh90/rag-eval-gate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wwlgray/TrafficMonitorPeplink` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `parabyte-ca/netwatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elsfa7-110/sefoXhunter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prodsikbay/excla-tune` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `its-SamiKhan/Yubi---Challenge-5-AutonomousPMS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `murat-akpinar/wazuh-siem` | GITHUB | Größe: 0 IPs |
| `weekevy/netarsenal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maherjawabreh97/ISkan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-api-keys` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `khlivniukoleksandr/cardputer-wireless-toolkit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bayanilla/vulnscope_dev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `helixml/ebpf-djinn-microverse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shahbazimasoud/Net-Management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dollson-me/Dollson-me` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coreguard-global/CoreGuard-Verify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `youthmy11-ai/youthmy11-ai.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mrmahbubur/MRS-IPTV` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yashwanthsuresh321/ADAPT-X` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mithukosuri-star/websitecode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kerimdziho/honeylure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Priyanshu2068/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cybersmeashish/cybersmeashish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/double-opt-in` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WPPlugins/frankwall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `api-evangelist/adlumininc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anywaye/identity` | GITHUB | IP-Datei 31d alt |
| `twinstead-labs/tailproof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benyyeks/Stellun-explorer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `takumi-mr/AegisCMS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qhuyyy/cvat-n1-01c-auto-cuboid` | GITHUB | IP-Datei 198d alt |
| `infogservindia-dev/gserv-ai-agency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caretak3r/x-ai-development-tips` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antlerboy/systemsmap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Omeraydognn/kanarya` | GITHUB | Größe: 0 IPs |
| `sabingodar/newmlm-main` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rohyat/avelof` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4r6ie/class_pay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RayHelix/longtail-receipts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vongsi/Hmong-Laos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0viprorqiv0/0viprorqiv0` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zakaria-akash/oxygen-cylinder-bd-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `summerlin008-coder/geckopulse-consumer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AzizSayfutdinov/boxclub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `petikvx/crackme-writeups` | GITHUB | IP-Datei 106d alt |
| `alioune378/Diamalaye-Website-Demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `issam37amara-collab/cyberbrains` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JosiahAlanLee/Leviathan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `docsor1212/cite-holmes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agent-ping/terraform-google-ai-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sfalite/Fortmodd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Itay-Sharoni/ml-car` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Badrootz/0roboros---HackITall-DB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yash-aryaa/hexstrike-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `charaasky/HCMA` | GITHUB | Größe: 0 IPs |
| `royal5493/AuraGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `natanflorencio18-rgb/Ia-voice-free` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `furaiwave/gnss-spoofing-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EmptyFishTank-JB/Space-Wanderer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aqsa-Ansari/olist_insights` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `founderjslworks/jslw-genz-music-player` | GITHUB | Größe: 0 IPs |
| `mjha-arya/agentic-ai-redteam-assessment` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mayank13028/CipherSentinel.` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Bruce-Wayne007/shadow-rival` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amogha1870/yubi-challenge-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doubide/ChronoSieve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `idamacybersecurity/devsecops-container-guardrails` | GITHUB | Größe: 0 IPs |
| `dontstopbelieve/markinho` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `houssamHADELAMOUS/wordpress-security-audit-skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Linktoyinka/5by5-refresh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Linktoyinka/5by5-live-theme` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dharmendra-933/Talent-Freelancer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anuragtyagi-si/udasina-foundation-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DaV11Taa/mirabelle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lukazonik-gif/lz-secure-starter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sid1902/Bhakkadg_website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `duvcollections/DUVCollections` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evanandzutsi-eng/GabrielAndzutsi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoizOnTrading/NIGHTWIRE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blacksheepbetting/mavin-rippers` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Imekeshova/personal-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tulixpro/tillbot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loysan-mendes/olvc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NoizOnTrading/NoizOnTrading` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ocarloseduardo10/Munchkin-Park` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bensch777/bahn-pinneberg.de` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PopovVA/plainbtc` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MatheusMendesFranco/nexuslp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `matthewdgreen/fridges` | GITHUB | IP-Datei 32d alt |
| `MohamedEmadHamida/Mohamed_Emad_Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thomasa413-max/transit-pulse` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nhayghe/ConvertBolt-Conversion` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mattatoe150/hydration` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VirakSok18/PotatoTube` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kiril-kovachev/mariunder-three` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edd426/listening_point` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sargas79/sargas-cosmere-automations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SudeepGowda55/keyring-credit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FGlazov/il2_korea_stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Leng-mx/reconstruction-atlas` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cipher-d-dev/blackglass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chaerulanwarreborn-star/dcic-data` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Iaramsri/Prompt-Injection-Playbook` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fuyanjie/token-market` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Noemata/High-SNR-Page-Transport-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kinetic-hq/pokedaisy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhh12122010-code/CVE-Watch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ceebeelabs/postvorta` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `professordiogodev/devops-lab-lambda-pollie-flashvote` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smantic/hq` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `menj/murtadd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `debalinapatra/iot-internship` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `diominor/jongem-sound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beknar/tbc-rust` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neilg-cld/MCFC_tickets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dyeyyyccc/relaydesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Thorfast191/CSE498R-qAIR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ledokua/Eden_LD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NormVg/farmland` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kreemlabs/The-grow-room-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `reaganallgierwork-lang/Home-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hypervel/components-backup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mathieuocp/simulateur-chariot-elevateur` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rusk2ua/remkey` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abhiyadavj2006-del/briefready` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evalvgal/AppsEducatives` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `robertpezdirc12-design/muzej` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `svaug12345/Hue_perso` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FernbankLINKSRobotics/BEST2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nabeellagi/PlanteryandGlovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `simmeh024/edictumgame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fatihsenel/crypt-skirmish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rodentcontrolwacotexas/waco-rodent-homeowner-guides` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1MattM2/Kuleana` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amangerian/MPboardstudy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f8nque/PesaTrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `autonomodotfun/autonomo-public` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `developer82/cherry-git` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `natalivm/design-system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `plaguedoctorgamelab-lgtm/stardew-longdark-hybrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ammoucheravah0-lab/TGT-sitelocal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `qiick-io/laravel-outbound` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JohnGavin/tess-transit-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jasonblurie/ugly-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `copallinux/copal` | GITHUB | IP-Datei 67d alt |
| `dgsgc/automatic-dew-controller` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manojkhanwalkar/claude-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bearenbey/hyppuccin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raturi1712/scam-latest-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sebi0813/fakten-news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ventusltd/cosmic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `biswajeetsethi/codegraph` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `galacticlight/SKYHUD` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `luofang34/Simulate` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rollecode/dotfiles` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DSeahYS/Helios-DC` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stamworkspace-hue/google-ai-lens-mapper` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `abdulhaseeb-12/requiem-archivist` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Numenomics/harlequin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MeatyMichael/FCS-Repo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quartztester/freenet_ynh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MX1234-c/fnos-tiny-yolov2-cuda8` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ygorsmc/deteccao-animais-yolov4` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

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
| `xploits3c_vortex` | GITHUB | 348 | 68.1% | 21 | 2026-12-05 |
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
| `configserverapps_service_blocklists_blocklist_full` | GITHUB | 174,815 | 1.4% | 10 | 2026-12-05 |
| `configserverapps_service_blocklists_threat_intelligence` | GITHUB | 28,897 | 36.7% | 10 | 2026-12-05 |
| `configserverapps_service_blocklists_attacks_mail` | GITHUB | 6,242 | 67.3% | 10 | 2026-12-05 |
| `solproxy_sol_free_proxy_list` | GITHUB | 725 | 90.5% | 11 | 2026-12-05 |
| `ian_lusule_proxies` | GITHUB | 2,964 | 2.4% | 9 | 2026-07-05 |
| `nwiecz_c2intelfeedsfgt` | GITHUB | 23,568 | 0.9% | 9 | 2026-12-05 |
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
| `dxc_0_malicious_robots` | GITHUB | 139 | 71.2% | 3 | 2026-12-05 |
| `infosecuniversity_block_list` | GITHUB | 1,450 | 31.1% | 1 | 2026-07-14 |
| `klonet_it_ip_threat_lists` | GITHUB | 189,175 | 51.5% | 1 | 2026-10-11 |
| `scriptzteam_tor_snowflake_collector` | GITHUB | 61,371 | 1.4% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist` | GITHUB | 8,966 | 31.6% | 1 | 2026-11-29 |
| `mutebefehl_honeypot_blocklist_medium` | GITHUB | 5,843 | 33.0% | 1 | 2026-11-29 |
| `armor_64_rosenritter` | GITHUB | 146,388 | 28.5% | 1 | 2026-11-29 |
| `enendugodwin_threat_intelligence_platform` | GITHUB | 14,537 | 48.5% | 1 | 2026-11-29 |
| `aozora_kenzu_threats_collections` | GITHUB | 182,153 | 52.5% | 1 | 2026-12-05 |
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
| `claudiusdecimius_ioc_ipsets_socks_proxy_30d` | GITHUB | 3,649 | 2.7% | 0 | 2026-08-10 |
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
| `claudiusdecimius_ioc_ipsets_bruteforceblocker` | GITHUB | 727 | 32.4% | 0 | 2026-11-22 |
| `claudiusdecimius_ioc_ipsets_firehol_level3` | GITHUB | 12,095 | 60.6% | 0 | 2026-11-29 |
| `claudiusdecimius_ioc_ipsets_botscout_30d` | GITHUB | 3,148 | 10.1% | 0 | 2026-11-29 |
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
| `kyos0109_bad_bad_ips` | GITHUB | 54,684 | 58.3% | 0 | 2026-12-04 |
| `gennadii75_sml_network_v2` | GITHUB | 344 | 62.0% | 0 | 2026-12-04 |
| `codingwithitrik_itrik_ip_reputation_checking` | GITHUB | 73 | 72.6% | 0 | 2026-12-05 |
| `codingwithitrik_itrik_ip_reputation_checking_ip_report_20261203_123929` | GITHUB | 63 | 100.0% | 0 | 2026-12-05 |

---
*Generiert: 2026-12-05 16:28 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 0.5 min |
| GitHub Fresh Discovery | 0.4 min |
| GitLab Discovery | 0.7 min |
| Bestehende Feeds refreshen | 0.3 min |
| Kandidaten bewerten | 2.2 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 70 |
| 3-Vorfilter | 1,293 |
| 5-Bewertung | 387 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'ads' | 15 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 11 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 9 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 7 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 6 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 6 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 583 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 402 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 171 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 60 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 45 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 17 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 350 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 20 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 15 |
| 5-Bewertung | ANGENOMMEN | 1 |
| 5-Bewertung | abgelehnt: Klon-Verdacht: N.N% | 1 |