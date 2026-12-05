# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-05 11:59 CET (Europe/Berlin)

**Suchmodus:** nur Honigtöpfe (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **2873** |
| davon GitHub (Topics+Code) | **2831** |
| davon GitLab | **42** |
| davon Awesome-Lists | **181** |
| Tools/Libraries vor Eval gefiltert | **200** |
| davon Hard-Reject (awesome-Liste etc.) | **32** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **1493** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **206** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **206** |
| davon angenommene Repositories | **0** |
| davon abgelehnte Repositories | **206** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **146** |
| Abgelehnte Repositories (dieser Run) | **206** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **146** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **182453** |
| SQLite-Refresh-Cache-Hits | **145/146** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **178** |
| Falsche Größe (<30 / >2,000,000 IPs) | **15** |
| IP-Datei veraltet (>21d, Proxy >5d) | **13** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `kaywoz/home0ps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `NDY-A/malware-egress-blocklist` | GITHUB | Größe: 0 IPs |
| `bb1nfosec/Information-Security-Tasks` | GITHUB | IP-Datei 197d alt |
| `secu-tools/unifi-network-list-sync` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sfr-development/WonderSuite-Ai-Bug-Bounty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jakublibik/readfine` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mirage-Source/mirage-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Anipaleja/nginx-defender` | GITHUB | IP-Datei 497d alt |
| `Ravikiran-44/honeypot-attack-monitoring` | GITHUB | IP-Datei 310d alt |
| `syedhashmi-bit/Protek` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jslagrew/dshield-parser` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Suresh-XII/SOC_HONEYPOT` | GITHUB | IP-Datei 90d alt |
| `infOpen/ansible-role-fail2ban` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nottra-dev/whatsapp-digital-secretary` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Asayed36/trading-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `basaltbytes/rondyr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `openbashok/attack-vectors` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `samko5sam/yaml-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `runer0101/analizador-phishing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sair117/honeypot-cloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tamal-sen/wp-persistence-verify` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mlelanno/sol-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `businessboard30-ship-it/PRIME-BOT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Erreur32/BanviewR` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Joyunto111/AI-Network-Intrusion-Detection-System` | GITHUB | IP-Datei 89d alt |
| `Zuhaib77/caos-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Koimsurai/Arke` | GITHUB | Größe: 0 IPs |
| `qwdwqfwq/topconf-paper-figure-gallery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `trickest/cve` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ustclug/Linux201-docs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ibericode/mailchimp-for-wordpress` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nirholas/three.ws` | GITHUB | IP-Datei 95d alt |
| `iimp0ster/detection-chokepoints` | GITHUB | IP-Datei 177d alt |
| `KingPin/Garrul` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ethanplusai/zombies` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thisisbribery/deluge-bribes-v1` | GITHUB | Größe: 0 IPs |
| `Chryzalide/agy-gemini-notebook-plugin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaggyrs6-netizen/omanova` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `scarletnx/ucas` | GITHUB | Größe: 0 IPs |
| `ernestomicco2026-cell/Mg4-Launcher-SWI69` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xmrsecurity/0xmrsecurity.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pesaclarity/pesaclarity-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `doctor-utsugi/smz3-universe` | GITHUB | Größe: 0 IPs |
| `yosnap/central` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ernestomicco2026-cell/Mg4-Launcher-SWI132` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `valory-xyz/onchainbench` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xevqor/xevqor.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `f0rgent/claude-skills-catalog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgkvibez/mgkvibez` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nredd/pi-harness` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drsamonline/skills` | GITHUB | IP-Datei 36d alt |
| `jitendra-io/Upper-Store` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cpyeoman-crypto/project-25-26-seravo-0-sapor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sugnauk/BoosterPackArmy` | GITHUB | Größe: 0 IPs |
| `Daddyg88/Starling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `acaonweb/irrigazione-ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ccaiccie/demo-labs` | GITHUB | Größe: 0 IPs |
| `cahya-wirawan/CiteGuard-private` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DONK380/PoXiang-AntiFraud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivankovic/agentic-gentoo` | GITHUB | Größe: 0 IPs |
| `chinchiang/MultiAgentGama` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bytecoinBCN-community/bcn-stats` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `benscha/ClickFixObserver` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vanaheimr/SMTPServerCLI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AkhundBaba/khandaq` | GITHUB | Größe: 0 IPs |
| `masarray/arson-comp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `devonflap/RYNOSCAN` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tbagriyanik/godoFPS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `neijel-achaea/loom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `YokYok71/Tabac` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jsoehner/skills-backup` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adambarber/crawlutron` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Skull-boy/ChronosCtx` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patriciawat52/content-2020` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `oldhawk007xd/oldhawk-line` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jagadeesh0463/portfolio-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `adeshileadeolu/need-centric-consultancy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `17yyamada-tech/dealwire_dailyupdate` | GITHUB | Größe: 0 IPs |
| `RizxxDev/zach-service-station` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Cheikhnahoui/hayat-al-mouwatin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kyvo-app/kyvo-app.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmetha491-dot/axiom-infrastructure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nialthony/tailguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Xbot-me/huurbaken` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lmes21/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sporium/veyra-orbital` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zidepeoplenewaccount/arc-studio-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `invcadm/argus-seeker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kutluhaneth46/attic` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0xchandru/0xchandru.github.io` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amirmustafa81/usman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MitulSrivastava/bedrock-realty` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bladeplayz4996/Nexus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anubis-098/HDC-Ticket` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yasirbabar2001/Learning-impact` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brightlabsmm/the-day` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dr-nzube-anthony-anyanwu/ZUVOORA-ENGAGE` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tahsin-pqc/tahsin` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vothalvino/vigabss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bowler-hats/lego` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elon-Jiang/Elon-Jiang` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ieddev/noodnet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zubo334/PeerSudo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `marketscanner247/crypto-grabber` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `casperthygesen/trivy-dashboard-wail3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AUAggy/AUAggy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `blckdvc/NASLab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ensamv4rg/codeblocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fabulousteaching/Raetsellabor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FloraLumi/Vulnhub-Bluemoon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rafaabou/talk-to-me-spanish` | GITHUB | IP-Datei 71d alt |
| `lu-dos/veille-logement` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UmerFarooq-WithCloud/ThreadVision` | GITHUB | Größe: 0 IPs |
| `joel-heath/AdventOfCode2026` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ankitraj-17/DSA-2D-map-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `piyushonsol/appyi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jesus123780/auth-broker-service` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hkubus/scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lyp04/Domailm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xGHOST-hub/logsentry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `miru/hell-mon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Liki-11/SOC-Log-Analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tobias-weiss-ai-xr/riemann-research` | GITHUB | IP-Datei 104d alt |
| `Lucky-1608/Lucky-1608` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ferreralfredo-web/ethereum-mainnet-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jaredmberger/ops` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `netbasecorp/adminkit-mcp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mitjamitrusevski-hue/tournstack.webpage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sanguin3G/TheFitHealthClub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `itsxifat/elysium-new` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MaxSidePj/CrptRadar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `debarghamondal01-lab/digit-vision` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Badutitem/bsc-token-safety-scout` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rdone2018/geoguess` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `XidT01/Solana-Trading-Agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gulbaztariq/newnfcportalfaisal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AlexeyKravtsov95/Veilward` | GITHUB | Größe: 1 IPs |
| `ysh7781/Prompt-Eng` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BhavyaAlok/chess-tactics-trainer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sumanta9x9/Day5_Capstone` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MRSandyra/fraud-transaction-risk-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ivaylozhivkov88/thornvael` | GITHUB | Größe: 0 IPs |
| `Gofur12/nebula` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jayrr-Dev/Reddit-s-Game-of-the-Day-Hackathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Foxec2/Arke-ru` | GITHUB | Größe: 0 IPs |
| `SARezaHashemi/vibeflightsimulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Neuralwiz/nyaninja` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mhdnabieluzd-oss/saksi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RaisulislamRimon/shop` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `edopranata/dex-backend` | GITHUB | IP-Datei 35d alt |
| `nick198922/MCP` | GITHUB | IP-Datei 24d alt |
| `Arman9276/munira-resin-art` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adi4224/Nitu-s-Crochet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashleycog88/crypto-war-room` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `EYONET/DEMO` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SalimB-source/Let-s-Play` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cphkami/fillox.dk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SSalekin/greenwich_blog` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `traique/rm-video` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CptFanerka/tavern-dice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rjdunlap/neo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `venuikkada/city-thief-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TheJollyLaMa/DecentCanopy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hojin8811-dev/Dot-soccer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hojin8811-dev/Dot-baseball` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tinsoftware/tFolderAudit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `S1ckBoy171/ai-poker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dovvnloading/grand-theft-voxel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sanyzrn/NexaGame` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fexx301/hazard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `antigem/antigem_pets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tentac0la/psxmaker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `catolandingham/space-snack-quest` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eelhawn/pulsetrack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prakul1982/stratlab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PatzzZ6655/oro-services` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kasai22/easky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brik64/silent-errors-ai-science` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AmirtterK/MOREeb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Magnifico4625/ExoDecoder` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `made-foryou/made-cms-package` | GITHUB | Größe: 0 IPs |
| `Doughboyfressh/CJ3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Carlos-2564/MCDev` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thsttoan/EDA-AIT` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lefterpatrickandrei-sketch/romania-geodesy-skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TundraJon/HeroDice` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vividly4829/wolf-killer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `myonathanlinkedin/polyglot-systems-index` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tarunjawla/Ropework` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tahns/hemicycle-france` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `llihnaes/CS128-Honors-Rust-Final-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gmanldn/smoothcast` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `triumviwar/triumviwar.github.io` | GITHUB | IP-Datei 36d alt |
| `devowl-xyz/islnd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `elementary-particles-Man/CSE-Mail-Release` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hanjoongcho/gugudan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SniperDZ-Pro/Information-and-Data-Security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ThinkMcFlyThink/PyPoB` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gerike041/can-scrutiny` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `smirowstanitzok/sascha-ms-examples` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ikarus-eth/Blitzword_app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Biegle-W/decentralized-prediction-oracle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ybaf100/plugin3` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ikra-kslglu/team-knowledge-assistant` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `GameRecomp/WarioLand3Recomp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yashpatkar2004/Confidential-Computing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |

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
*Generiert: 2026-12-05 11:59 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 3.1 min |
| GitHub Fresh Discovery | 12.5 min |
| GitLab Discovery | 0.6 min |
| Bestehende Feeds refreshen | 0.3 min |
| Kandidaten bewerten | 1.2 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 138 |
| 3-Vorfilter | 2,661 |
| 5-Bewertung | 206 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'domain' | 32 |
| 1-Suche | Ausschluss-Stichwort 'ads' | 27 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 20 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 13 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 10 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 9 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 1,489 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 739 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 168 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 86 |
| 3-Vorfilter | frueher abgelehnt: Zu alt: Nd (N-N-N) | 76 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 59 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 178 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 15 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 13 |