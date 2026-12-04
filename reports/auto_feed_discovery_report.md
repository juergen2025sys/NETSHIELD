# Auto Feed Discovery – Report
**Aktualisiert:** 2026-12-04 20:07 CET (Europe/Berlin)

**Suchmodus:** nur Honigtöpfe (manueller Lauf)

---
## Zusammenfassung

| Metrik | Wert |
|---|---|
| Discovery-Graph Seed-Repos | 0 |
| Discovery-Graph neue Kandidaten | 0 |
| Kandidaten gesamt | **2863** |
| davon GitHub (Topics+Code) | **2821** |
| davon GitLab | **42** |
| davon Awesome-Lists | **226** |
| Tools/Libraries vor Eval gefiltert | **264** |
| davon Hard-Reject (awesome-Liste etc.) | **20** |
| Vorfilter: Push > 30 Tage (ohne Eval-Slot) | **1093** |
| Vorfilter: DI-/IoC-Bibliotheken | **0** |
| EVAL-Kandidaten (nach Stratifizierung) | **404** |
| davon bereits rejected (übersprungen) | **0** |
| davon bereits approved (übersprungen) | **0** |
| tatsächlich evaluierte Repositories | **404** |
| davon angenommene Repositories | **0** |
| davon abgelehnte Repositories | **404** |
| Neu angenommene Feed-Dateien | **0** |
| davon aus GitLab | **0** |
| davon aus Awesome-Lists | **0** |
| Bestehende Feed-Dateien aktualisiert | **147** |
| Abgelehnte Repositories (dieser Run) | **404** |
| davon GitLab abgelehnt | **0** |
| Feeds gesamt (aktiv) | **147** |
| IPs direkt in seen_db geschrieben | **0 (Registry-only)** |
| Neue seen_db-IP-Eintraege durch AFD | **0** |
| seen_db | **nicht geoeffnet (bewusste Rollentrennung)** |
| Ablauf-Kandidaten Watchlist (30d) | **nicht geprueft – Combined ist allein zustaendig** |
| Ablauf-Kandidaten Active (180d) | **nicht geprueft – Combined ist allein zustaendig** |
| HQ-Referenz-IPs (5 Quellen) | **181474** |
| SQLite-Refresh-Cache-Hits | **145/147** |

---
## 📊 Reject-Gründe (dieser Run)

| Grund | Anzahl |
|---|---|
| Keine IP-Datei im Repo | **281** |
| Repo zu alt (>30d) | **79** |
| Falsche Größe (<30 / >2,000,000 IPs) | **30** |
| IP-Datei veraltet (>21d, Proxy >5d) | **14** |

---
## ❌ Abgelehnte Repos

| Repo | Plattform | Grund |
|---|---|---|
| `tachiikoma/nezumi` | GITHUB | Zu alt: 3525d |
| `suspicidy/suspicidy` | GITHUB | Zu alt: 2685d |
| `NotUSEC/CyberDefHelperBot` | GITHUB | Zu alt: 55d |
| `bpbpublications/Mastering-Honeypots` | GITHUB | Zu alt: 791d |
| `MathTauAthogen/autoTOS` | GITHUB | Zu alt: 1622d |
| `TejaShiv/Basic-Honeypot-Tutorial` | GITHUB | Zu alt: 801d |
| `dev4210/search` | GITHUB | Zu alt: 54d |
| `1Woody/Seax` | GITHUB | Zu alt: 2364d |
| `Mahendranath-Porandla/ehcd` | GITHUB | Zu alt: 520d |
| `husain-barot-786/Honeypot-Server-to-Detect-Attack-Patterns` | GITHUB | Zu alt: 506d |
| `DanielAndrade53/MSc-Cybersecurity-LC1` | GITHUB | Zu alt: 159d |
| `z0rs/get` | GITHUB | Zu alt: 197d |
| `berk-kucuk/Maze-Security` | GITHUB | Größe: 0 IPs |
| `Hackershala-Github/RubyWebPot` | GITHUB | Zu alt: 2227d |
| `burakbasal/burakbasal.github.io` | GITHUB | Größe: 0 IPs |
| `OneDR/kali-web-hacks` | GITHUB | Zu alt: 3260d |
| `Irora-dev/trailer-stage` | GITHUB | Zu alt: 86d |
| `stromwise/Ethical-Hacking` | GITHUB | Zu alt: 1080d |
| `potherca-blog/find-typos-on-github` | GITHUB | Zu alt: 1085d |
| `Mohamed-dhia-saadi/inteligent-honeypot-` | GITHUB | Zu alt: 165d |
| `Malone-Global-University/MU` | GITHUB | IP-Datei 83d alt |
| `move6729/operational-stack` | GITHUB | Größe: 0 IPs |
| `rewema/REWEMA` | GITHUB | Zu alt: 2861d |
| `statick88/whoami-labs-writeups` | GITHUB | Zu alt: 33d |
| `bakery/archer` | GITHUB | Zu alt: 3942d |
| `lmacken/lewk.org` | GITHUB | Zu alt: 4379d |
| `corydave/FLCC-CourseContent` | GITHUB | IP-Datei 38d alt |
| `oswinoswin/zalnet_analiza` | GITHUB | Zu alt: 78d |
| `refade/Zeus` | GITHUB | Zu alt: 1702d |
| `HCDestroyer/horus-flow` | GITHUB | IP-Datei 57d alt |
| `rahmec/librachain` | GITHUB | Zu alt: 1298d |
| `roots3rg10/HoneypotSEC` | GITHUB | Zu alt: 201d |
| `ArkhamKnightGPC/AHA_Challenge_2026` | GITHUB | Zu alt: 212d |
| `nbaliyan260/VeriCTI-RAG` | GITHUB | Zu alt: 199d |
| `Crokily/pi-durable-bot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Quasynvo/Quasnooze` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meSingh/polinrider-scanner` | GITHUB | IP-Datei 54d alt |
| `RakTikoo/skillscan` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JoasASantos/DECOYNTRA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onion-talk/oniontalk-demo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wottpal/blitzkvm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xuanxuan205/archive-password-recovery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `UtshaBasak/Prohori` | GITHUB | IP-Datei 32d alt |
| `Aryan4lx/Ophira` | GITHUB | IP-Datei 68d alt |
| `abrudtkuhl/tokenpot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `prashanth-bad/prashanth-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mammuth/hoerbert` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `natancabral/brute-force-lab-resilience-tests` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `beamreach-ai/compass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x0jonatanfp/fail2ban-notifier` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `minotaurstokertalk48/honeypot-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aryangyro/deception-technology-cloud-security` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `womanpower763-cell/Threat-Forge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Parimal-Patel-25/sentinel-ai-honeypot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `flaveh/project-hive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ahmed-Maatoug/honeypot-security-lab` | GITHUB | Größe: 0 IPs |
| `David-f6/attack-defense-lab` | GITHUB | Größe: 0 IPs |
| `waynestate/helmet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mykytovych/ftp-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `r-deangelis/ssh-bruteforce-detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Zawarrudo/ssh_bruteforce_detector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Amour9/SIEM-Threat-Detection-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DakotaJ17/threat-hunt-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedwaled10/soc-insider-threat-investigation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sahil3785/malware-behaviour-analysis-macos` | GITHUB | Größe: 0 IPs |
| `Bigsnack7/AegisForge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `caretak3r/attack-box` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OlguD/bot-proxy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Emanuel-Shealy/Splunk-SIEM-Threat-Detection-Lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `4sails/mcp-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `amitvijayan/kql-threat-hunting` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sugablade/honeypot-cowrie` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WelcomeToYourGalaxy/invasion-feed` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Carter54git/Greates-Games-Decompilations-List` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dogum/procedural-art` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wuyoscar/AISafetyHot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `exoteric33/ps2-native-recomp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `artguru-tech-team/factory-oss` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `opscrew-hub/opscrew` | GITHUB | Größe: 0 IPs |
| `sinXne0/cinder-field-console` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Playback71/homelab-dashboard-starter-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `engenhariainversa/termhub` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DeveloperPuneet/Crowdwide` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Evil-Project/gymbag` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wigwoo1/Super-Mario-64-DS-Enhanced-PC-Port` | GITHUB | IP-Datei 47d alt |
| `sothis/fenestal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wehrwolfmann/rexon` | GITHUB | IP-Datei 33d alt |
| `mohazab2006/SentinelOps` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `naborajs/CloudDrive` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mgkvibez/mgkvibez` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `open-coder-ai/chock-catalog` | GITHUB | Größe: 0 IPs |
| `Saurabh701/Leakky` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sanjith1236/Sanjith1236` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manasishivarkar/AetherWarden` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxiikk/tabazing` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `chasebuilds/chasebuilds` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Arsalan-Shamsi/Transformer-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cristian08leal/Aprendizaje_Federado` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ccaiccie/azure-new-features` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cbeeswax/software-factory` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pmh2612/Hold-til-Dawn` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krilar1/ForeverTools` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kostaskiousis/alice-malouhi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lorenzomorselli2009-sudo/reel2skill` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `votecoffee/Studio5000Emulator` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Araxeus/vendorfiles-rs` | GITHUB | Größe: 0 IPs |
| `efe-gucluturk/sec-learning-30days` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hplogin69-crypto/AI-Soc-Incident-Triage` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RacineDeA/isomesh` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `thisissaditya/Class-Snap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Aniket-Das-2006/Attendily` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Muhammad-Ibraheem-kamboh/ibrahim-abdaal-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swethayatham9393/p4kube-trust-m3` | GITHUB | Größe: 0 IPs |
| `alexirk97-ship-it/al3x38-intent-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ArthurS357/LuaTools_Amethyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aisecnomad/Nexus-TatarusGate` | GITHUB | Größe: 0 IPs |
| `1740443398/hnbsdlovewall` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sugnauk/BoosterPackArmy` | GITHUB | Größe: 0 IPs |
| `tbagriyanik/yeniFPS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Lorsieab2/Virtual-Families-1-Fun-Patcher` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arm2arm/openmhd-rs-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FormedilPadovaCPT/segreteria` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FranekJemiolo/nibgrid` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AnthonyX4/ting-mvp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arshmicrosoft-boop/dshap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `PtoDari/Toonville` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `cristiangirlea/jobpilot-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `1800bobrossdotcom-byte/50CharlotteSquare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kwy404/valkyr` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `walkerp5/simulated-incident-response` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `aaadarsh1337/aaadarsh1337` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IntoTheOblivion/gestorante` | GITHUB | Größe: 0 IPs |
| `micahrye/alm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rizbartg13/solsleuth` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gauravquest00-create/FolioCraft-Creative-design` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `derekz7/DukeTheBot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MalTarDesigns/ridedesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `JustSendIt/JustSendIt` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pixilnoise/pixilnoiseweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zheonebro/tailproof-solana-agent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ywei-builds/solana-pool-survival-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juanignaciodelage-commits/wood-origen` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WrazyAI/launchloom` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `auroris/AurorisNet.Umbraco.AppBlocks` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tucksravin/the-burrow-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zenovaagency/truplexy` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HeH-1a/KU_NationalDay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BaoulyNelson/Le-Meridien-Magazine-d-actualites` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muammeryldrm42/Talons-Compass` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `OneForAllHub/trending-ai-mcp-radar` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justbiar/kalibra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `afoolish-droid/thefuturemrsblue` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sparkdotfi/spm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AdverserialAI/cyberseek-transparency` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jprejsnar/security-mcp-fixer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `studio-nosa-tech/zignos-recipes` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SkillzBench/skills` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `resanul/Nulvix` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `patbiber/domus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `worstenbrood/Klangkern` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vantaflow/claude-sessions-manager` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `muscleshubfit-cpu/alkemos-aws` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrTech59/Prism` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `eff3ct0/assay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hyenayena/yenadoer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jinxyo8/rust-soc` | GITHUB | Größe: 0 IPs |
| `chuansuodiqiu/watch_repos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ojr-projects/weft-scalefree` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `operations-ivy/brick-cicd-config` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `HeywoodGeblomi/fbs-gyro-pipeline` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ahmedwaled10/blueshield-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lynhmochi/context-gateway` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Network-Detection-and-Response/backend` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `epicstudiohelpdesk-arch/GYMDECK` | GITHUB | Größe: 0 IPs |
| `pax-k/warden` | GITHUB | Größe: 0 IPs |
| `Vivek-7542/Secure_instrusion_detection_system` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `0magicinside/browserPP` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krishnagokul8778-debug/offensive-security-writeups` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `BaPark-FHSU-ASE/Group_1_Advanced_Software_Engineering_Proj` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `drgunn1/dm-agentic-ai-network-management` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `keromagedpress/cyberguard-ai-ontology` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `VaughnValle/manual-override` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dolisyyurni/n-queen_P1_16` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ajjya/mug-agents` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Stormth/algo-topk-search` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mmesenasco/duppel` | GITHUB | Größe: 1 IPs |
| `Daksh-create349/DSA-2-Final-Project` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `meintervuai/MeIntervUAI` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bisso92700-star/testporte` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Teraxored/Architecture-secu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ankitraj-17/DSA-2D-map-` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jonashomelab/homelab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `inoculum-sec/CySA-CS0-004-home-soc-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `swipswaps/opencode-deepseek-jev` | GITHUB | Größe: 0 IPs |
| `Double-IQ/Transfer-IQ` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `munisp/openhealthOS` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `sarckan/daily-ai-security-lab` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mischa-thisness/warpkm` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `CLorat/Infra-Viewer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Yashvi29-power/VulnWatch` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ansh-sm/phishguard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `titanentteamhub/TitanSISdnBhd` | GITHUB | Größe: 3753323 IPs |
| `hamster513/stools` | GITHUB | IP-Datei 25d alt |
| `brownnetuk/PawfectPetsSherborne` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jiahaoc040-ai/veriflow` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `krzlew/YurOTS-Reforged` | GITHUB | Größe: 0 IPs |
| `wiktor-k/the-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ashin90480/eventwebsite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kerimdziho/honeylure` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jinllllll/ask-peter` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Adriano-Amato/gamedev-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `wongakim-99/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Rhodawk-AI/rhodawk-bounty-hunter` | GITHUB | Größe: 0 IPs |
| `Priyanshu123228/Enrich` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kacperka1906/kkcoaching` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Shourya-Sinha/shourya-sinha-gallery` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yosrFr/iot-ids` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `toolsaoffical-ssss/mrsaqib242` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MrParticle02/MrParticle02` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ribeiroruan74/smart-operations` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mymongmong88/verafiling` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `manchimsettianand/skycloud` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `igor-kostenevich/nuxt-cms-core` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mykholy/mavvix-egypt-hidden-wonders` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `akcept24/handyman` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sviraj/skymirror` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `terrancemcarthur/rwbbp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `raymond493/flaskwholesale` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `quarry-design-group/quarry.team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `DonDavis123/LMS_BACK` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `onewaytek/owt-stack` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xiehuaian77-sketch/paper-trading-desk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `growthoraaravind-cell/aero-tech` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TailoredAgents/Tailoredagentssite` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahalakshmi0112/BEARTRAP_` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RajleeGames/school-link-website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `etozheprime-jpg/moroza-site` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Field-and-Vine/website` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `warnerswork788-star/fortres` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Falupi22/falupi-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `nico-scheibe/xyntal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Randec123/smart-money-terminal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `shaykatb365-hub/portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `liveMonment/aevum-guard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `gopica-muthukumar/SENTRA` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `rmonsur/necronomicon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tasneemalhussain/operation-night-shift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Jayrr-Dev/Reddit-s-Game-of-the-Day-Hackathon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Faizanmal/GhostRelay` | GITHUB | Größe: 0 IPs |
| `MaiAditya/MaiAditya` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `infoaicyro/Aicyro-pro-closedesk` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AbdulMAbdi/PrismDAW` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `AK-Thakwani/Fraud.ai` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tedinroc/clausecover` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MANIKANTA-G8/agentic-ai-data-analyst` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `moh30ly/techadastra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Janja76/mobaweb` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Naveen-1003/bearTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `SolFlare-V/bearTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Mahalakshmi0112/bearTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Onoiro/sportmemo` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `filplas018/launchpad-web-template` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `juaanmgg/AI-SOC-log-analyzer` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `coolinger2019-wq/AI-SafeGuard` | GITHUB | Größe: 0 IPs |
| `adelsherif8/claude-bridge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Elghandour77/NetGuard` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Surabhisaste22/home-services-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joshuanwankwo82-web/proxiforge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `hazmmhmdalshadhly12-ui/X` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Burakhan7/ocak_cbu` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `carolina-labculture/tuts-lp` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `faizandevx/personal-portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lana-pu/rapid-medical` | GITHUB | Größe: 0 IPs |
| `KshitijD-24/Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mundkes-tech/Mundke-Jewels` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `criercomm/acessrank-combined` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `justincode435/st` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `agarwalpranay02/pranay-agarwal` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Ojas1004/portfolio-ojasos` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `arifbillahcse/personal-portfolio-website-for-doctor` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `misha17-27/alizadehgroup.net` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `RayHelix/longtail-receipts` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `maxxexee/pulse-markets` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fatihsenel/crypt-skirmish` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `woodenbehere/WrymBattle` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `stumbras/ea-exam-app` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `christergronvold-cmd/Sorlandet` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `brandon-lai/magnus` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `czinabu/Verge` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `incrediblecrab/armchair-mathematics` | GITHUB | Größe: 0 IPs |
| `Faketisha/Secretdi` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `henryvds166-commits/stapeliad-collector` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lpopovic008/BUFF` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `masboyalexandria/setpay` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `tuomashatakka/three-isometric-scape` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `G340G/egt2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Tharindu-Dilshan-Ekanayake/minecraft` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Vinayak-Sutar/game-test` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goldcitybricks/memphys-mane` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dovvnloading/grand-theft-voxel` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `xaviigna/sonia-woocommerce` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `loganhaack/casino` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jerry-vrabel-development/unhoused-help` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jffantinidesign/jffantinidesign` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `pasinduprabashwara2000/codecrafters-web` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `heyvian/poly-nation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `evantampa129/HIPPARCHUS-SpaceApps2026` | GITHUB | Größe: 0 IPs |
| `CaltechOpticalObservatories/sight` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dansam97/news-image-20261204` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `anttiluode/Genealogy` | GITHUB | IP-Datei 31d alt |
| `alexweiser/MTP-code` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ethduke/settled-conjectures` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `goehringcory-lang/Yosemite-Game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `x-krizn/minuteman-v-2` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Gaurav560/labbox` | GITHUB | Größe: 0 IPs |
| `maxroberts/roboscope` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `WelcomeToYourGalaxy/space-life-news` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Sayantani9/Shine-s_Portfolio` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `niranjanc14-creator/Freemium-APIs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `vinay-kumar-kode/vinay-kumar-kode` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `ashmckenzie/go-sshoney` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `darkarnium/kako` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bocajspear1/honeyhttpd` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `IllusiveNetworks-Labs/WebTrap` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `mushorg/snare` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kryptoslogic/rdppot` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yanivbahalul/IRIS` | GITHUB | Größe: 0 IPs |
| `Dylanist/hegemon-front` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `lgulliver/tome-of-vengeance` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `25ug1byai170/final_chaturanga` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `bashirmouri/adv-patch-traffic-signs` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `TsvetomirMihaylov/fav-sp-game` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `fullsend-ai/strat-creator-evals` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `joojoohappy/TARA_Slow-Poison` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dikshya-pahari/spire-fault-injection` | GITHUB | Größe: 0 IPs |
| `ClementeMera/lol-skill-arena` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `FerumXL/minecraft` | GITHUB | IP-Datei 26d alt |
| `amrutaiti10-coder/promptshield` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Atabisx/atabis-online` | GITHUB | Größe: 0 IPs |
| `nakeery/cyber-capability-eval` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `kofdarc/PaperRanker` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Louisa-Lois/lift` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `efeberk21/tughra` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `MDGrey33/crypto-readiness-kit` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `jkft007/VeilVia` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `zijistark/ck2utils` | GITHUB | Zu alt: 801d |
| `usamaahmedsh/synthetic-data-langchain-rag` | GITHUB | Zu alt: 355d |
| `Naragorn/OblivionWalkers` | GITHUB | IP-Datei 37d alt |
| `csandoval63/BO2-Raw-files` | GITHUB | Zu alt: 3825d |
| `rob531/zo-sentinel` | GITHUB | IP-Datei 104d alt |
| `Chou2021/training-free-fsod` | GITHUB | Zu alt: 180d |
| `MoAlborati/AIC-X-Crowdstrike-Hackathon-Track-3` | GITHUB | Zu alt: 53d |
| `lunrongchen/Setrend` | GITHUB | Zu alt: 3832d |
| `Sheep-Hunter/prowler-viewer` | GITHUB | IP-Datei 24d alt |
| `DurishettyAnirudh/AI-Code-Remediation-Microservice` | GITHUB | Zu alt: 373d |
| `losdelfuego/deadly.team` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `dev-ro/capstone` | GITHUB | Zu alt: 933d |
| `HughXuechen/paper-repo-BlockchainGameOverviewLDA` | GITHUB | Zu alt: 914d |
| `n1k0m0/AmigaEmulator` | GITHUB | Zu alt: 33d |
| `qrcodedoesntcode/FYP-Scripts` | GITHUB | Zu alt: 3396d |
| `maxDepa/YGOllama` | GITHUB | Zu alt: 557d |
| `sanbir/evm-hack-registry` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `califio/publications` | GITHUB | Zu alt: 49d |
| `geftimov/hadoop-map-reduce-patterns` | GITHUB | Zu alt: 52d |
| `drjeong/cyse501` | GITHUB | Zu alt: 109d |
| `KTRiles55/RATTLE` | GITHUB | Zu alt: 178d |
| `quanhua92/tutorials` | GITHUB | Zu alt: 147d |
| `Fayza42/AtomicRedTeamOrchestrator` | GITHUB | Zu alt: 470d |
| `nevincoco1/goof` | GITHUB | Zu alt: 293d |
| `bayufedra/Research-NAIST-SE-2024` | GITHUB | Zu alt: 603d |
| `TeeLaReina/Cloud-Native-Detection-and-Response-Pipeline-Jirrix` | GITHUB | Zu alt: 79d |
| `ghazyachmed/cekbao` | GITHUB | Zu alt: 36d |
| `mamont0v/appsec-lowcode-platform` | GITHUB | Zu alt: 643d |
| `DeepSourceCorp/benchmarks` | GITHUB | Zu alt: 227d |
| `ThunderySpoon7/COMP-5700` | GITHUB | Zu alt: 446d |
| `FanetteSaury/dailycti` | GITHUB | Zu alt: 249d |
| `Sectumsempra-1/YearlyReportAgent` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `Dante-t0/pair-implementation` | GITHUB | Zu alt: 729d |
| `isamu-isozaki/AI-Pentest-Benchmark` | GITHUB | Zu alt: 770d |
| `jmhorcas/smoke-research` | GITHUB | Zu alt: 695d |
| `d0w/supplychainattack-research` | GITHUB | Zu alt: 492d |
| `s7ck-Team/exploit-db` | GITHUB | Zu alt: 1794d |
| `KERNlang/agon` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `yukiCodesStuff/LLM-Code-Vuln-Detection` | GITHUB | Zu alt: 722d |
| `jhonprima/RAG-FINETUNING_LLM-WEB-CYBER` | GITHUB | Zu alt: 141d |
| `mist941/dclean` | GITHUB | Zu alt: 635d |
| `contractAnalysis/smartExecutor` | GITHUB | Zu alt: 544d |
| `alanshlam/Pentest` | GITHUB | Zu alt: 385d |
| `silvermete0r/distraction-agnostic-bench` | GITHUB | Zu alt: 232d |
| `RahulModak74/working_agents` | GITHUB | Zu alt: 393d |
| `MJavadHzr/netban-task` | GITHUB | Zu alt: 698d |
| `prashantkul/gemini-cli-provenance-armor` | GITHUB | Zu alt: 226d |
| `weberlu88/2022-CCoE` | GITHUB | Zu alt: 1212d |
| `jce0042/COMP-5700-Project` | GITHUB | Zu alt: 224d |
| `kureha-yamaguchi/reasoning-manipulation` | GITHUB | Keine IP-Datei (Name/Inhalt/Extern) |
| `massmola/sim` | GITHUB | Zu alt: 685d |
| `JoaoGabriel1601/Security-Coding-trabalho-main` | GITHUB | Zu alt: 202d |
| `manishengi/WordFrequencyProblem` | GITHUB | Zu alt: 4147d |
| `AfifuddinM/Caudtitor` | GITHUB | Zu alt: 753d |
| `LanceYing2004/WebScraper` | GITHUB | Zu alt: 681d |
| `fermat-hkrc/Fermat-Review-Board` | GITHUB | Zu alt: 94d |
| `jsadg/CSCE240` | GITHUB | Zu alt: 953d |
| `manodhithyaa-dev/GraphCode` | GITHUB | Zu alt: 111d |
| `AqibTayyab/dependency-guard` | GITHUB | Zu alt: 34d |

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
| `armor_64_rosenritter` | GITHUB | 146,392 | 28.5% | 1 | 2026-11-29 |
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
*Generiert: 2026-12-04 20:07 CET (Europe/Berlin)*

---
## ⏱️ Laufzeit je Phase

| Phase | Dauer |
|---|---:|
| HQ-Referenz | 0.1 min |
| Discovery-Graph | 3.7 min |
| GitHub Fresh Discovery | 4.3 min |
| GitLab Discovery | 0.7 min |
| Bestehende Feeds refreshen | 0.3 min |
| Kandidaten bewerten | 2.4 min |

## 🔎 Trichter (Rekorder)

Jedes gesehene Repo endet in genau einer Stufe. Komplette Liste: Actions-Artifact **afd-trace** (`afd_trace.jsonl.gz`, 30 Tage).

| Stufe | Repos |
|---|---:|
| 1-Suche | 123 |
| 3-Vorfilter | 2,456 |
| 5-Bewertung | 404 |

**Haeufigste Gruende je Stufe**

| Stufe | Grund | Anzahl |
|---|---|---:|
| 1-Suche | Ausschluss-Stichwort 'ads' | 26 |
| 1-Suche | Ausschluss-Stichwort 'domain' | 23 |
| 1-Suche | Ausschluss-Stichwort 'vpn' | 15 |
| 1-Suche | Ausschluss-Stichwort 'geoip' | 12 |
| 1-Suche | Ausschluss-Stichwort 'geolocation' | 10 |
| 1-Suche | Ausschluss-Stichwort 'hosts' | 9 |
| 3-Vorfilter | Repo seit N Tagen ohne Push (max. N) | 1,093 |
| 3-Vorfilter | frueher abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) (N-N-N) | 910 |
| 3-Vorfilter | sieht aus wie Werkzeug/Bibliothek (Tool-Heuristik) | 242 |
| 3-Vorfilter | frueher abgelehnt: IP-Datei Nd alt (N-N-N) | 91 |
| 3-Vorfilter | frueher abgelehnt: Größe: N IPs (N-N-N) | 65 |
| 3-Vorfilter | Hard-Reject (Name, z.B. awesome-) | 20 |
| 5-Bewertung | abgelehnt: Keine IP-Datei (Name/Inhalt/Extern) | 281 |
| 5-Bewertung | abgelehnt: Zu alt: Nd | 79 |
| 5-Bewertung | abgelehnt: Größe: N IPs | 30 |
| 5-Bewertung | abgelehnt: IP-Datei Nd alt | 14 |